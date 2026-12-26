//! Loads the eBPF probe, attaches it to OpenSSL libraries and receives its events.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aya::maps::{MapData, RingBuf};
use aya::programs::uprobe::{UProbeLinkId, UProbeScope};
use aya::programs::{KProbe, ProgramError, UProbe};
use aya::{include_bytes_aligned, Ebpf, EbpfLoader};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tracing::{debug, info, warn};

use crate::discovery::processes::{LibraryId, OpenSsl};

static OBJECT: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/probe.bpf.o"));

/// Without these a library cannot be watched at all.
const SSL: &[(&str, &str)] = &[
    ("ssl_free", "SSL_free"),
    ("handshake_enter", "SSL_do_handshake"),
    ("call_return", "SSL_do_handshake"),
    ("transfer_enter", "SSL_read"),
    ("call_return", "SSL_read"),
    ("transfer_enter", "SSL_read_ex"),
    ("call_return", "SSL_read_ex"),
    ("transfer_enter", "SSL_write"),
    ("call_return", "SSL_write"),
    ("transfer_enter", "SSL_write_ex"),
    ("call_return", "SSL_write_ex"),
];
const CRYPTO: &[(&str, &str)] = &[
    ("bio_write", "BIO_write"),
    ("bio_read_enter", "BIO_read"),
    ("bio_read_return", "BIO_read"),
];
/// New in OpenSSL 3.0. Older versions still show the TLS 1.3 group, but not the signature.
const CRYPTO_3: &[(&str, &str)] = &[
    ("set_group_name", "EVP_PKEY_CTX_set_group_name"),
    ("set_rsa_padding", "EVP_PKEY_CTX_set_rsa_padding"),
    ("sign_init", "EVP_DigestSignInit_ex"),
    ("sign_enter", "EVP_DigestSign"),
    ("sign_return", "EVP_DigestSign"),
    ("verify_init", "EVP_DigestVerifyInit_ex"),
    ("verify", "EVP_DigestVerify"),
    ("decrypt", "EVP_PKEY_decrypt"),
];
/// In PKCS#11 modules: the functions that start using a private key.
const CRYPTOKI: &[(&str, &str)] = &[
    ("cryptoki_use", "C_SignInit"),
    ("cryptoki_use", "C_DecryptInit"),
];
const KERNEL: &[&str] = &["tcp_sendmsg", "tcp_connect"];

const HELLO_BYTES: usize = 160;

type Error = Box<dyn std::error::Error + Send + Sync>;
/// Program name and its attachment.
type Link = (&'static str, UProbeLinkId);

/// Keep in step with `struct event` in probe.bpf.c.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawEvent {
    pid: u32,
    netns: u32,
    local: [u8; 16],
    remote: [u8; 16],
    local_port: u16,
    remote_port: u16,
    is_handshake: u8,
    is_server: u8,
    rsa_pss: u8,
    has_address: u8,
    hello_length: u32,
    signature_length: u32,
    hello: [u8; HELLO_BYTES],
    group: [u8; 32],
    digest: [u8; 16],
    finished: u32,
    key_used: u8,
    key_in_module: u8,
    padding: [u8; 2],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// 0 if the process is not visible to the agent.
    pub pid: u32,
    pub netns: u32,
    /// As the process sees them: inside a container, the container's own addresses.
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// `None` for a TCP connection being opened.
    pub handshake: Option<Handshake>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub is_server: bool,
    /// The first bytes of the ServerHello message.
    pub hello: Vec<u8>,
    /// OpenSSL's name for the group, reliable for TLS 1.2 only.
    pub group: String,
    /// Empty for algorithms with a built-in digest.
    pub digest: String,
    pub rsa_pss: bool,
    /// 0 if nothing was signed, as in a resumed session.
    pub signature_length: usize,
    /// Whether the server used its private key, which a resumed session does not.
    pub key_used: bool,
    /// Whether a PKCS#11 module used it, so the key is held there.
    pub key_in_module: bool,
}

impl RawEvent {
    fn read(bytes: &[u8]) -> Option<Self> {
        // SAFETY: the length is checked, the read is unaligned, and every field is a plain
        // integer or byte array, for which any bit pattern is valid.
        (bytes.len() >= size_of::<Self>())
            .then(|| unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() })
    }

    fn decode(&self) -> Option<Event> {
        let address = |bytes, port| {
            let ip = IpAddr::V6(Ipv6Addr::from_octets(bytes)).to_canonical();
            SocketAddr::new(ip, port)
        };
        let handshake = (self.is_handshake == 1).then(|| Handshake {
            is_server: self.is_server == 1,
            hello: self.hello[..HELLO_BYTES.min(self.hello_length as usize)].to_vec(),
            group: text(&self.group),
            digest: text(&self.digest),
            rsa_pss: self.rsa_pss == 1,
            signature_length: self.signature_length as usize,
            key_used: self.key_used == 1,
            key_in_module: self.key_in_module == 1,
        });
        (self.has_address == 1).then(|| Event {
            pid: self.pid,
            netns: self.netns,
            local: address(self.local, self.local_port),
            remote: address(self.remote, self.remote_port),
            handshake,
        })
    }
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Detaches everything when dropped.
pub struct Probe {
    ebpf: Ebpf,
    events: AsyncFd<RingBuf<MapData>>,
    attached: HashMap<LibraryId, Vec<Link>>,
}

impl Probe {
    /// Needs root, or CAP_BPF and CAP_PERFMON.
    pub fn load() -> Result<Self, Error> {
        let pid_namespace = u32::try_from(std::fs::metadata("/proc/self/ns/pid")?.ino())?;
        let mut ebpf = EbpfLoader::new()
            .override_global("agent_pid_ns", &pid_namespace, true)
            .load(OBJECT)?;
        let programs = [SSL, CRYPTO, CRYPTO_3, CRYPTOKI].concat();
        let programs: BTreeSet<&str> = programs.iter().map(|(program, _)| *program).collect();
        for program in programs {
            uprobe(&mut ebpf, program)?.load()?;
        }
        for name in KERNEL {
            let program = ebpf.program_mut(name).ok_or("program missing")?;
            let program: &mut KProbe = program.try_into()?;
            program.load()?;
            program.attach(name, 0)?;
        }
        let events = RingBuf::try_from(ebpf.take_map("events").ok_or("map missing")?)?;
        // SAFETY: the ring buffer owns its file descriptor, always returns the same one, and
        // keeps it open for as long as it lives, which is as long as the AsyncFd does.
        let events = unsafe { AsyncFd::register_with_interest(events, Interest::READABLE)? };
        Ok(Self {
            ebpf,
            events,
            attached: HashMap::new(),
        })
    }

    /// Watches every process using these libraries and PKCS#11 modules, including ones started
    /// later, and lets go of those no longer listed, which would otherwise keep removed containers
    /// on disk.
    pub fn watch(
        &mut self,
        libraries: &HashMap<LibraryId, OpenSsl>,
        modules: &HashMap<LibraryId, PathBuf>,
    ) {
        let attached = std::mem::take(&mut self.attached);
        for (id, links) in attached {
            if libraries.contains_key(&id) || modules.contains_key(&id) {
                self.attached.insert(id, links);
            } else {
                self.detach(links);
            }
        }
        for (id, library) in libraries {
            if self.attached.contains_key(id) {
                continue;
            }
            let mut links = vec![];
            match self.attach(library, &mut links) {
                Ok(()) => {
                    info!(path = ?library.libssl, version = ?library.version, "watching OpenSSL");
                    self.attached.insert(*id, links);
                }
                // Tried again next time: the process may just have ended.
                Err(error) => {
                    warn!(path = ?library.libssl, %error, "cannot watch this OpenSSL");
                    self.detach(links);
                }
            }
        }
        for (id, module) in modules {
            if self.attached.contains_key(id) {
                continue;
            }
            let mut links = vec![];
            for (program, symbol) in CRYPTOKI {
                match self.attach_one(program, symbol, module) {
                    Ok(link) => links.push(link),
                    Err(error) => debug!(?module, symbol, %error, "no such Cryptoki function"),
                }
            }
            if !links.is_empty() {
                info!(path = ?module, "watching PKCS#11 module");
            }
            // Kept even if empty: OpenSSL's pkcs11 provider is no module itself, but loads one.
            self.attached.insert(*id, links);
        }
    }

    fn attach(&mut self, library: &OpenSsl, links: &mut Vec<Link>) -> Result<(), Error> {
        for (points, path) in [(CRYPTO, &library.libcrypto), (SSL, &library.libssl)] {
            for (program, symbol) in points {
                links.push(self.attach_one(program, symbol, path)?);
            }
        }
        for (program, symbol) in CRYPTO_3 {
            match self.attach_one(program, symbol, &library.libcrypto) {
                Ok(link) => links.push(link),
                Err(error) => debug!(symbol, %error, "not available in this OpenSSL"),
            }
        }
        Ok(())
    }

    fn attach_one(
        &mut self,
        program: &'static str,
        symbol: &str,
        library: &Path,
    ) -> Result<Link, Error> {
        let uprobe = uprobe(&mut self.ebpf, program)?;
        let link = uprobe.attach([symbol], library, UProbeScope::AllProcesses)?;
        Ok((program, link))
    }

    fn detach(&mut self, links: Vec<Link>) {
        for (program, link) in links {
            let result = uprobe(&mut self.ebpf, program).and_then(|p| Ok(p.detach(link)?));
            if let Err(error) = result {
                warn!(program, %error, "cannot detach");
            }
        }
    }

    /// Waits until there is at least one event. Safe to cancel: nothing is lost.
    pub async fn events(&mut self) -> io::Result<Vec<Event>> {
        loop {
            let mut guard = self.events.readable_mut().await?;
            let mut events = vec![];
            while let Some(item) = guard.get_inner_mut().next() {
                events.extend(RawEvent::read(&item).and_then(|raw| raw.decode()));
            }
            guard.clear_ready();
            if !events.is_empty() {
                return Ok(events);
            }
        }
    }
}

fn uprobe<'a>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut UProbe, Error> {
    let program = ebpf.program_mut(name).ok_or("program missing")?;
    program.try_into().map_err(|e: ProgramError| e.into())
}
