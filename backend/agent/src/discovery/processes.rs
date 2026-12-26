//! Which process is behind which service port, and which TLS library it uses. From /proc, and
//! from the container engine for the ports it publishes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sentinella_types::service::LinkType;
use serde::Deserialize;
use tracing::{debug, warn};

/// The API sockets of Docker and of rootful Podman, which answer the same request.
const ENGINES: [&str; 2] = ["/var/run/docker.sock", "/run/podman/podman.sock"];

/// `DOCKER_HOST` if it names a local socket, as Docker's own tools take it, else the usual ones.
fn engines() -> Vec<PathBuf> {
    let host = std::env::var("DOCKER_HOST").ok();
    match host
        .as_deref()
        .and_then(|host| host.strip_prefix("unix://"))
    {
        Some(socket) => vec![socket.into()],
        None => ENGINES.iter().map(PathBuf::from).collect(),
    }
}

/// Where the containers that this host publishes `port` for serve it: their own addresses and
/// port.
pub fn published_inside(port: u16) -> Vec<SocketAddr> {
    let mut inside = vec![];
    for socket in engines() {
        match engine_published(&socket) {
            Ok(published) => {
                let published = published
                    .into_iter()
                    .filter(|(_, host)| host.port() == port);
                inside.extend(published.map(|(inside, _)| inside));
            }
            Err(error) => debug!(?socket, %error, "no container engine to ask"),
        }
    }
    inside.sort();
    inside.dedup();
    inside
}
const ENGINE_TIMEOUT: Duration = Duration::from_secs(5);
/// Far above the listing of a host's containers, so a confused engine cannot exhaust memory.
const MAX_ENGINE_RESPONSE: u64 = 32 << 20;

/// How long to watch a library that no running program uses: long enough for hourly jobs, while
/// the files of a removed container are eventually let go.
const KEEP_LIBRARY: Duration = Duration::from_secs(2 * 60 * 60);

/// Inode, size and modification time of a libssl. Containers made from the same image layer share
/// one file under different device numbers, and watching it once per container would slow every
/// program using it once per container.
pub type LibraryId = (u64, u64, i64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSsl {
    /// Through `/proc/<pid>/root`, so that they resolve inside containers too.
    pub libssl: PathBuf,
    pub libcrypto: PathBuf,
    pub version: Option<String>,
    last_used: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub link_type: LinkType,
    pub openssl_version: Option<String>,
    /// A PKCS#11 module is loaded. Whether the server's key is the one it holds, only the
    /// handshakes eBPF sees can tell.
    pub key_in_hardware: bool,
}

#[derive(Debug, Default)]
pub struct Snapshot {
    host_network: u32,
    /// Ports each process listens on, and the ports of this host that lead there.
    ports: HashMap<u32, BTreeMap<u16, Option<u16>>>,
    /// Container address to the host address it is published on.
    published: HashMap<SocketAddr, SocketAddr>,
    /// Addresses of each container network namespace.
    container_addresses: HashMap<u32, Vec<IpAddr>>,
    pub libraries: HashMap<LibraryId, OpenSsl>,
    /// PKCS#11 modules that servers have loaded, through `/proc/<pid>/root`.
    pub modules: HashMap<LibraryId, PathBuf>,
    /// By the port clients of this host connect to.
    pub servers: BTreeMap<u16, Server>,
    /// Programs, with their network, that `learn` has looked at.
    learned: HashSet<(u32, PathBuf)>,
}

struct Process {
    pid: u32,
    network: u32,
    library: Option<LibraryId>,
}

impl Snapshot {
    /// Processes that cannot be inspected, for lack of permission or because they just ended,
    /// are left out. `previous` saves reading the same libraries again.
    pub fn take(previous: &Snapshot) -> io::Result<Self> {
        let mut snapshot = Self {
            host_network: network_of("self")?,
            ..Self::default()
        };
        let mut processes = vec![];
        for entry in fs::read_dir("/proc")? {
            let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            let Ok(network) = network_of(pid) else {
                continue;
            };
            // Docker's own forwarders hold the published ports, but the service is behind them.
            match executable(pid).as_deref().and_then(Path::file_name) {
                Some(name) if name == "docker-proxy" => {
                    let arguments = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                    snapshot.published.extend(published(&arguments));
                    continue;
                }
                Some(name) if name == "dockerd" => continue,
                Some(_) => {}
                None => continue,
            }
            processes.push(Process {
                pid,
                network,
                library: snapshot.find_library(pid, previous),
            });
        }
        for socket in engines() {
            match engine_published(&socket) {
                Ok(published) => snapshot.published.extend(published),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => warn!(?socket, %error, "cannot ask the container engine its ports"),
            }
        }
        snapshot.find_servers(&processes);
        for (id, library) in &previous.libraries {
            if library.last_used.elapsed() < KEEP_LIBRARY {
                let libraries = &mut snapshot.libraries;
                libraries.entry(*id).or_insert_with(|| library.clone());
            }
        }
        Ok(snapshot)
    }

    /// Notes the library of a program that may be gone by the next snapshot, such as `curl` in a
    /// scheduled job. True if it is a new one. The program's later runs are then watched, though
    /// this one may be over before that.
    pub fn learn(&mut self, pid: u32, network: u32) -> bool {
        let Some(program) = executable(pid) else {
            return false;
        };
        if !self.learned.insert((network, program)) {
            return false;
        }
        let known = self.libraries.len();
        self.find_library(pid, &Snapshot::default());
        self.libraries.len() > known
    }

    fn find_library(&mut self, pid: u32, previous: &Snapshot) -> Option<LibraryId> {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        let find = |prefix| {
            let mut paths = maps
                .lines()
                .filter_map(|l| l.split_once('/'))
                .map(|(_, p)| p);
            let path =
                paths.find(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with(prefix)))?;
            Some(Path::new(&format!("/proc/{pid}/root")).join(path))
        };
        let (libssl, libcrypto) = (find("libssl.so")?, find("libcrypto.so")?);
        let metadata = fs::metadata(&libssl).ok()?;
        let id = (metadata.ino(), metadata.size(), metadata.mtime());
        self.libraries.entry(id).or_insert_with(|| {
            let version = match previous.libraries.get(&id) {
                Some(known) => known.version.clone(),
                None => fs::read(&libcrypto).ok().and_then(|b| openssl_version(&b)),
            };
            OpenSsl {
                libssl,
                libcrypto,
                version,
                last_used: Instant::now(),
            }
        });
        Some(id)
    }

    fn find_servers(&mut self, processes: &[Process]) {
        let mut listening: HashMap<u64, (u32, u16)> = HashMap::new();
        let mut seen = HashSet::new();
        for process in processes {
            if !seen.insert(process.network) {
                continue;
            }
            let read = |file| {
                fs::read_to_string(format!("/proc/{}/net/{file}", process.pid)).unwrap_or_default()
            };
            for (port, inode) in listeners(&read("tcp")).chain(listeners(&read("tcp6"))) {
                listening.insert(inode, (process.network, port));
            }
            if process.network != self.host_network {
                let addresses = local_addresses(&read("fib_trie"));
                self.container_addresses.insert(process.network, addresses);
            }
        }
        for process in processes {
            for inode in sockets(process.pid) {
                let Some((network, own_port)) = listening.get(&inode) else {
                    continue;
                };
                let port = self.host_port(*network, *own_port);
                let ports = self.ports.entry(process.pid).or_default();
                ports.insert(*own_port, port);
                let Some(port) = port else {
                    continue;
                };
                let server = self.describe(process.pid, process.library);
                let known = self.servers.entry(port).or_insert_with(|| server.clone());
                // One of several processes sharing the socket may be the one with the library.
                if known.link_type != LinkType::Dynamic {
                    *known = server;
                }
            }
        }
    }

    fn describe(&mut self, pid: u32, library: Option<LibraryId>) -> Server {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
        let modules = hardware_modules(&maps);
        let key_in_hardware = !modules.is_empty();
        for module in modules {
            let path = Path::new(&format!("/proc/{pid}/root")).join(module);
            if let Ok(metadata) = fs::metadata(&path) {
                let id = (metadata.ino(), metadata.size(), metadata.mtime());
                self.modules.insert(id, path);
            }
        }
        match library.and_then(|id| self.libraries.get(&id)) {
            Some(library) => Server {
                link_type: LinkType::Dynamic,
                openssl_version: library.version.clone(),
                key_in_hardware,
            },
            None => Server {
                // A dynamic program without libssl, such as Java, has its TLS somewhere else.
                link_type: match is_static(pid) {
                    Ok(true) => LinkType::Static,
                    _ => LinkType::Unknown,
                },
                openssl_version: None,
                key_in_hardware,
            },
        }
    }

    /// The port clients of this host connect to, for one that a process listens on.
    pub fn host_port(&self, network: u32, port: u16) -> Option<u16> {
        if network == self.host_network {
            return Some(port);
        }
        let mut addresses = self.container_addresses.get(&network)?.iter();
        addresses.find_map(|ip| {
            let published = self.published.get(&SocketAddr::new(*ip, port))?;
            Some(published.port())
        })
    }

    /// Ports of this host that the process itself serves.
    pub fn ports_of(&self, pid: u32) -> impl Iterator<Item = u16> + '_ {
        let ports = self.ports.get(&pid).into_iter().flatten();
        ports.filter_map(|(_, port)| *port)
    }

    /// Ports the process listens on, as it knows them itself.
    pub fn own_ports(&self, pid: u32) -> impl Iterator<Item = u16> + '_ {
        self.ports
            .get(&pid)
            .into_iter()
            .flatten()
            .map(|(own, _)| *own)
    }

    /// Processes behind a port of this host, each with the port as it knows it itself.
    pub fn listeners(&self, port: u16) -> Vec<(u32, u16)> {
        let mut listeners = vec![];
        for (pid, ports) in &self.ports {
            let own = ports.iter().filter(|(_, public)| **public == Some(port));
            listeners.extend(own.map(|(own, _)| (*pid, *own)));
        }
        listeners
    }

    /// The address other hosts know `remote` by. `None` if the connection stays inside a
    /// container. `own` stands in for "all addresses of this host".
    pub fn public_address(
        &self,
        network: u32,
        remote: SocketAddr,
        own: Option<IpAddr>,
    ) -> Option<SocketAddr> {
        let own = own.unwrap_or(Ipv4Addr::LOCALHOST.into());
        if remote.ip().is_loopback() && network != self.host_network {
            let port = self.host_port(network, remote.port())?;
            return Some(SocketAddr::new(own, port));
        }
        Some(match self.published.get(&remote) {
            Some(public) if public.ip().is_unspecified() => SocketAddr::new(own, public.port()),
            Some(public) => *public,
            None => remote,
        })
    }
}

/// Read on demand, since short-lived clients are gone before the next snapshot.
pub fn executable(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

fn network_of(pid: impl std::fmt::Display) -> io::Result<u32> {
    let inode = fs::metadata(format!("/proc/{pid}/ns/net"))?.ino();
    u32::try_from(inode).map_err(io::Error::other)
}

fn sockets(pid: u32) -> impl Iterator<Item = u64> {
    let descriptors = fs::read_dir(format!("/proc/{pid}/fd"));
    descriptors
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let target = fs::read_link(entry.path()).ok()?;
            let inode = target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?;
            inode.parse().ok()
        })
}

/// Port and socket inode of every listener in `/proc/<pid>/net/tcp` or `tcp6`.
fn listeners(table: &str) -> impl Iterator<Item = (u16, u64)> + '_ {
    const LISTEN: &str = "0A";
    table.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (_, port) = fields.get(1)?.rsplit_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        (*fields.get(3)? == LISTEN).then_some((port, fields.get(9)?.parse().ok()?))
    })
}

/// A network namespace's own IPv4 addresses, without loopback.
fn local_addresses(fib_trie: &str) -> Vec<IpAddr> {
    let (mut addresses, mut last) = (vec![], None);
    for line in fib_trie.lines().map(str::trim) {
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.parse::<IpAddr>().ok();
        } else if line.starts_with("/32 host LOCAL") {
            addresses.extend(last.filter(|ip| !ip.is_loopback() && !addresses.contains(ip)));
        }
    }
    addresses
}

/// Container and host address from the command line of a `docker-proxy`.
fn published(arguments: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let arguments: Vec<&str> = arguments
        .split(|b| *b == 0)
        .filter_map(|a| std::str::from_utf8(a).ok())
        .collect();
    let value = |name| {
        let position = arguments.iter().position(|a| *a == name)?;
        arguments.get(position + 1).copied()
    };
    let address = |ip, port| {
        let (ip, port): (IpAddr, u16) = (value(ip)?.parse().ok()?, value(port)?.parse().ok()?);
        Some(SocketAddr::new(ip, port))
    };
    (value("-proto")? == "tcp").then_some(())?;
    Some((
        address("-container-ip", "-container-port")?,
        address("-host-ip", "-host-port")?,
    ))
}

/// Container and host address of each TCP port the engine behind `socket` publishes, including
/// those without a `docker-proxy`: with Docker's userland proxy off, and with Podman.
fn engine_published(socket: &Path) -> io::Result<Vec<(SocketAddr, SocketAddr)>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(ENGINE_TIMEOUT))?;
    stream.set_write_timeout(Some(ENGINE_TIMEOUT))?;
    // HTTP/1.0, so the engine closes the connection after a body sent whole.
    stream.write_all(b"GET /containers/json HTTP/1.0\r\nHost: engine\r\n\r\n")?;
    let mut response = vec![];
    stream
        .take(MAX_ENGINE_RESPONSE)
        .read_to_end(&mut response)?;
    let published = containers(&response);
    published.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unexpected answer"))
}

/// Reads the engine's answer to `GET /containers/json`.
fn containers(response: &[u8]) -> Option<Vec<(SocketAddr, SocketAddr)>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Container {
        #[serde(default)]
        ports: Vec<Port>,
        network_settings: Option<Settings>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Settings {
        #[serde(default)]
        networks: HashMap<String, Network>,
    }
    #[derive(Deserialize)]
    struct Network {
        #[serde(rename = "IPAddress", default)]
        ipv4: String,
        #[serde(rename = "GlobalIPv6Address", default)]
        ipv6: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Port {
        #[serde(rename = "IP", default)]
        ip: String,
        private_port: u16,
        public_port: Option<u16>,
        #[serde(rename = "Type")]
        kind: String,
    }

    let body = memchr::memmem::find(response, b"\r\n\r\n")? + 4;
    let status = response.split(|b| *b == b' ').nth(1)?;
    if !response.starts_with(b"HTTP/1.") || status != b"200" {
        debug!(head = %String::from_utf8_lossy(&response[..body]), "container engine refused");
        return None;
    }
    let containers: Vec<Container> = serde_json::from_slice(&response[body..]).ok()?;
    let mut published = vec![];
    for container in containers {
        let networks = container
            .network_settings
            .map(|s| s.networks)
            .unwrap_or_default();
        let addresses: Vec<IpAddr> = networks
            .values()
            .flat_map(|n| [&n.ipv4, &n.ipv6])
            .filter_map(|ip| ip.parse().ok())
            .collect();
        for port in container.ports.iter().filter(|p| p.kind == "tcp") {
            let Some(public) = port.public_port else {
                continue;
            };
            let host = port.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            let host = SocketAddr::new(host, public);
            let inside = addresses
                .iter()
                .map(|ip| SocketAddr::new(*ip, port.private_port));
            published.extend(inside.map(|inside| (inside, host)));
        }
    }
    Some(published)
}

/// The PKCS#11 modules a process has loaded, as a program does whose key may live in a hardware
/// security module: OpenSSL's pkcs11 provider or engine, SoftHSM, or a vendor's Cryptoki library.
/// Paths are relative to the process's own root.
fn hardware_modules(maps: &str) -> BTreeSet<&str> {
    const MODULES: [&str; 4] = ["pkcs11", "cryptoki", "softhsm", "cknfast"];
    let paths = maps
        .lines()
        .filter_map(|l| l.split_once('/'))
        .map(|(_, p)| p);
    let module = |path: &&str| {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        MODULES.iter().any(|m| name.contains(m))
    };
    paths.filter(module).collect()
}

/// Every libcrypto contains its version as text: `OpenSSL 3.5.5 27 Jan 2026`.
fn openssl_version(libcrypto: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"OpenSSL ";
    memchr::memmem::find_iter(libcrypto, PREFIX).find_map(|at| {
        let rest = &libcrypto[at + PREFIX.len()..];
        let end = rest.iter().take(32).position(|b| *b == b' ')?;
        let version = std::str::from_utf8(&rest[..end]).ok()?;
        let mut characters = version.chars();
        let plausible = characters.next()?.is_ascii_digit()
            && version.contains('.')
            && characters.all(|c| c.is_ascii_alphanumeric() || ".-+~".contains(c));
        plausible.then(|| version.to_owned())
    })
}

/// Whether a process runs a program that asks for no dynamic loader.
fn is_static(pid: u32) -> io::Result<bool> {
    const PT_INTERP: u32 = 3;
    let mut file = File::open(format!("/proc/{pid}/exe"))?;
    let mut header = [0; 64];
    file.read_exact(&mut header)?;
    // 64-bit little-endian ELF, which is all the agent runs on.
    if header[..6] != *b"\x7fELF\x02\x01" {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let number = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let offset = u64::from_le_bytes(header[32..40].try_into().expect("8 bytes"));
    let (entry_size, entries) = (number(54), number(56));
    for entry in 0..entries {
        let mut kind = [0; 4];
        file.read_exact_at(&mut kind, offset.saturating_add(entry * entry_size))?;
        if u32::from_le_bytes(kind) == PT_INTERP {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
impl Snapshot {
    /// A host with one container: 172.18.0.2:8443 in network 2, published on port 8447.
    pub fn example() -> Self {
        let container = SocketAddr::from(([172, 18, 0, 2], 8443));
        Self {
            host_network: 1,
            ports: HashMap::from([(70, BTreeMap::from([(8443, Some(8447))]))]),
            published: HashMap::from([(container, ([0, 0, 0, 0], 8447).into())]),
            container_addresses: HashMap::from([(2, vec![container.ip()])]),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_files() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1\n\
            1: 0100007F:A000 0100007F:20FB 01 00000000:00000000 00:00000000 00000000     0        0 77 1\n";
        assert_eq!(listeners(table).collect::<Vec<_>>(), [(8443, 4242)]);

        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 127.0.0.1\n        /32 host LOCAL\n\
            \u{20}    |-- 172.18.0.2\n        /32 host LOCAL\n     |-- 172.18.255.255\n        /32 link BROADCAST\n";
        assert_eq!(local_addresses(trie), [IpAddr::from([172, 18, 0, 2])]);

        let proxy = "docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 8447 \
            -container-ip 172.18.0.2 -container-port 8443 ";
        let proxy = proxy.replace(' ', "\0");
        let expected = (
            ([172, 18, 0, 2], 8443).into(),
            ([127, 0, 0, 1], 8447).into(),
        );
        assert_eq!(published(proxy.as_bytes()), Some(expected));
        assert_eq!(published(b"docker-proxy\0-proto\0tcp\0-host-port"), None);

        // As Docker 29 answers, shortened: one published port, one only exposed, one over UDP.
        let engine = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[\
            {\"Ports\":[{\"IP\":\"127.0.0.1\",\"PrivatePort\":8443,\"PublicPort\":8447,\"Type\":\"tcp\"},\
            {\"PrivatePort\":9000,\"Type\":\"tcp\"},\
            {\"IP\":\"0.0.0.0\",\"PrivatePort\":53,\"PublicPort\":53,\"Type\":\"udp\"}],\
            \"NetworkSettings\":{\"Networks\":{\"app\":{\"IPAddress\":\"172.18.0.2\",\"GlobalIPv6Address\":\"\"}}}},\
            {\"Ports\":[{\"PrivatePort\":80,\"PublicPort\":8080,\"Type\":\"tcp\"}],\
            \"NetworkSettings\":{\"Networks\":{\"host\":{\"IPAddress\":\"\"}}}}]";
        assert_eq!(containers(engine), Some(vec![expected]));
        let refused = b"HTTP/1.0 403 Forbidden\r\n\r\n{\"message\":\"denied\"}";
        assert_eq!(containers(refused), None);

        let library = b"\0OpenSSL DH Method\0OpenSSL 3.5.5 27 Jan 2026\0";
        assert_eq!(openssl_version(library).as_deref(), Some("3.5.5"));
    }

    #[test]
    fn finds_its_own_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let snapshot = Snapshot::take(&Snapshot::default()).unwrap();
        assert!(snapshot.ports_of(std::process::id()).any(|p| p == port));
        assert_eq!(snapshot.servers[&port].link_type, LinkType::Unknown);
    }

    #[test]
    fn translates_container_addresses() {
        let snapshot = Snapshot::example();
        assert_eq!(snapshot.host_port(1, 443), Some(443));
        assert_eq!(snapshot.host_port(2, 8443), Some(8447));
        assert_eq!(snapshot.host_port(2, 9000), None);

        let own = Some(IpAddr::from([10, 0, 0, 1]));
        let public =
            |network, ip: [u8; 4], port| snapshot.public_address(network, (ip, port).into(), own);
        let service = Some(SocketAddr::from(([10, 0, 0, 1], 8447)));
        assert_eq!(public(2, [172, 18, 0, 2], 8443), service);
        assert_eq!(public(2, [127, 0, 0, 1], 8443), service);
        assert_eq!(public(2, [127, 0, 0, 1], 9000), None);
        let elsewhere = SocketAddr::from(([192, 0, 2, 7], 443));
        assert_eq!(public(2, [192, 0, 2, 7], 443), Some(elsewhere));
    }

    #[test]
    fn notices_a_hardware_key() {
        let line =
            |path: &str| format!("7f3a1c000000-7f3a1c021000 r-xp 00000000 08:20 1234   {path}\n");
        let openssl =
            line("/usr/lib/x86_64-linux-gnu/libssl.so.3") + "7ffd2e000000 rw-p 0 0 0  [stack]\n";
        assert!(hardware_modules(&openssl).is_empty());
        // p11-kit only reads the trust store.
        let p11_kit = openssl.clone() + &line("/usr/lib/x86_64-linux-gnu/libp11-kit.so.0");
        assert!(hardware_modules(&p11_kit).is_empty());
        for module in [
            "/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so",
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/safenet/lunaclient/lib/libCryptoki2_64.so",
            "/opt/nfast/toolkits/pkcs11/libcknfast.so (deleted)",
        ] {
            // Mapped in several parts, but one module.
            let maps = openssl.clone() + &line(module) + &line(module);
            assert_eq!(hardware_modules(&maps), BTreeSet::from([&module[1..]]));
        }
    }
}
