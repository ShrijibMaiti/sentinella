//! Gives a service with a dynamic OpenSSL 3.5 or newer a post-quantum key exchange from within,
//! by loading `preload.c` into it. Unlike with the proxy, nothing stands between the service and
//! its clients.
//!
//! Loading takes one restart of the service. From then on it follows a file, so that every further
//! step, and going back, applies to the next connection without one. It reports each handshake it
//! has a policy for in another file, which `events::Relay` follows.

pub mod events;

use std::ffi::CString;
use std::fs::{self, File, Permissions};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup};
use sentinella_types::service::{openssl_has_hybrid, LinkType};
use serde::{Deserialize, Serialize};
use tokio::time::sleep;

use super::proxy::{terminator, Error, Keys, Policy};
use super::run;
use crate::discovery::active_probe::PROBE_MARK;
use crate::discovery::processes::Snapshot;
use crate::scope::replace_file;

/// The compiled `preload.c`.
pub const SHIM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/preload.so"));
/// One byte per port, in the file the shim follows.
pub const PORTS: usize = 65536;
/// How long a service may take to answer after a restart.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Same values as in `preload.c`.
pub fn policy_byte(policy: Option<Policy>) -> u8 {
    match policy {
        None => 0,
        Some(Policy::Offer) => 1,
        Some(Policy::Prefer) => 2,
        Some(Policy::Require) => 3,
    }
}

/// What runs a service, and can start it again with the shim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Runner {
    /// The name of a unit.
    Systemd(String),
    /// The ID of a container.
    Docker(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    runner: Runner,
    /// As the service itself knows it, which in a container may differ from the published one.
    port: u16,
    /// Whether it is the only port that the service listens on.
    alone: bool,
}

impl Target {
    /// Finds what runs the service on `port`, if the shim can work there. Changes nothing.
    pub fn find(port: u16) -> Result<Self, Error> {
        let snapshot = Snapshot::take(&Snapshot::default())?;
        let listeners = snapshot.listeners(port);
        let (pid, own_port) = *listeners
            .first()
            .ok_or("no program on this host listens on that port")?;
        let runner = Runner::of(pid)?;
        for (other, port) in &listeners {
            if Runner::of(*other)? != runner || *port != own_port {
                return Err("several services share that port".into());
            }
            runner.check(*other)?;
        }
        let server = snapshot.servers.get(&port);
        let version = server.and_then(|s| s.openssl_version.as_deref());
        match server.map(|s| s.link_type) {
            Some(LinkType::Dynamic) if version.is_some_and(openssl_has_hybrid) => {}
            Some(LinkType::Dynamic) => {
                let version = version.unwrap_or("of an unknown version");
                return Err(format!("OpenSSL {version} has no X25519MLKEM768, 3.5 does").into());
            }
            _ => return Err("it does not use a dynamic OpenSSL".into()),
        }
        let mut ports = runner.processes()?.into_iter();
        let alone = ports.all(|pid| snapshot.own_ports(pid).all(|p| p == own_port));
        Ok(Self {
            runner,
            port: own_port,
            alone,
        })
    }

    /// Has connections follow `policy` from now on, or be as they were without one. Until the
    /// shim is loaded, this prepares the next start of the service.
    pub fn put(&self, policy: Option<Policy>) -> io::Result<()> {
        let byte = [policy_byte(policy)];
        if policy.is_some() {
            self.runner.install()?;
        }
        let in_use = match self.runner.open("policy", libc::O_RDWR) {
            Ok(file) => {
                file.write_all_at(&byte, self.port.into())?;
                if self.alone {
                    file.write_all_at(&byte, 0)?;
                }
                let mut all = vec![0; PORTS];
                file.read_exact_at(&mut all, 0)?;
                all.iter().any(|policy| *policy != 0)
            }
            // Never installed, or the container is down.
            Err(error) if policy.is_none() && error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        self.runner.hook(in_use)
    }

    /// Whether the running service has the shim, and the shim the right file.
    pub fn loaded(&self) -> bool {
        let directory = self.runner.directory();
        let (shim, policy) = (self.runner.shim(), format!("{directory}/policy"));
        let pids = self.runner.processes().unwrap_or_default().into_iter();
        let maps = pids.filter_map(|pid| fs::read_to_string(format!("/proc/{pid}/maps")).ok());
        let mut servers = maps.filter(|maps| maps.contains("/libssl.so")).peekable();
        // A file that was replaced shows up as `<path> (deleted)`. An old shim is fine.
        servers.peek().is_some()
            && servers.all(|maps| {
                maps.contains(&shim) && maps.lines().any(|line| line.ends_with(&policy))
            })
    }

    pub fn restart(&self) -> io::Result<()> {
        match &self.runner {
            Runner::Systemd(unit) => run("systemctl", &["restart", unit], ""),
            Runner::Docker(id) => run("docker", &["restart", id], ""),
        }
    }

    /// Repairs what other software may have changed, but never restarts the service unasked.
    pub fn keep(&self, policy: Option<Policy>) -> io::Result<()> {
        if policy.is_none() {
            return Ok(());
        }
        let repaired = self.put(policy);
        if self.runner.processes()?.is_empty() {
            return Err(io::Error::other(format!(
                "{} is not running, and whatever took its place is not protected: to migrate that, \
                 go back to discovered and stage it",
                self.runner.name()
            )));
        }
        repaired?;
        match self.loaded() {
            true => Ok(()),
            false => Err(io::Error::other(
                "the service runs without the shim, so repeat the last command to restart it",
            )),
        }
    }
}

impl Runner {
    fn of(pid: u32) -> Result<Self, Error> {
        let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        let namespace = |pid: &str| fs::metadata(format!("/proc/{pid}/ns/pid")).map(|m| m.ino());
        match parse_cgroup(&cgroups) {
            // Such as Podman's, whose containers are units too.
            Some(Self::Systemd(_)) if namespace(&pid.to_string())? != namespace("self")? => {
                Err("it runs in a container that is not Docker's".into())
            }
            Some(runner) => Ok(runner),
            None => Err("neither systemd nor Docker runs it".into()),
        }
    }

    /// Whether the shim can be loaded into this process next time.
    fn check(&self, pid: u32) -> Result<(), Error> {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
        if maps.contains("/ld-musl-") && matches!(self, Self::Docker(_)) {
            return Err("its container uses musl, which ignores /etc/ld.so.preload".into());
        }
        let libraries = maps.lines().filter_map(|l| l.find('/').map(|at| &l[at..]));
        let mut libraries: Vec<_> = libraries.filter(|l| l.contains("/libssl.so")).collect();
        libraries.sort_unstable();
        libraries.dedup();
        if libraries.len() > 1 {
            return Err("it uses several versions of OpenSSL at once".into());
        }
        let environment = fs::read(format!("/proc/{pid}/environ"))?;
        let mut variables = environment.split(|byte| *byte == 0);
        let preload = variables.find_map(|v| v.strip_prefix(b"LD_PRELOAD="));
        let preload = preload.map(String::from_utf8_lossy).unwrap_or_default();
        let configured = match self {
            Self::Systemd(_) => String::new(),
            Self::Docker(_) => self.read_hook()?,
        };
        for other in [&*preload, configured.trim()] {
            if !other.is_empty() && other != self.shim() {
                return Err(format!("it already preloads {other}").into());
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        match self {
            Self::Systemd(name) | Self::Docker(name) => name,
        }
    }

    /// Readable for every user, and where SELinux lets services load libraries from.
    fn directory(&self) -> String {
        format!("/usr/local/lib/sentinella-{}", self.name())
    }

    fn shim(&self) -> String {
        format!("{}/preload.so", self.directory())
    }

    fn processes(&self) -> io::Result<Vec<u32>> {
        let entries = fs::read_dir("/proc")?.flatten();
        let pids = entries.filter_map(|e| e.file_name().to_str()?.parse().ok());
        let own = |pid: &u32| {
            let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup"));
            cgroups.is_ok_and(|c| parse_cgroup(&c).as_ref() == Some(self))
        };
        Ok(pids.filter(own).collect())
    }

    /// One of the shim's files, as the service sees it.
    fn open(&self, name: &str, flags: i32) -> io::Result<File> {
        self.open_path(&format!("{}/{name}", self.directory()), flags)
    }

    fn open_path(&self, path: &str, flags: i32) -> io::Result<File> {
        let root = match self {
            Self::Systemd(_) => PathBuf::from("/"),
            Self::Docker(_) => {
                let running = self.processes()?.first().copied();
                let pid = running.ok_or(io::ErrorKind::NotFound)?;
                PathBuf::from(format!("/proc/{pid}/root"))
            }
        };
        open_inside(&root, path, flags)
    }

    fn read_hook(&self) -> io::Result<String> {
        match self.open_path("/etc/ld.so.preload", libc::O_RDONLY) {
            Ok(file) => io::read_to_string(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(error) => Err(error),
        }
    }

    /// Puts the shim, a file of policies and one for its reports where the service can find them.
    /// A file that is there already stays, because the running service may follow it.
    fn install(&self) -> io::Result<()> {
        let mut missing: Vec<(&str, &[u8])> = vec![];
        let current = self.open("preload.so", libc::O_RDONLY);
        let current = current.and_then(|mut file| {
            let mut content = vec![];
            io::Read::read_to_end(&mut file, &mut content).map(|_| content)
        });
        if !current.is_ok_and(|content| content == SHIM) {
            missing.push(("preload.so", SHIM));
        }
        let policies = self.open("policy", libc::O_RDONLY);
        let length = policies.and_then(|file| file.metadata()).map(|m| m.len());
        if !length.is_ok_and(|length| length == PORTS as u64) {
            missing.push(("policy", &[0; PORTS]));
        }
        let reports = self.open("events", libc::O_RDONLY);
        let length = reports.and_then(|file| file.metadata()).map(|m| m.len());
        if !length.is_ok_and(|length| length == events::LEN as u64) {
            missing.push(("events", &[0; events::LEN]));
        }
        if !missing.is_empty() {
            self.write(&self.directory(), &missing)?;
        }
        // Writable for the service, so that the shim in it can report, and for no one else.
        let reports = self.open("events", libc::O_RDONLY)?;
        std::os::unix::fs::fchown(&reports, Some(self.user()?), None)?;
        reports.set_permissions(Permissions::from_mode(0o600))
    }

    /// A user other than root if any of the service's processes runs as one, since root can open
    /// the file anyway, and processes that started as root keep what they opened then.
    fn user(&self) -> io::Result<u32> {
        let user = |pid: u32| {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            let ids = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
            ids.split_whitespace().nth(1)?.parse().ok()
        };
        Ok(self
            .processes()?
            .into_iter()
            .filter_map(user)
            .max()
            .unwrap_or(0))
    }

    /// Loads the shim when the service starts next, or no longer does.
    fn hook(&self, on: bool) -> io::Result<()> {
        match self {
            Self::Systemd(unit) => {
                let directory = PathBuf::from(format!("/etc/systemd/system/{unit}.d"));
                let file = directory.join("sentinella.conf");
                let content = format!(
                    "# Written by the Sentinella agent, which also removes it.\n\
                     [Service]\nEnvironment=LD_PRELOAD={}\n",
                    self.shim()
                );
                let current = fs::read_to_string(&file);
                match on {
                    true if current.is_ok_and(|c| c == content) => return Ok(()),
                    true => write_all(&directory, &[("sentinella.conf", content.as_bytes())])?,
                    false => {
                        match fs::remove_file(&file) {
                            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                            result => result?,
                        }
                        // Stays if the administrator has something in there as well.
                        let _ = fs::remove_dir(&directory);
                    }
                }
                run("systemctl", &["daemon-reload"], "")
            }
            Self::Docker(_) => {
                let running = !self.processes()?.is_empty();
                let line = match on {
                    true => self.shim() + "\n",
                    false => String::new(),
                };
                if running && self.read_hook()? == line {
                    return Ok(());
                }
                match self.write("/etc", &[("ld.so.preload", line.as_bytes())]) {
                    // Removed together with its container.
                    Err(e) if !on && e.to_string().contains("No such container") => Ok(()),
                    result => result,
                }
            }
        }
    }

    /// Writes files into a directory, as the service sees it.
    fn write(&self, directory: &str, files: &[(&str, &[u8])]) -> io::Result<()> {
        match self {
            Self::Systemd(_) => write_all(Path::new(directory), files),
            Self::Docker(id) => {
                let staging = PathBuf::from(self.directory());
                write_all(&staging, files)?;
                let from = format!("{}/.", staging.display());
                let result = run("docker", &["cp", &from, &format!("{id}:{directory}")], "");
                fs::remove_dir_all(&staging)?;
                result
            }
        }
    }
}

/// With permissions that do not depend on those the agent was started with.
fn write_all(directory: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    if !directory.exists() {
        fs::create_dir_all(directory)?;
        fs::set_permissions(directory, Permissions::from_mode(0o755))?;
    }
    for (name, content) in files {
        let path = directory.join(name);
        replace_file(&path, content)?;
        fs::set_permissions(&path, Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Resolves every link as a process with this root would. Otherwise a container could have the
/// agent write to the host's files.
fn open_inside(root: &Path, path: &str, flags: i32) -> io::Result<File> {
    let root = File::open(root)?;
    let path = CString::new(path)?;
    // SAFETY: all zeros is a valid `open_how`.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_IN_ROOT;
    // SAFETY: the pointers outlive the call, and the size is that of `how`.
    let file = unsafe {
        let size = std::mem::size_of_val(&how);
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            size,
        )
    };
    match i32::try_from(file) {
        // SAFETY: the kernel just gave us this descriptor, and no one else has it.
        Ok(file) if file >= 0 => Ok(unsafe { File::from_raw_fd(file) }),
        _ => Err(io::Error::last_os_error()),
    }
}

fn parse_cgroup(cgroups: &str) -> Option<Runner> {
    // `0::/path`, or with old versions of cgroups one line per controller.
    let mut paths = cgroups.lines().filter_map(|l| l.splitn(3, ':').nth(2));
    let path = paths.find(|path| *path != "/")?;
    let parts: Vec<&str> = path.split('/').collect();
    let mut scopes = parts.iter().filter_map(|part| part.strip_prefix("docker-"));
    let id = scopes.find_map(|part| part.strip_suffix(".scope"));
    let id = id.or_else(|| {
        let pair = parts.windows(2).find(|pair| pair[0] == "docker")?;
        Some(pair[1])
    });
    if let Some(id) = id {
        let valid = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
        return valid.then(|| Runner::Docker(id.to_owned()));
    }
    // Units of users belong to another systemd. The name ends up in paths and in a unit file.
    let unit = parts.iter().find(|part| part.ends_with(".service"))?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"@._-".contains(&b);
    (!path.starts_with("/user.slice") && unit.bytes().all(plain))
        .then(|| Runner::Systemd((*unit).to_owned()))
}

/// Connects as clients would, to see that the policy holds. Waits for the service if it was
/// `restarted`.
pub async fn check(
    service: SocketAddr,
    fqdn: &str,
    keys: &Keys,
    policy: Policy,
    restarted: bool,
) -> Result<(), Error> {
    let started = Instant::now();
    let modern = terminator::only(keys.clone(), Some(PROBE_MARK))?;
    let group = loop {
        match connect(service, fqdn, &modern).await {
            Ok(group) => break group,
            Err(_) if restarted && started.elapsed() < START_TIMEOUT => {
                sleep(Duration::from_millis(200)).await;
            }
            Err(error) => return Err(format!("a test connection failed: {error}").into()),
        }
    };
    if group != Some(NamedGroup::X25519MLKEM768) {
        return Err(format!("a test connection negotiated {group:?}, so use the proxy").into());
    }
    let classical = terminator::only_classical(keys.clone(), Some(PROBE_MARK))?;
    match (connect(service, fqdn, &classical).await, policy) {
        (Ok(_), Policy::Require) => Err("a classical client still got through".into()),
        (Err(error), Policy::Offer | Policy::Prefer) => {
            Err(format!("classical clients are cut off: {error}").into())
        }
        _ => Ok(()),
    }
}

async fn connect(
    service: SocketAddr,
    fqdn: &str,
    config: &ClientConfig,
) -> io::Result<Option<NamedGroup>> {
    let fqdn = ServerName::try_from(fqdn.to_owned()).ok();
    let mut result = Err(io::ErrorKind::InvalidInput.into());
    // Some servers refuse names they do not know, or clients that send none.
    for name in std::iter::once(ServerName::from(service.ip())).chain(fqdn) {
        let stream = terminator::connect(service, None).await?;
        result = terminator::handshake(config.clone(), name, stream).await;
        if result.is_ok() {
            break;
        }
    }
    let stream = result?;
    let group = stream.get_ref().1.negotiated_key_exchange_group();
    Ok(group.map(|group| group.name()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_runs_a_process() {
        let systemd = |unit: &str| Some(Runner::Systemd(unit.to_owned()));
        let id = "0123456789abcdef".repeat(4);
        let docker = Some(Runner::Docker(id.clone()));
        for (cgroup, runner) in [
            ("0::/system.slice/nginx.service\n", systemd("nginx.service")),
            (
                "0::/system.slice/system-pg.slice/pg@16-main.service/worker",
                systemd("pg@16-main.service"),
            ),
            (
                &format!("0::/system.slice/docker-{id}.scope"),
                docker.clone(),
            ),
            (&format!("12:pids:/docker/{id}\n0::/docker/{id}"), docker),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
                None,
            ),
            ("0::/user.slice/user-1000.slice/session-2.scope", None),
            (
                &format!("0::/kubepods.slice/cri-containerd-{id}.scope"),
                None,
            ),
            ("0::/system.slice/docker-..%2f.scope", None),
            ("0::/system.slice/odd%name.service", None),
            ("0::/", None),
        ] {
            assert_eq!(parse_cgroup(cgroup), runner, "{cgroup}");
        }
    }

    #[test]
    fn links_do_not_lead_out_of_a_container() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        let outside = directory.path().join("secret");
        fs::create_dir(&root).unwrap();
        fs::write(&outside, "host").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("absolute")).unwrap();
        std::os::unix::fs::symlink("../secret", root.join("relative")).unwrap();
        for link in ["/absolute", "/relative", "/../secret"] {
            let error = open_inside(&root, link, libc::O_RDWR).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound, "{link}");
        }
        fs::write(root.join("secret"), "container").unwrap();
        let file = open_inside(&root, "/relative", libc::O_RDONLY).unwrap();
        assert_eq!(io::read_to_string(file).unwrap(), "container");
    }
}
