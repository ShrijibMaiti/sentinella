//! Loads the shim into real servers. Needs `python3` and `openssl`, both with OpenSSL 3.5 or newer.

mod common;

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{entry, scope_key, sign_hosts, verify, Agent, Ca, Identity, Operator};
use rcgen::PKCS_ECDSA_P256_SHA256;
use rustls::NamedGroup;
use sentinella_agent::remediation::interposer::events::{self, Events, Outcome};
use sentinella_agent::remediation::interposer::{policy_byte, PORTS, SHIM};
use sentinella_agent::remediation::proxy::Policy;
use sentinella_proto::v1::RemediationClass;
use sentinella_types::remediation::State::*;
use sentinella_types::scope::ScopeService;
use sentinella_types::service::Proto;
use tokio::sync::watch;

/// What clients offer, and which they already send a key for.
const MODERN: &str = "*X25519MLKEM768:*X25519";
const RELUCTANT: &str = "*X25519:X25519MLKEM768";
const CLASSICAL: &str = "X25519";

const HYBRID: Option<&str> = Some("X25519MLKEM768");
const X25519: Option<&str> = Some("X25519");

/// The group that a client gets, if it gets any.
fn group(port: u16, offer: &str) -> Option<&'static str> {
    let output = Command::new("openssl")
        .args(["s_client", "-groups", offer, "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let output = String::from_utf8_lossy(&output.stdout);
    if output.contains("Negotiated TLS1.3 group: X25519MLKEM768") {
        return HYBRID;
    }
    output
        .contains("Peer Temp Key: X25519,")
        .then_some("X25519")
}

fn groups(port: u16) -> [Option<&'static str>; 3] {
    [MODERN, RELUCTANT, CLASSICAL].map(|offer| group(port, offer))
}

fn wait_for(port: u16) {
    let started = Instant::now();
    while group(port, MODERN).is_none() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{port} is down"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two ports, both with X25519 only. Python loads OpenSSL as a plugin, which hides it from others.
const SERVER: &str = "
import socket, ssl, sys, threading
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('a.crt', 'a.key')
context.set_ecdh_curve('X25519')
def serve(listener):
    while True:
        connection, _ = listener.accept()
        try: context.wrap_socket(connection, server_side=True).close()
        except OSError: pass
listeners = [socket.create_server(('127.0.0.1', int(port))) for port in sys.argv[1:]]
threads = [threading.Thread(target=serve, args=[l]) for l in listeners]
for thread in threads: thread.start()
";

/// Moves the bytes itself, like Apache and HAProxy, so that OpenSSL never sees the connection.
const BUFFERED_SERVER: &str = "
import asyncio, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('a.crt', 'a.key')
context.set_ecdh_curve('X25519')
async def serve():
    close = lambda reader, writer: writer.close()
    server = await asyncio.start_server(close, '127.0.0.1', int(sys.argv[1]), ssl=context)
    await server.serve_forever()
asyncio.run(serve())
";

/// Leaves the handshake to its first read, as servers that call SSL_set_accept_state and then
/// SSL_read may.
const LAZY_SERVER: &str = "
import socket, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('a.crt', 'a.key')
context.set_ecdh_curve('X25519')
listener = socket.create_server(('127.0.0.1', int(sys.argv[1])))
while True:
    connection, _ = listener.accept()
    try:
        tls = context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        tls.recv(1)
        tls.close()
    except OSError: pass
";

/// Starts a server with the shim and no policy. Returns the file that the shim follows.
fn start(source: &str, ports: &[u16], directory: &Path) -> (Server, File) {
    let file = |name: &str| directory.join(name);
    Identity::new(&PKCS_ECDSA_P256_SHA256).write(directory, "a");
    std::fs::write(file("preload.so"), SHIM).unwrap();
    std::fs::write(file("policy"), [0; PORTS]).unwrap();
    let server = Command::new("python3")
        .args(["-c", source])
        .args(ports.iter().map(u16::to_string))
        .current_dir(directory)
        .env("LD_PRELOAD", file("preload.so"))
        .stderr(Stdio::null())
        .spawn();
    let server = Server(server.unwrap());
    wait_for(ports[0]);
    let policies = File::options().write(true).open(file("policy"));
    (server, policies.unwrap())
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn a_server_that_hides_its_connections_follows_port_zero() {
    let directory = tempfile::tempdir().unwrap();
    let port = free_port();
    let (_server, policies) = start(BUFFERED_SERVER, &[port], directory.path());
    let set = |port: u16, policy| {
        let byte = [policy_byte(Some(policy))];
        policies.write_all_at(&byte, port.into()).unwrap();
    };
    set(port, Policy::Require);
    assert_eq!(groups(port), [X25519, X25519, X25519]);
    set(0, Policy::Offer);
    assert_eq!(groups(port), [HYBRID, X25519, X25519]);
    set(0, Policy::Require);
    assert_eq!(groups(port), [HYBRID, HYBRID, None]);
}

#[test]
fn reports_each_handshake_that_it_has_a_policy_for() {
    let directory = tempfile::tempdir().unwrap();
    let reports = directory.path().join("events");
    std::fs::write(&reports, [0; events::LEN]).unwrap();
    let port = free_port();
    // Waiting for it to start makes handshakes without a policy, which it leaves alone.
    let (_server, policies) = start(SERVER, &[port], directory.path());
    let mut events = Events::new(&File::open(&reports).unwrap()).unwrap();

    policies
        .write_all_at(&[policy_byte(Some(Policy::Offer))], port.into())
        .unwrap();
    assert_eq!(groups(port), [HYBRID, X25519, X25519]);
    policies
        .write_all_at(&[policy_byte(Some(Policy::Require))], port.into())
        .unwrap();
    assert_eq!(group(port, CLASSICAL), None);

    let (mut seen, started) = (vec![], Instant::now());
    while seen.len() < 4 && started.elapsed() < Duration::from_secs(10) {
        let (more, lost) = events.read();
        assert_eq!(lost, 0);
        seen.extend(more);
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen: Vec<_> = seen.iter().map(|s| (s.port, s.group, s.outcome)).collect();
    let (hybrid, x25519) = (Some(NamedGroup::X25519MLKEM768), Some(NamedGroup::X25519));
    assert_eq!(
        seen,
        [
            (port, hybrid, Outcome::Succeeded),
            (port, x25519, Outcome::Succeeded),
            (port, x25519, Outcome::Succeeded),
            (port, None, Outcome::Refused),
        ]
    );
}

#[test]
fn reports_a_handshake_that_a_read_finishes() {
    let directory = tempfile::tempdir().unwrap();
    let reports = directory.path().join("events");
    std::fs::write(&reports, [0; events::LEN]).unwrap();
    let port = free_port();
    let (_server, policies) = start(LAZY_SERVER, &[port], directory.path());
    let mut events = Events::new(&File::open(&reports).unwrap()).unwrap();

    policies
        .write_all_at(&[policy_byte(Some(Policy::Require))], port.into())
        .unwrap();
    assert_eq!(group(port, MODERN), HYBRID);
    assert_eq!(group(port, CLASSICAL), None);

    let (mut seen, started) = (vec![], Instant::now());
    while seen.len() < 2 && started.elapsed() < Duration::from_secs(10) {
        let (more, lost) = events.read();
        assert_eq!(lost, 0);
        seen.extend(more);
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen: Vec<_> = seen.iter().map(|s| (s.port, s.group, s.outcome)).collect();
    let hybrid = Some(NamedGroup::X25519MLKEM768);
    assert_eq!(
        seen,
        [
            (port, hybrid, Outcome::Succeeded),
            (port, None, Outcome::Refused)
        ]
    );
}

#[test]
fn a_running_server_follows_the_policy() {
    let directory = tempfile::tempdir().unwrap();
    let [port, other] = [free_port(), free_port()];
    let (_server, policies) = start(SERVER, &[port, other], directory.path());
    // The same process all the way, and only the port it is about.
    for (policy, expected) in [
        (None, [X25519, X25519, X25519]),
        (Some(Policy::Offer), [HYBRID, X25519, X25519]),
        (Some(Policy::Prefer), [HYBRID, HYBRID, X25519]),
        (Some(Policy::Require), [HYBRID, HYBRID, None]),
        (None, [X25519, X25519, X25519]),
    ] {
        let byte = [policy_byte(policy)];
        policies.write_all_at(&byte, port.into()).unwrap();
        assert_eq!(groups(port), expected, "{policy:?}");
        assert_eq!(group(other, MODERN), X25519, "{policy:?}");
    }
}

/// Removes the machine, and the images it loaded.
struct Machine(String);

impl Machine {
    fn run(&self, command: &str) -> String {
        sh(&format!("docker exec {} {command}", self.0))
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        sh(&format!("docker rm --force --volumes {}", self.0));
    }
}

fn sh(script: &str) -> String {
    let output = Command::new("bash")
        .args(["-o", "pipefail", "-ec", script])
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).trim().to_owned();
    assert!(output.status.success(), "{script}\n{text}");
    text
}

/// nginx under systemd on 8443 and 9443, and the testbed's nginx in Docker on 8444.
#[test]
#[ignore = "needs Docker, and the image of the testbed's nginx"]
fn migrates_nginx_and_back() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/machine");
    let itself = std::env::current_exe().unwrap();
    let (source, itself) = (source.display(), itself.display());
    sh(&format!(
        "docker build -q -t sentinella-test-machine {source}"
    ));
    let id = sh(&format!(
        "docker run --detach --privileged --cgroupns private --tmpfs /run \
         --volume /var/lib/docker --volume /var/lib/containerd \
         --volume {itself}:/test:ro sentinella-test-machine"
    ));
    let machine = Machine(id);
    machine.run("bash -c 'until docker info; do sleep 0.2; done'");
    let nginx = "sentinella-testbed-nginx-rsa2048";
    sh(&format!(
        "docker save {nginx} | docker exec -i {} docker load",
        machine.0
    ));
    machine.run(&format!(
        "docker run --detach --name web --publish 8444:8443 {nginx}"
    ));
    let output = machine.run("/test --ignored --exact in_a_machine --nocapture");
    assert!(output.contains("1 passed"), "{output}");
}

/// How to look at, and start again, a service without the agent.
struct Service {
    port: u16,
    pid: &'static str,
    restart: &'static str,
    /// Fails if there is nothing left to load the shim.
    hooked: &'static str,
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by migrates_nginx_and_back"]
async fn in_a_machine() {
    let (ca, directory) = (Ca::new(), tempfile::tempdir().unwrap());
    let mut host = entry(8443);
    host.addresses = vec![[127, 0, 0, 1].into()];
    host.services = [8443, 8444, 8445]
        .map(|port| ScopeService {
            port,
            proto: Proto::Tcp,
        })
        .into();
    let scope = verify(sign_hosts(&scope_key(), 1, vec![host]));
    let (scopes, receiver) = watch::channel(Some(scope.clone()));
    let operator = |port, class| Operator {
        ca: &ca,
        scope: scope.clone(),
        class,
        port,
    };
    let mut agent = Agent::start(&ca, directory.path(), receiver.clone()).await;

    for service in [
        Service {
            port: 8443,
            pid: "systemctl show --property MainPID nginx",
            restart: "systemctl restart nginx",
            hooked: "test -e /etc/systemd/system/nginx.service.d",
        },
        Service {
            port: 8444,
            pid: "docker inspect --format '{{.State.Pid}}' web",
            restart: "docker restart web",
            hooked: "docker exec web test -s /etc/ld.so.preload",
        },
    ] {
        let port = service.port;
        let o = operator(port, RemediationClass::Interposer);
        let hooked = || Command::new("sh").args(["-c", service.hooked]).status();
        let hooked = || hooked().unwrap().success();
        wait_for(port);
        let found = sh(service.pid);
        assert_eq!(groups(port), [X25519, X25519, X25519]);

        o.step(&agent, Discovered, Staged).await;
        assert_eq!((sh(service.pid), hooked()), (found.clone(), false));
        assert_eq!(groups(port), [X25519, X25519, X25519]);
        let proxy = operator(port, RemediationClass::Proxy);
        proxy
            .fail(&agent, Staged, Hybrid, Staged, "the other class")
            .await;

        // One restart, and none after that.
        o.step(&agent, Staged, Hybrid).await;
        let pid = sh(service.pid);
        assert_ne!(pid, found);
        // After the agent's own test connections have been passed on.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut handshakes = agent.handshakes();
        assert_eq!(groups(port), [HYBRID, X25519, X25519]);
        let mut reported = vec![];
        while reported.len() < 3 {
            let next = tokio::time::timeout(Duration::from_secs(5), handshakes.recv());
            let brokered = next.await.expect("the shim reports").unwrap();
            reported.push((brokered.port, brokered.group, brokered.failure));
        }
        let (hybrid, x25519) = (Some(NamedGroup::X25519MLKEM768), Some(NamedGroup::X25519));
        let succeeded = |group| (port, group, None);
        assert_eq!(reported, [hybrid, x25519, x25519].map(succeeded));
        o.step(&agent, Hybrid, PqcPreferred).await;
        assert_eq!(groups(port), [HYBRID, HYBRID, X25519]);
        o.step(&agent, PqcPreferred, ClassicalDeprecated).await;
        assert_eq!(groups(port), [HYBRID, HYBRID, None]);
        assert_eq!(sh(service.pid), pid);
        if port == 8443 {
            assert_eq!(group(9443, MODERN), X25519, "not in scope");
        }

        // It needs no agent, and outlives a restart of either.
        drop(agent);
        sh(service.restart);
        wait_for(port);
        assert_eq!(groups(port), [HYBRID, HYBRID, None]);
        agent = Agent::start(&ca, directory.path(), receiver.clone()).await;
        let pid = sh(service.pid);
        o.step(&agent, ClassicalDeprecated, ClassicalDeprecated)
            .await;
        assert_eq!(groups(port), [HYBRID, HYBRID, None]);

        // All the way back at once, and up again, with the shim still loaded.
        o.step(&agent, ClassicalDeprecated, Discovered).await;
        assert_eq!(groups(port), [X25519, X25519, X25519]);
        assert!(!hooked());
        o.step(&agent, Discovered, Staged).await;
        o.step(&agent, Staged, Hybrid).await;
        assert_eq!(groups(port), [HYBRID, X25519, X25519]);
        o.step(&agent, Hybrid, Discovered).await;
        assert_eq!(sh(service.pid), pid);
    }

    // A new container takes the place of one that was migrated. No one gets to miss that.
    let o = operator(8444, RemediationClass::Interposer);
    o.step(&agent, Discovered, Staged).await;
    o.step(&agent, Staged, Hybrid).await;
    agent.reports(8444, None).await;
    sh("docker rm --force web
        docker run --detach --name web --publish 8444:8443 sentinella-testbed-nginx-rsa2048");
    wait_for(8444);
    assert_eq!(groups(8444), [X25519, X25519, X25519]);
    scopes.send_modify(|_| {}); // has the agent look again
    agent.reports(8444, Some("is not protected")).await;
    o.step(&agent, Hybrid, Discovered).await;
    o.step(&agent, Discovered, Staged).await;
    o.step(&agent, Staged, Hybrid).await;
    agent.reports(8444, None).await;
    assert_eq!(groups(8444), [HYBRID, X25519, X25519]);

    // Something keeps the shim from being loaded. The service ends up as it was.
    sh("mkdir /etc/systemd/system/nginx.service.d
        printf '[Service]\\nEnvironment=LD_PRELOAD=\\n' > /etc/systemd/system/nginx.service.d/z.conf
        systemctl daemon-reload
        systemctl restart nginx");
    wait_for(8443);
    let o = operator(8443, RemediationClass::Interposer);
    o.step(&agent, Discovered, Staged).await;
    o.fail(&agent, Staged, Hybrid, Staged, "use the proxy")
        .await;
    wait_for(8443);
    assert_eq!(groups(8443), [X25519, X25519, X25519]);
    assert_eq!(sh("ls /etc/systemd/system/nginx.service.d"), "z.conf");

    // Nothing that could start this one again.
    let _listener = std::net::TcpListener::bind("127.0.0.1:8445").unwrap();
    let o = operator(8445, RemediationClass::Interposer);
    let why = "neither systemd nor Docker";
    o.fail(&agent, Discovered, Staged, Discovered, why).await;
}
