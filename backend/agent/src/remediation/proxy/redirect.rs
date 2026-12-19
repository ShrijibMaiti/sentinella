//! Puts the proxy in front of a service that keeps running untouched, with nftables rules.
//!
//! Clients keep using the same address and port, host firewalls still see that port, and open
//! connections stay with the service. `tproxy` only takes a connection while the proxy is
//! listening, so if the agent dies, clients reach the service directly again, unless the rules
//! are strict.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use tracing::debug;

/// Set on the proxy's own connections to the service, which must not come back to the proxy.
/// Both values stay clear of the mark bits Docker, Kubernetes and Tailscale use.
pub const BYPASS_MARK: u32 = 0x0a17;
const DIVERTED_MARK: u32 = 0x0a18;
/// Set on what the proxy itself sends to clients.
pub const ANSWER_MARK: u32 = 0x0a1a;
/// Set on the service's replies to the proxy, which are addressed to the client.
const REPLY_MARK: u32 = 0x0a19;
/// Routing table, and priority of the rule that leads to it.
const REPLY_TABLE: &str = "2583";

/// Sends connections for `port` on any address of this host to loopback port `proxy`.
/// Replaces earlier rules for the port in one step. `strict` refuses connections the proxy does
/// not take, rather than letting them reach the service.
pub fn install(port: u16, proxy: u16, strict: bool) -> io::Result<()> {
    keep_replies()?;
    let refuse = match strict {
        true => "tcp flags & (fin | syn | rst | ack) == syn reject with tcp reset",
        false => "",
    };
    // With br_netfilter, the kernel forgets about tproxy for packets that come in over a bridge, so
    // containers would reach the service. Hence no one but the proxy may accept a connection.
    let gate = match strict {
        true => format!(
            "chain gate {{
                type filter hook output priority mangle + 5; policy accept;
                tcp sport {port} tcp flags & (syn | ack) == syn | ack \
                    meta mark != {ANSWER_MARK} ct mark != {BYPASS_MARK} drop
            }}"
        ),
        false => String::new(),
    };
    // The nat chains rewrite an address to itself, which changes nothing but makes Docker's own
    // forwarding, which comes after, leave these connections alone.
    nft(&format!(
        "table inet sentinella_{port}
        delete table inet sentinella_{port}
        table inet sentinella_{port} {{
            chain divert {{
                type filter hook prerouting priority mangle; policy accept;
                meta mark {BYPASS_MARK} accept
                tcp dport {port} fib daddr type local goto service
            }}
            chain service {{
                meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:{proxy} \
                    meta mark set {DIVERTED_MARK} accept
                meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:{proxy} \
                    meta mark set {DIVERTED_MARK} accept
                {refuse}
            }}
            chain keep {{
                type nat hook prerouting priority dstnat - 10; policy accept;
                meta mark {DIVERTED_MARK} goto unchanged
            }}
            chain keep_local {{
                type nat hook output priority dstnat - 10; policy accept;
                meta mark {BYPASS_MARK} return
                tcp dport {port} fib daddr type local goto unchanged
            }}
            chain unchanged {{
                meta nfproto ipv4 dnat ip to ip daddr
                meta nfproto ipv6 dnat ip6 to ip6 daddr
            }}
            {gate}
        }}"
    ))
}

/// The proxy connects to the service from the client's address, so replies would leave for the
/// client. This keeps them on the host. It only concerns connections the proxy makes, and stays
/// when a port's own rules go, because open connections still need it.
fn keep_replies() -> io::Result<()> {
    // A client on the same bridge as the service, such as another container, would get the replies
    // without them passing through here. The service sees the host instead, as it does with Docker.
    nft(&format!(
        "table inet sentinella
        delete table inet sentinella
        table inet sentinella {{
            set neighbours {{
                type ipv4_addr . iface_index; size 65535; flags dynamic, timeout; timeout 1m;
            }}
            set neighbours6 {{
                type ipv6_addr . iface_index; size 65535; flags dynamic, timeout; timeout 1m;
            }}
            chain incoming {{
                type filter hook prerouting priority mangle + 5; policy accept;
                ct direction reply ct mark {BYPASS_MARK} meta mark set {REPLY_MARK} accept
                meta mark {DIVERTED_MARK} iif != lo update @neighbours {{ ip saddr . iif }}
                meta mark {DIVERTED_MARK} iif != lo update @neighbours6 {{ ip6 saddr . iif }}
            }}
            chain outgoing {{
                type route hook output priority mangle; policy accept;
                ct direction reply ct mark {BYPASS_MARK} meta mark set {REPLY_MARK} accept
                meta mark {BYPASS_MARK} ct mark set {BYPASS_MARK}
            }}
            chain to_neighbours {{
                type nat hook postrouting priority srcnat - 10; policy accept;
                meta mark {BYPASS_MARK} ip saddr . oif @neighbours masquerade
                meta mark {BYPASS_MARK} ip6 saddr . oif @neighbours6 masquerade
            }}
        }}"
    ))?;
    let mark = REPLY_MARK.to_string();
    for family in ["-4", "-6"] {
        let route = [
            family,
            "route",
            "replace",
            "local",
            "default",
            "dev",
            "lo",
            "table",
            REPLY_TABLE,
        ];
        let rule = [
            family,
            "rule",
            "add",
            "fwmark",
            &mark,
            "lookup",
            REPLY_TABLE,
            "pref",
            REPLY_TABLE,
        ];
        let result = run("ip", &route, "").and_then(|()| match run("ip", &rule, "") {
            Err(error) if error.to_string().contains("File exists") => Ok(()),
            result => result,
        });
        match result {
            Err(error) if family == "-6" => debug!(%error, "no IPv6 on this host"),
            result => result?,
        }
    }
    Ok(())
}

/// Does nothing if there are no rules for the port.
pub fn remove(port: u16) -> io::Result<()> {
    nft(&format!(
        "table inet sentinella_{port}
        delete table inet sentinella_{port}"
    ))
}

fn nft(rules: &str) -> io::Result<()> {
    run("nft", &["-f", "-"], rules)
}

fn run(program: &str, arguments: &[&str], input: &str) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(arguments)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run {program}: {e}")))?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // If it stops reading early, its own message says why.
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    let output = child.wait_with_output()?;
    match output.status.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
    }
}
