//! Puts the proxy in front of a service that keeps running untouched, with nftables rules.
//!
//! Clients keep using the same address and port, host firewalls still see that port, and open
//! connections stay with the service. `tproxy` only takes a connection while the proxy is
//! listening, so if the agent dies, clients reach the service directly again, unless the rules
//! are strict.

use std::io::{self, Write};
use std::process::{Command, Stdio};

/// Set on the proxy's own connections to the service, which must not come back to the proxy.
/// Both values stay clear of the mark bits Docker, Kubernetes and Tailscale use.
pub const BYPASS_MARK: u32 = 0x0a17;
const DIVERTED_MARK: u32 = 0x0a18;

/// Sends connections for `port` on any address of this host to loopback port `proxy`.
/// Replaces earlier rules for the port in one step. `strict` refuses connections the proxy does
/// not take, rather than letting them reach the service.
pub fn install(port: u16, proxy: u16, strict: bool) -> io::Result<()> {
    let refuse = match strict {
        true => "tcp flags & (fin | syn | rst | ack) == syn reject with tcp reset",
        false => "",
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
        }}"
    ))
}

/// Does nothing if there are no rules for the port.
pub fn remove(port: u16) -> io::Result<()> {
    nft(&format!(
        "table inet sentinella_{port}
        delete table inet sentinella_{port}"
    ))
}

fn nft(rules: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run nft: {e}")))?;
    let mut input = child.stdin.take().expect("stdin is piped");
    // If nft stops reading early, its own message says why.
    let _ = input.write_all(rules.as_bytes());
    drop(input);
    let output = child.wait_with_output()?;
    match output.status.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!(
            "nft refused the rules: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
    }
}
