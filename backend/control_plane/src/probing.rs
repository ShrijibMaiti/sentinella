//! Which agent probes which host. Each agent probes its own; a host that runs no agent is probed by
//! a few agents, preferably from its own subnet, so the work does not grow with every agent added.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sentinella_types::scope::{ScopeEntry, ScopeManifest};
use uuid::Uuid;

/// Three missed heartbeats: the agent is taken to be gone, and others probe its host.
const GONE_AFTER: Duration = Duration::from_secs(90);
/// So that one agent that cannot reach a host is not the only one meant to.
const PROBERS: usize = 2;

/// When each agent last reported in.
#[derive(Debug, Default)]
pub struct Agents(Mutex<HashMap<Uuid, Instant>>);

impl Agents {
    /// Notes the heartbeat of `agent` and gives it the hosts it is to probe.
    pub fn heartbeat(&self, scope: &ScopeManifest, agent: Uuid) -> Vec<Uuid> {
        let mut seen = self.0.lock().expect("no panics while locked");
        let now = Instant::now();
        seen.insert(agent, now);
        seen.retain(|_, last| now.duration_since(*last) < GONE_AFTER);
        let live: BTreeSet<Uuid> = seen.keys().copied().collect();
        drop(seen);
        probe_hosts(scope, agent, &live)
    }
}

/// The hosts `agent` is to probe, given the agents that are `live`, itself included.
pub fn probe_hosts(scope: &ScopeManifest, agent: Uuid, live: &BTreeSet<Uuid>) -> Vec<Uuid> {
    let agents: Vec<&ScopeEntry> = scope
        .hosts
        .iter()
        .filter(|h| live.contains(&h.host_id))
        .collect();
    let mut hosts = vec![];
    for host in &scope.hosts {
        if host.host_id == agent {
            hosts.push(host.host_id);
            continue;
        }
        if live.contains(&host.host_id) {
            continue;
        }
        let near: Vec<&ScopeEntry> = agents.iter().copied().filter(|a| near(a, host)).collect();
        let mut candidates = match near.is_empty() {
            true => agents.clone(),
            false => near,
        };
        // Rendezvous hashing: the same agents keep a host while they live.
        candidates.sort_by_key(|a| {
            let mut hasher = DefaultHasher::new();
            (host.host_id, a.host_id).hash(&mut hasher);
            hasher.finish()
        });
        if candidates.iter().take(PROBERS).any(|a| a.host_id == agent) {
            hosts.push(host.host_id);
        }
    }
    hosts
}

/// Whether `agent` is on the subnet of `host`, or `host` on the agent's.
fn near(agent: &ScopeEntry, host: &ScopeEntry) -> bool {
    let within = |subnet: &Option<String>, addresses: &[IpAddr]| {
        let subnet = subnet.as_deref();
        subnet.is_some_and(|subnet| addresses.iter().any(|ip| in_subnet(subnet, *ip)))
    };
    within(&host.subnet, &agent.addresses) || within(&agent.subnet, &host.addresses)
}

/// For a subnet such as `10.0.0.0/24`. False for anything that is not one.
fn in_subnet(subnet: &str, address: IpAddr) -> bool {
    let Some((network, bits)) = subnet.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(bits)) = (network.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (network, address.to_canonical()) {
        (IpAddr::V4(network), IpAddr::V4(address)) if bits <= 32 => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if bits <= 128 => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    fn host(id: u128, address: [u8; 4], subnet: Option<&str>) -> ScopeEntry {
        ScopeEntry {
            host_id: Uuid::from_u128(id),
            fqdn: format!("host{id}.test"),
            subnet: subnet.map(str::to_owned),
            addresses: vec![address.into()],
            services: vec![],
            scan_paths: vec![],
        }
    }

    #[test]
    fn reads_subnets() {
        assert!(in_subnet("10.1.2.0/24", [10, 1, 2, 9].into()));
        assert!(!in_subnet("10.1.2.0/24", [10, 1, 3, 9].into()));
        assert!(in_subnet("0.0.0.0/0", [192, 0, 2, 1].into()));
        assert!(in_subnet("2001:db8::/32", "2001:db8:1::5".parse().unwrap()));
        assert!(in_subnet("10.0.0.0/8", "::ffff:10.9.9.9".parse().unwrap()));
        for broken in ["10.0.0.0", "10.0.0.0/33", "10.0.0.0/x", "eu-west"] {
            assert!(!in_subnet(broken, [10, 0, 0, 1].into()), "{broken}");
        }
    }

    #[test]
    fn divides_the_hosts_without_agents() {
        let scope = ScopeManifest {
            version: 1,
            issued_at: Utc::now(),
            expires_at: Utc::now(),
            hosts: vec![
                host(1, [10, 0, 0, 1], None),
                host(2, [10, 0, 1, 1], None),
                host(3, [10, 0, 2, 1], None),
                // Runs no agent, on the subnet of host 2 only.
                host(4, [10, 0, 1, 9], Some("10.0.1.0/24")),
                // Runs none either, on no subnet the agents are on.
                host(5, [192, 0, 2, 9], None),
            ],
        };
        let ids = |ids: &[u128]| {
            ids.iter()
                .map(|id| Uuid::from_u128(*id))
                .collect::<Vec<_>>()
        };
        let live: BTreeSet<Uuid> = ids(&[1, 2, 3]).into_iter().collect();
        let given: Vec<Vec<Uuid>> = ids(&[1, 2, 3])
            .iter()
            .map(|a| probe_hosts(&scope, *a, &live))
            .collect();

        for (agent, hosts) in ids(&[1, 2, 3]).iter().zip(&given) {
            assert_eq!(hosts.first(), Some(agent), "each agent probes its own host");
            assert!(!hosts.iter().any(|h| h != agent && live.contains(h)));
        }
        // Only the agent on its subnet probes host 4. Two of the three probe host 5.
        let probing = |host| {
            given
                .iter()
                .filter(|hosts| hosts.contains(&Uuid::from_u128(host)))
                .count()
        };
        assert!(given[1].contains(&Uuid::from_u128(4)));
        assert_eq!(probing(4), 1);
        assert_eq!(probing(5), PROBERS);

        // Once agent 2 is gone, others take its host, and host 4 too.
        let live: BTreeSet<Uuid> = ids(&[1, 3]).into_iter().collect();
        let given: Vec<Vec<Uuid>> = ids(&[1, 3])
            .iter()
            .map(|a| probe_hosts(&scope, *a, &live))
            .collect();
        let probing = |host| {
            given
                .iter()
                .filter(|hosts| hosts.contains(&Uuid::from_u128(host)))
                .count()
        };
        assert_eq!((probing(2), probing(4), probing(5)), (2, 2, 2));
    }
}
