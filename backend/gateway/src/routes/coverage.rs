use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use sentinella_types::finding::HowFound;

use crate::auth::token::AuthClaims;
use crate::errors::ApiError;
use crate::fixtures::EstateHost;
use crate::store::EstateStore;

/// Agents rescan every hour, so a host with nothing new for two hours has lost its agent or scan.
const STALE: Duration = Duration::hours(2);

#[derive(Debug, PartialEq, Serialize)]
pub struct CoverageByMethod {
    pub method: HowFound,
    pub covered_assets: u64,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct CoverageGap {
    pub host_id: uuid::Uuid,
    /// `never_seen`: nothing was ever found on it. `stale_scan`: nothing for two hours.
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct CoverageResponse {
    pub total_assets: u64,
    pub covered_assets: u64,
    pub coverage_pct: f64,
    pub by_method: Vec<CoverageByMethod>,
    pub blind_spots: Vec<CoverageGap>,
    pub generated_at: DateTime<Utc>,
}

/// `GET /api/coverage`: of the hosts in scope, those seen lately, and by which methods.
pub async fn get_coverage(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<CoverageResponse>, (StatusCode, Json<ApiError>)> {
    Ok(Json(coverage(&store.estate().await?, Utc::now())))
}

fn coverage(estate: &[EstateHost], now: DateTime<Utc>) -> CoverageResponse {
    let in_scope: Vec<&EstateHost> = estate.iter().filter(|h| h.host.in_scope).collect();
    let blind_spots: Vec<CoverageGap> = in_scope
        .iter()
        .filter_map(|h| {
            let reason = match h.host.last_seen {
                None => "never_seen",
                Some(seen) if now - seen > STALE => "stale_scan",
                Some(_) => return None,
            };
            Some(CoverageGap {
                host_id: h.host.id,
                reason,
            })
        })
        .collect();
    let total = in_scope.len() as u64;
    let covered = total - blind_spots.len() as u64;
    let methods = [
        HowFound::Ebpf,
        HowFound::ActiveProbe,
        HowFound::StaticScan,
        HowFound::BuildTime,
    ];
    CoverageResponse {
        total_assets: total,
        covered_assets: covered,
        coverage_pct: if total == 0 {
            0.0
        } else {
            covered as f64 * 100.0 / total as f64
        },
        by_method: methods
            .into_iter()
            .map(|method| CoverageByMethod {
                method,
                covered_assets: in_scope
                    .iter()
                    .filter(|h| h.how_found.contains(&method))
                    .count() as u64,
            })
            .collect(),
        blind_spots,
        generated_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinella_types::service::Host;
    use uuid::Uuid;

    fn host(
        id: u128,
        in_scope: bool,
        seen: Option<Duration>,
        how_found: Vec<HowFound>,
    ) -> EstateHost {
        let now = DateTime::<Utc>::UNIX_EPOCH + Duration::days(1);
        EstateHost {
            host: Host {
                id: Uuid::from_u128(id),
                fqdn: format!("{id}.test"),
                subnet: None,
                in_scope,
                last_seen: seen.map(|ago| now - ago),
            },
            services: vec![],
            how_found,
        }
    }

    #[test]
    fn counts_hosts_in_scope_seen_lately() {
        let now = DateTime::<Utc>::UNIX_EPOCH + Duration::days(1);
        let estate = [
            host(
                1,
                true,
                Some(Duration::minutes(5)),
                vec![HowFound::Ebpf, HowFound::ActiveProbe],
            ),
            host(
                2,
                true,
                Some(Duration::hours(3)),
                vec![HowFound::ActiveProbe],
            ),
            host(3, true, None, vec![]),
            host(4, false, Some(Duration::minutes(1)), vec![HowFound::Ebpf]),
        ];
        let c = coverage(&estate, now);
        assert_eq!((c.total_assets, c.covered_assets), (3, 1));
        assert!((c.coverage_pct - 100.0 / 3.0).abs() < 1e-9);
        let count = |method| {
            c.by_method
                .iter()
                .find(|m| m.method == method)
                .unwrap()
                .covered_assets
        };
        assert_eq!(
            count(HowFound::Ebpf),
            1,
            "the host out of scope is not counted"
        );
        assert_eq!(count(HowFound::ActiveProbe), 2);
        assert_eq!(count(HowFound::StaticScan), 0);
        let gap = |id, reason| CoverageGap {
            host_id: Uuid::from_u128(id),
            reason,
        };
        assert_eq!(c.blind_spots, [gap(2, "stale_scan"), gap(3, "never_seen")]);
    }

    #[test]
    fn an_empty_scope_covers_nothing() {
        let c = coverage(&[], Utc::now());
        assert_eq!((c.total_assets, c.coverage_pct), (0, 0.0));
    }
}
