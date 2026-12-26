//! Reads what the control plane stores. Runtime queries rather than `query!`, so the gateway
//! builds without a database or prepared query data.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use sentinella_types::finding::{Finding, HowFound};
use sentinella_types::remediation::{PlanItem, Policy, Remediation};
use sentinella_types::service::{GraphEdge, Host, Service};

use super::{EstateStore, FindingSummary, StoreError};
use crate::fixtures::{EstateHost, FindingDetail};

pub struct PgEstateStore {
    pool: PgPool,
}

impl PgEstateStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// A text column holding one of the wire enums.
fn parse<T: FromStr>(row: &PgRow, column: &str) -> Result<T, StoreError> {
    let text: String = row.try_get(column)?;
    text.parse()
        .map_err(|_| StoreError(format!("{column}: unknown value {text:?}")))
}

fn optional<T: FromStr>(row: &PgRow, column: &str) -> Result<Option<T>, StoreError> {
    match row.try_get::<Option<String>, _>(column)? {
        Some(_) => parse(row, column).map(Some),
        None => Ok(None),
    }
}

/// The columns `finding` reads, then the rest of the query: sqlx takes only literal SQL.
macro_rules! select_findings {
    ($rest:literal) => {
        concat!(
            "SELECT id, host_id, service_id, primitive, parameter, usage, location, how_found, ",
            "risk_level, remediation_class, risk_rationale FROM findings ",
            $rest
        )
    };
}

fn finding(row: &PgRow) -> Result<Finding, StoreError> {
    Ok(Finding {
        id: row.try_get("id")?,
        host_id: row.try_get("host_id")?,
        service_id: row.try_get("service_id")?,
        primitive: parse(row, "primitive")?,
        parameter: row.try_get("parameter")?,
        usage: parse(row, "usage")?,
        location: row.try_get("location")?,
        how_found: parse(row, "how_found")?,
        risk_level: optional(row, "risk_level")?,
        remediation_class: optional(row, "remediation_class")?,
    })
}

fn remediation(row: &PgRow) -> Result<Remediation, StoreError> {
    Ok(Remediation {
        id: row.try_get("id")?,
        service_id: row.try_get("service_id")?,
        class: parse(row, "class")?,
        state: parse(row, "state")?,
        updated_at: row.try_get("updated_at")?,
        closed_at: row.try_get("closed_at")?,
    })
}

#[async_trait]
impl EstateStore for PgEstateStore {
    async fn services(&self) -> Result<Vec<Service>, StoreError> {
        let query =
            "SELECT id, host_id, port, proto, link_type, tls_library, tls_library_version, \
                     key_in_hardware FROM services ORDER BY host_id, port, proto";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|row| {
                let port: i32 = row.try_get("port")?;
                Ok(Service {
                    id: row.try_get("id")?,
                    host_id: row.try_get("host_id")?,
                    port: u16::try_from(port).map_err(|_| StoreError(format!("port {port}")))?,
                    proto: parse(row, "proto")?,
                    link_type: parse(row, "link_type")?,
                    tls_library: row.try_get("tls_library")?,
                    tls_library_version: row.try_get("tls_library_version")?,
                    key_in_hardware: row.try_get("key_in_hardware")?,
                })
            })
            .collect()
    }

    /// A host was last seen when anything was last found on it.
    async fn estate(&self) -> Result<Vec<EstateHost>, StoreError> {
        let query = "SELECT h.id, h.fqdn, h.subnet, h.in_scope, \
                            GREATEST(h.last_seen, f.seen) AS last_seen, f.methods \
                     FROM hosts h LEFT JOIN ( \
                         SELECT host_id, max(last_seen) AS seen, \
                                array_agg(DISTINCT how_found) AS methods \
                         FROM findings GROUP BY host_id \
                     ) f ON f.host_id = h.id \
                     ORDER BY h.fqdn, h.id";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        let services = self.services().await?;
        rows.iter()
            .map(|row| {
                let host = Host {
                    id: row.try_get("id")?,
                    fqdn: row.try_get("fqdn")?,
                    subnet: row.try_get("subnet")?,
                    in_scope: row.try_get("in_scope")?,
                    last_seen: row.try_get::<Option<DateTime<Utc>>, _>("last_seen")?,
                };
                let methods: Option<Vec<String>> = row.try_get("methods")?;
                let how_found = methods
                    .unwrap_or_default()
                    .iter()
                    .map(|m| m.parse::<HowFound>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| StoreError(format!("how_found on host {}", host.id)))?;
                let own = services.iter().filter(|s| s.host_id == host.id).cloned();
                Ok(EstateHost {
                    services: own.collect(),
                    host,
                    how_found,
                })
            })
            .collect()
    }

    async fn graph_edges(&self) -> Result<Vec<GraphEdge>, StoreError> {
        let query = "SELECT from_host_id, from_service_id, to_addr, to_service_id, kx_group, \
                     sigalg, last_seen FROM graph_edges ORDER BY last_seen DESC";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|row| {
                Ok(GraphEdge {
                    from_host_id: row.try_get("from_host_id")?,
                    from_service_id: row.try_get("from_service_id")?,
                    to_addr: row.try_get("to_addr")?,
                    to_service_id: row.try_get("to_service_id")?,
                    group: row.try_get("kx_group")?,
                    sigalg: row.try_get("sigalg")?,
                    last_seen: row.try_get("last_seen")?,
                })
            })
            .collect()
    }

    async fn findings(
        &self,
        after: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<Finding>, StoreError> {
        let query = select_findings!("WHERE $1::uuid IS NULL OR id > $1 ORDER BY id LIMIT $2");
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(query)
            .bind(after)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(finding).collect()
    }

    async fn finding_count(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM findings")
            .fetch_one(&self.pool)
            .await?;
        Ok(count.unsigned_abs())
    }

    async fn finding_summary(&self) -> Result<FindingSummary, StoreError> {
        let query =
            "SELECT service_id, risk_level, remediation_class, count(*) AS n FROM findings \
                     GROUP BY service_id, risk_level, remediation_class";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        let groups = rows
            .iter()
            .map(|row| {
                let n: i64 = row.try_get("n")?;
                Ok((
                    row.try_get("service_id")?,
                    optional(row, "risk_level")?,
                    optional(row, "remediation_class")?,
                    n.unsigned_abs(),
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(FindingSummary::from_groups(groups))
    }

    async fn finding_detail(&self, id: Uuid) -> Result<Option<FindingDetail>, StoreError> {
        let query = select_findings!("WHERE id = $1");
        let row = sqlx::query(query)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| {
            Ok(FindingDetail {
                finding: finding(&row)?,
                risk_rationale: row.try_get("risk_rationale")?,
            })
        })
        .transpose()
    }

    async fn plan_items(&self) -> Result<Vec<PlanItem>, StoreError> {
        let query = "SELECT id, finding_id, owner, status, due FROM plan_items \
                     ORDER BY due NULLS LAST, id";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|row| {
                Ok(PlanItem {
                    id: row.try_get("id")?,
                    finding_id: row.try_get("finding_id")?,
                    owner: row.try_get("owner")?,
                    status: parse(row, "status")?,
                    due: row.try_get("due")?,
                })
            })
            .collect()
    }

    async fn remediations(&self) -> Result<Vec<Remediation>, StoreError> {
        let query = "SELECT id, service_id, class, state, updated_at, closed_at FROM remediations \
                     WHERE closed_at IS NULL ORDER BY updated_at DESC, id";
        let rows = sqlx::query(query).fetch_all(&self.pool).await?;
        rows.iter().map(remediation).collect()
    }

    async fn policy(&self, service_id: Uuid) -> Result<Option<Policy>, StoreError> {
        let query =
            "SELECT service_id, non_downgradable, set_by, set_at FROM policy WHERE service_id = $1";
        let row = sqlx::query(query)
            .bind(service_id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| {
            Ok(Policy {
                service_id: row.try_get("service_id")?,
                non_downgradable: row.try_get("non_downgradable")?,
                set_by: row.try_get("set_by")?,
                set_at: row.try_get("set_at")?,
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use sentinella_types::finding::RiskLevel;
    use sentinella_types::remediation::{PlanStatus, RemediationClass, State};

    const HOST: Uuid = Uuid::from_u128(1);
    const QUIET: Uuid = Uuid::from_u128(2);
    const SERVICE: Uuid = Uuid::from_u128(3);

    async fn exec(pool: &PgPool, sql: &'static str) {
        sqlx::query(sql).execute(pool).await.unwrap();
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn reads_what_the_control_plane_stores(pool: PgPool) {
        exec(
            &pool,
            "INSERT INTO hosts (id, fqdn, subnet, in_scope) VALUES \
             ('00000000-0000-0000-0000-000000000001', 'web.test', '10.0.0.0/24', true), \
             ('00000000-0000-0000-0000-000000000002', 'quiet.test', NULL, true)",
        )
        .await;
        exec(&pool, "INSERT INTO services (id, host_id, port, proto, link_type, tls_library, \
             tls_library_version, key_in_hardware) VALUES ('00000000-0000-0000-0000-000000000003', \
             '00000000-0000-0000-0000-000000000001', 443, 'tcp', 'dynamic', 'openssl', '3.0.13', false)").await;
        exec(
            &pool,
            "INSERT INTO findings (id, host_id, service_id, primitive, parameter, usage, \
             location, how_found, risk_level, risk_rationale, remediation_class, last_seen) VALUES \
             ('00000000-0000-0000-0000-00000000000b', '00000000-0000-0000-0000-000000000001', \
              '00000000-0000-0000-0000-000000000003', 'rsa', '2048', 'signature', 'web.test:443', \
              'active_probe', 'critical', 'too short', 'proxy', now() - interval '5 minutes'), \
             ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-000000000001', \
              NULL, 'ecdsa', NULL, 'signature', '/etc/ssl/key.pem', 'static_scan', NULL, NULL, \
              NULL, now() - interval '1 minute')",
        )
        .await;
        exec(&pool, "INSERT INTO remediations (id, service_id, class, state) VALUES \
             ('00000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000003', 'proxy', 'staged')").await;
        exec(
            &pool,
            "INSERT INTO remediations (service_id, class, closed_at) VALUES \
             ('00000000-0000-0000-0000-000000000003', 'proxy', now())",
        )
        .await;
        exec(
            &pool,
            "INSERT INTO plan_items (finding_id, status) VALUES \
             ('00000000-0000-0000-0000-00000000000a', 'open')",
        )
        .await;
        exec(
            &pool,
            "INSERT INTO policy (service_id, non_downgradable, set_by) VALUES \
             ('00000000-0000-0000-0000-000000000003', true, 'sneha')",
        )
        .await;
        exec(
            &pool,
            "INSERT INTO graph_edges (from_host_id, to_addr, to_service_id, kx_group, last_seen) \
             VALUES ('00000000-0000-0000-0000-000000000002', '10.0.0.5:443', \
             '00000000-0000-0000-0000-000000000003', 'X25519', now())",
        )
        .await;
        let store = PgEstateStore::new(pool);

        let estate = store.estate().await.unwrap();
        let [quiet, web] = estate.as_slice() else {
            panic!("{estate:?}")
        };
        assert_eq!((quiet.host.id, quiet.host.last_seen), (QUIET, None));
        assert!(quiet.services.is_empty() && quiet.how_found.is_empty());
        assert_eq!(web.host.id, HOST);
        assert_eq!(web.services.len(), 1);
        assert_eq!(web.how_found, [HowFound::ActiveProbe, HowFound::StaticScan]);
        let seen = Utc::now() - web.host.last_seen.unwrap();
        assert!(
            seen < Duration::minutes(2),
            "the newest finding's time, not the oldest"
        );

        assert_eq!(store.finding_count().await.unwrap(), 2);
        let first = store.findings(None, 1).await.unwrap();
        assert_eq!(first.len(), 1);
        let rest = store.findings(Some(first[0].id), 10).await.unwrap();
        assert_eq!(rest.len(), 1);
        assert!(first[0].id < rest[0].id);
        assert_eq!(rest[0].risk_level, Some(RiskLevel::Critical));
        assert_eq!(rest[0].remediation_class, Some(RemediationClass::Proxy));
        assert_eq!(first[0].service_id, None);

        let detail = store.finding_detail(rest[0].id).await.unwrap().unwrap();
        assert_eq!(detail.finding, rest[0]);
        assert_eq!(detail.risk_rationale.as_deref(), Some("too short"));
        let unscored = store.finding_detail(first[0].id).await.unwrap().unwrap();
        assert_eq!(unscored.risk_rationale, None);
        assert_eq!(store.finding_detail(Uuid::nil()).await.unwrap(), None);

        let summary = store.finding_summary().await.unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(
            (
                summary.by_risk["critical"],
                summary.by_risk["unscored"],
                summary.by_risk["low"]
            ),
            (1, 1, 0)
        );
        assert_eq!(
            summary.services.len(),
            1,
            "a finding with no service counts only in the totals"
        );
        let service = &summary.services[0];
        assert_eq!(
            (service.service_id, service.findings, service.risk),
            (SERVICE, 1, Some(RiskLevel::Critical))
        );
        assert_eq!(service.classes, [RemediationClass::Proxy]);

        let remediations = store.remediations().await.unwrap();
        assert_eq!(remediations.len(), 1, "closed ones are left out");
        assert_eq!(
            (remediations[0].state, remediations[0].service_id),
            (State::Staged, SERVICE)
        );

        let plan = store.plan_items().await.unwrap();
        assert_eq!((plan.len(), plan[0].status), (1, PlanStatus::Open));

        let policy = store.policy(SERVICE).await.unwrap().unwrap();
        assert!(policy.non_downgradable && policy.set_by == "sneha");
        assert_eq!(store.policy(QUIET).await.unwrap(), None);

        let edges = store.graph_edges().await.unwrap();
        assert_eq!((edges.len(), edges[0].to_service_id), (1, Some(SERVICE)));
    }
}
