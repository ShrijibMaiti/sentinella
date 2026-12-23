//! Postgres implementation of [`crate::findings::Store`].

use sentinella_types::finding::Finding;
use sentinella_types::remediation::Protection;
use sentinella_types::service::{GraphEdge, Service};
use sqlx::PgPool;
use tonic::async_trait;

use crate::findings::{Discovery, Store};

type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Store for PgStore {
    async fn record(&self, discovery: Discovery) -> Result<(), Error> {
        match discovery {
            Discovery::Service(service) => self.record_service(service).await,
            Discovery::Finding(finding) => self.record_finding(finding).await,
            Discovery::Connection(edge) => self.record_connection(edge).await,
            Discovery::Protection(protection) => self.record_protection(protection).await,
        }
    }
}

impl PgStore {
    async fn record_service(&self, s: Service) -> Result<(), Error> {
        sqlx::query!(
            r#"
            INSERT INTO services (id, host_id, port, proto, link_type, tls_library, tls_library_version)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (id) DO UPDATE SET
                link_type = EXCLUDED.link_type,
                tls_library = EXCLUDED.tls_library,
                tls_library_version = EXCLUDED.tls_library_version
            WHERE EXCLUDED.link_type <> 'unknown'
            "#,
            s.id,
            s.host_id,
            s.port as i32,
            s.proto.as_str(),
            s.link_type.as_str(),
            s.tls_library,
            s.tls_library_version,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_finding(&self, f: Finding) -> Result<(), Error> {
        sqlx::query!(
            r#"
            INSERT INTO findings (id, host_id, service_id, primitive, parameter, usage, location, how_found, last_seen)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
            ON CONFLICT (id) DO UPDATE SET
                host_id = EXCLUDED.host_id,
                service_id = EXCLUDED.service_id,
                primitive = EXCLUDED.primitive,
                parameter = EXCLUDED.parameter,
                usage = EXCLUDED.usage,
                location = EXCLUDED.location,
                how_found = EXCLUDED.how_found,
                last_seen = now()
            "#,
            f.id,
            f.host_id,
            f.service_id,
            f.primitive.as_str(),
            f.parameter,
            f.usage.as_str(),
            f.location,
            f.how_found.as_str(),
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_connection(&self, e: GraphEdge) -> Result<(), Error> {
        sqlx::query!(
            r#"
            INSERT INTO graph_edges (from_host_id, from_service_id, to_addr, to_service_id, kx_group, sigalg, last_seen)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (from_host_id, from_service_id, to_addr)
            DO UPDATE SET
                to_service_id = EXCLUDED.to_service_id,
                kx_group = COALESCE(EXCLUDED.kx_group, graph_edges.kx_group),
                sigalg = COALESCE(EXCLUDED.sigalg, graph_edges.sigalg),
                last_seen = GREATEST(EXCLUDED.last_seen, graph_edges.last_seen)
            "#,
            e.from_host_id,
            e.from_service_id,
            e.to_addr,
            e.to_service_id,
            e.group,
            e.sigalg,
            e.last_seen,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// One row per service, fully replaced each time: unlike the other
    /// Discovery variants, a Protection report is not merged with the
    /// previous one, it supersedes it entirely.
    async fn record_protection(&self, p: Protection) -> Result<(), Error> {
        sqlx::query!(
            r#"
            INSERT INTO protection (service_id, remediation_id, state, problem, checked_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (service_id) DO UPDATE SET
                remediation_id = EXCLUDED.remediation_id,
                state = EXCLUDED.state,
                problem = EXCLUDED.problem,
                checked_at = EXCLUDED.checked_at
            "#,
            p.service_id,
            p.remediation_id,
            p.state.as_str(),
            p.problem,
            p.checked_at,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinella_types::finding::{HowFound, Primitive, Usage};
    use sentinella_types::id::{finding_id, service_id};
    use sentinella_types::service::{LinkType, Proto};
    use sqlx::PgPool;
    use uuid::Uuid;

    async fn setup(pool: &PgPool, host_id: Uuid) {
        sqlx::query!(
            "INSERT INTO hosts (id, fqdn, in_scope) VALUES ($1, $2, true) ON CONFLICT DO NOTHING",
            host_id,
            format!("{host_id}.test"),
        )
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test(migrations = "../migrations")]
    #[ignore = "requires a live Postgres server; not available in CI"]
    async fn edge_without_service_upserts_to_one_row(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let edge = GraphEdge {
            from_host_id: host_id,
            from_service_id: None,
            to_addr: "10.0.0.5:443".into(),
            to_service_id: None,
            group: Some("x25519".into()),
            sigalg: None,
            last_seen: Utc::now(),
        };

        store
            .record(Discovery::Connection(edge.clone()))
            .await
            .unwrap();
        let mut edge2 = edge.clone();
        edge2.group = None;
        edge2.last_seen = edge.last_seen + chrono::Duration::seconds(60);
        store.record(Discovery::Connection(edge2)).await.unwrap();

        let rows = sqlx::query!(
            "SELECT kx_group, last_seen FROM graph_edges WHERE from_host_id = $1 AND from_service_id IS NULL AND to_addr = $2",
            host_id,
            "10.0.0.5:443",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(
            rows.len(),
            1,
            "should upsert to a single row, not duplicate"
        );
        assert_eq!(
            rows[0].kx_group.as_deref(),
            Some("x25519"),
            "kx_group must not downgrade to null"
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    #[ignore = "requires a live Postgres server; not available in CI"]
    async fn dynamic_openssl_then_probe_then_static(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let id = service_id(host_id, 443, Proto::Tcp);

        store
            .record(Discovery::Service(Service {
                key_in_hardware: false,
                id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Dynamic,
                tls_library: Some("openssl".into()),
                tls_library_version: Some("3.5.0".into()),
            }))
            .await
            .unwrap();

        store
            .record(Discovery::Service(Service {
                key_in_hardware: false,
                id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Unknown,
                tls_library: None,
                tls_library_version: None,
            }))
            .await
            .unwrap();

        let row = sqlx::query!(
            "SELECT link_type, tls_library, tls_library_version FROM services WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row.link_type, "dynamic",
            "a probe must not overwrite a known link_type"
        );
        assert_eq!(row.tls_library.as_deref(), Some("openssl"));

        store
            .record(Discovery::Service(Service {
                key_in_hardware: false,
                id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Static,
                tls_library: None,
                tls_library_version: None,
            }))
            .await
            .unwrap();

        let row = sqlx::query!(
            "SELECT link_type, tls_library FROM services WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row.link_type, "static",
            "a real agent observation must replace link_type"
        );
        assert_eq!(
            row.tls_library, None,
            "a real agent observation replaces even to no library"
        );

        let _ = finding_id(
            host_id,
            Some(id),
            Primitive::Rsa,
            None,
            Usage::Unknown,
            "x",
            HowFound::ActiveProbe,
        );
    }
}
