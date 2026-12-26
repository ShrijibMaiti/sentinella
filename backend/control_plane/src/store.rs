//! Postgres implementation of [`crate::findings::Store`].

use chrono::{DateTime, Utc};
use sentinella_types::event::MigrationEvent;
use sentinella_types::finding::Finding;
use sentinella_types::id::service_id;
use sentinella_types::remediation::{Protection, Remediation, RemediationClass, State};
use sentinella_types::scope::ScopeManifest;
use sentinella_types::service::Proto;
use sentinella_types::service::{GraphEdge, Service};
use sqlx::PgPool;
use tonic::async_trait;
use uuid::Uuid;

use crate::findings::{Discovery, Store};
use crate::risk::scorer;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct PgStore {
    pool: PgPool,
}

/// An open remediation, with what an agent needs to carry out a command for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub remediation: Remediation,
    pub host_id: Uuid,
    pub port: u16,
    pub proto: Proto,
    pub non_downgradable: bool,
}

type TargetRow = (
    Uuid,
    Uuid,
    String,
    String,
    DateTime<Utc>,
    Uuid,
    i32,
    String,
    bool,
);

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn target(&self, remediation_id: Uuid) -> Result<Option<Target>, Error> {
        let row: Option<TargetRow> = sqlx::query_as(
            "SELECT r.id, r.service_id, r.class, r.state, r.updated_at, s.host_id, s.port, s.proto,
                    COALESCE(p.non_downgradable, false)
             FROM remediations r
             JOIN services s ON s.id = r.service_id
             LEFT JOIN policy p ON p.service_id = r.service_id
             WHERE r.id = $1 AND r.closed_at IS NULL",
        )
        .bind(remediation_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, service_id, class, state, updated_at, host_id, port, proto, strict)) = row
        else {
            return Ok(None);
        };
        Ok(Some(Target {
            remediation: Remediation {
                id,
                service_id,
                class: class.parse()?,
                state: state.parse()?,
                updated_at,
                closed_at: None,
            },
            host_id,
            port: port.try_into()?,
            proto: proto.parse()?,
            non_downgradable: strict,
        }))
    }

    /// The service's currently open remediation, if it has one. Read-only lookup;
    /// does not create or modify anything. (Renamed from `main`'s `open_remediation`
    /// during the cbom-export merge to avoid colliding with the write-and-return-id
    /// method of the same name below — see HANDOVER_CBOM_2026-12-26.md.)
    pub async fn current_remediation(&self, service_id: Uuid) -> Result<Option<Uuid>, Error> {
        let query = "SELECT id FROM remediations WHERE service_id = $1 AND closed_at IS NULL";
        let id = sqlx::query_scalar(query).bind(service_id);
        Ok(id.fetch_optional(&self.pool).await?)
    }

    /// After an agent answered a command: where it left the service, and the service's policy if
    /// the command changed it. Safe to repeat.
    pub async fn record_command(
        &self,
        event: &MigrationEvent,
        policy_changed: bool,
    ) -> Result<(), Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE remediations SET state = $2, updated_at = $3 WHERE id = $1")
            .bind(event.remediation_id)
            .bind(event.to.as_str())
            .bind(event.at)
            .execute(&mut *tx)
            .await?;
        if policy_changed {
            sqlx::query(
                "INSERT INTO policy (service_id, non_downgradable, set_by, set_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (service_id) DO UPDATE SET
                     non_downgradable = EXCLUDED.non_downgradable,
                     set_by = EXCLUDED.set_by,
                     set_at = EXCLUDED.set_at",
            )
            .bind(event.service_id)
            .bind(event.non_downgradable)
            .bind(&event.actor)
            .bind(event.at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Opens a new active remediation for a service, or returns the existing
    /// active one if there already is one (the unique partial index on
    /// `service_id WHERE closed_at IS NULL` makes this safe to call more than
    /// once for the same service).
    pub async fn open_remediation(
        &self,
        service_id: Uuid,
        class: RemediationClass,
    ) -> Result<Uuid, Error> {
        let row = sqlx::query!(
            r#"
            INSERT INTO remediations (service_id, class)
            VALUES ($1, $2)
            ON CONFLICT (service_id) WHERE closed_at IS NULL
            DO UPDATE SET class = EXCLUDED.class
            RETURNING id
            "#,
            service_id,
            class.as_str(),
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(row.id)
    }

    /// Advances (or rolls back to) a state for an existing remediation.
    pub async fn update_remediation_state(
        &self,
        remediation_id: Uuid,
        state: State,
    ) -> Result<(), Error> {
        sqlx::query!(
            "UPDATE remediations SET state = $1, updated_at = now() WHERE id = $2",
            state.as_str(),
            remediation_id,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Closes a remediation once it's done (or superseded), freeing the service
    /// up for a future remediation to open against it.
    pub async fn close_remediation(&self, remediation_id: Uuid) -> Result<(), Error> {
        sqlx::query!(
            "UPDATE remediations SET closed_at = now() WHERE id = $1",
            remediation_id,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Seeds `hosts` and `services` from a verified scope manifest, so that every
    /// foreign key a later Discovery references already exists before any agent
    /// can reach the control plane. Idempotent: call it once per start, right
    /// after the manifest is loaded. A host dropped from the manifest is marked
    /// `in_scope = false` rather than deleted, because findings still reference it.
    pub async fn seed_from_manifest(&self, manifest: &ScopeManifest) -> Result<(), Error> {
        let mut tx = self.pool.begin().await?;

        let host_ids: Vec<Uuid> = manifest.hosts.iter().map(|h| h.host_id).collect();
        sqlx::query!(
            "UPDATE hosts SET in_scope = false WHERE in_scope AND NOT (id = ANY($1))",
            &host_ids,
        )
        .execute(&mut *tx)
        .await?;

        for entry in &manifest.hosts {
            sqlx::query!(
                r#"
                INSERT INTO hosts (id, fqdn, subnet, in_scope)
                VALUES ($1, $2, $3, true)
                ON CONFLICT (id) DO UPDATE SET
                    fqdn = EXCLUDED.fqdn,
                    subnet = EXCLUDED.subnet,
                    in_scope = true
                "#,
                entry.host_id,
                entry.fqdn,
                entry.subnet,
            )
            .execute(&mut *tx)
            .await?;

            for service in &entry.services {
                let id = service_id(entry.host_id, service.port, service.proto);
                sqlx::query!(
                    r#"
                    INSERT INTO services (id, host_id, port, proto, link_type, key_in_hardware)
                    VALUES ($1, $2, $3, $4, 'unknown', false)
                    ON CONFLICT (id) DO NOTHING
                    "#,
                    id,
                    entry.host_id,
                    service.port as i32,
                    service.proto.as_str(),
                )
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        Ok(())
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
            INSERT INTO services (id, host_id, port, proto, link_type, tls_library, tls_library_version, key_in_hardware)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (id) DO UPDATE SET
                link_type = EXCLUDED.link_type,
                tls_library = EXCLUDED.tls_library,
                tls_library_version = EXCLUDED.tls_library_version,
                key_in_hardware = EXCLUDED.key_in_hardware
            WHERE EXCLUDED.link_type <> 'unknown' OR EXCLUDED.key_in_hardware
            "#,
            s.id,
            s.host_id,
            s.port as i32,
            s.proto.as_str(),
            s.link_type.as_str(),
            s.tls_library,
            s.tls_library_version,
            s.key_in_hardware,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_finding(&self, f: Finding) -> Result<(), Error> {
        let service = match f.service_id {
            Some(id) => self.load_service(id).await?,
            None => None,
        };
        let (risk_level, _reason) = scorer::risk_level(&f);
        let remediation_class = RemediationClass::for_finding(&f, service.as_ref());

        sqlx::query!(
            r#"
            INSERT INTO findings (id, host_id, service_id, primitive, parameter, usage, location, how_found, risk_level, remediation_class, last_seen)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
            ON CONFLICT (id) DO UPDATE SET
                host_id = EXCLUDED.host_id,
                service_id = EXCLUDED.service_id,
                primitive = EXCLUDED.primitive,
                parameter = EXCLUDED.parameter,
                usage = EXCLUDED.usage,
                location = EXCLUDED.location,
                how_found = EXCLUDED.how_found,
                risk_level = EXCLUDED.risk_level,
                remediation_class = EXCLUDED.remediation_class,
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
            risk_level.as_str(),
            remediation_class.map(RemediationClass::as_str),
        )
        .execute(&self.pool)
        .await?;
        self.open_work(f.id, f.service_id, remediation_class).await
    }

    /// Gives a finding that needs fixing somewhere to be tracked: a remediation of its service, or
    /// a plan item when no agent can fix it. A service has one open remediation; the interposer
    /// wins over the proxy, as the testbed expects of nginx, but only before it is staged.
    ///
    /// This is the automatic path (called from `record_finding`/`backfill_scores`); it is
    /// separate from, and uses a different upsert than, the explicit `open_remediation(service,
    /// class)` above, which a caller (e.g. the orchestrator) can invoke directly. Both write to
    /// the same `remediations` table and respect the same partial unique index, so they can't
    /// conflict with each other at the data level.
    async fn open_work(
        &self,
        finding: Uuid,
        service: Option<Uuid>,
        class: Option<RemediationClass>,
    ) -> Result<(), Error> {
        match (class, service) {
            (None, _) => {}
            (Some(RemediationClass::Plan), _) | (Some(_), None) => {
                sqlx::query(
                    "INSERT INTO plan_items (finding_id) VALUES ($1) \
                     ON CONFLICT (finding_id) DO NOTHING",
                )
                .bind(finding)
                .execute(&self.pool)
                .await?;
            }
            (Some(class), Some(service)) => {
                sqlx::query(
                    "INSERT INTO remediations (service_id, class) VALUES ($1, $2) \
                     ON CONFLICT (service_id) WHERE closed_at IS NULL DO UPDATE \
                     SET class = EXCLUDED.class, updated_at = now() \
                     WHERE remediations.state = 'discovered' AND EXCLUDED.class = 'interposer' \
                       AND remediations.class <> 'interposer'",
                )
                .bind(service)
                .bind(class.as_str())
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    /// Loads a [`Service`] as last reported, for scoring a finding that references it.
    async fn load_service(&self, id: Uuid) -> Result<Option<Service>, Error> {
        let Some(row) = sqlx::query!(
            r#"
            SELECT id, host_id, port, proto, link_type, tls_library, tls_library_version, key_in_hardware
            FROM services WHERE id = $1
            "#,
            id
        )
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        Ok(Some(Service {
            id: row.id,
            host_id: row.host_id,
            port: row.port as u16,
            proto: row.proto.parse()?,
            link_type: row.link_type.parse()?,
            tls_library: row.tls_library,
            tls_library_version: row.tls_library_version,
            key_in_hardware: row.key_in_hardware,
        }))
    }

    /// Scores every stored finding that has never been scored. Safe to run repeatedly;
    /// a finding scored by `record_finding` at write time is left alone.
    pub async fn backfill_scores(&self) -> Result<u64, Error> {
        let rows = sqlx::query!(
            r#"
            SELECT id, host_id, service_id, primitive, parameter, usage, location, how_found
            FROM findings
            WHERE risk_level IS NULL OR remediation_class IS NULL
            "#
        )
        .fetch_all(&self.pool)
        .await?;

        let mut scored = 0u64;
        for row in rows {
            let finding = Finding {
                id: row.id,
                host_id: row.host_id,
                service_id: row.service_id,
                primitive: row.primitive.parse()?,
                parameter: row.parameter,
                usage: row.usage.parse()?,
                location: row.location,
                how_found: row.how_found.parse()?,
                risk_level: None,
                remediation_class: None,
            };
            let service = match finding.service_id {
                Some(id) => self.load_service(id).await?,
                None => None,
            };
            let (risk_level, _reason) = scorer::risk_level(&finding);
            let remediation_class = RemediationClass::for_finding(&finding, service.as_ref());

            sqlx::query!(
                "UPDATE findings SET risk_level = $1, remediation_class = $2 WHERE id = $3",
                risk_level.as_str(),
                remediation_class.map(RemediationClass::as_str),
                finding.id,
            )
            .execute(&self.pool)
            .await?;
            self.open_work(finding.id, finding.service_id, remediation_class)
                .await?;
            scored += 1;
        }
        Ok(scored)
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
    use sentinella_types::scope::{ScopeEntry, ScopeService};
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

    #[sqlx::test(migrations = "../migrations")]
    async fn open_remediation_is_idempotent_per_service(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let svc_id = service_id(host_id, 443, Proto::Tcp);
        store
            .record(Discovery::Service(Service {
                id: svc_id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Static,
                tls_library: None,
                tls_library_version: None,
                key_in_hardware: false,
            }))
            .await
            .unwrap();

        let first = store
            .open_remediation(svc_id, RemediationClass::Proxy)
            .await
            .unwrap();
        let second = store
            .open_remediation(svc_id, RemediationClass::Proxy)
            .await
            .unwrap();

        assert_eq!(
            first, second,
            "opening a remediation twice for the same service must not create a second active row"
        );

        let count = sqlx::query!(
            "SELECT COUNT(*) as count FROM remediations WHERE service_id = $1 AND closed_at IS NULL",
            svc_id
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .count
        .unwrap();

        assert_eq!(
            count, 1,
            "only one active remediation per service is allowed"
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn update_remediation_state_sets_state(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let svc_id = service_id(host_id, 443, Proto::Tcp);
        store
            .record(Discovery::Service(Service {
                id: svc_id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Static,
                tls_library: None,
                tls_library_version: None,
                key_in_hardware: false,
            }))
            .await
            .unwrap();

        let remediation_id = store
            .open_remediation(svc_id, RemediationClass::Proxy)
            .await
            .unwrap();

        store
            .update_remediation_state(remediation_id, State::Staged)
            .await
            .unwrap();

        let row = sqlx::query!(
            "SELECT state, updated_at FROM remediations WHERE id = $1",
            remediation_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(row.state, State::Staged.as_str());
        let _ = row.updated_at; // present and non-null by schema; just confirm the query succeeds
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn close_remediation_frees_service_for_a_new_one(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let svc_id = service_id(host_id, 443, Proto::Tcp);
        store
            .record(Discovery::Service(Service {
                id: svc_id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Static,
                tls_library: None,
                tls_library_version: None,
                key_in_hardware: false,
            }))
            .await
            .unwrap();

        let first = store
            .open_remediation(svc_id, RemediationClass::Proxy)
            .await
            .unwrap();

        store.close_remediation(first).await.unwrap();

        let closed_row = sqlx::query!("SELECT closed_at FROM remediations WHERE id = $1", first)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            closed_row.closed_at.is_some(),
            "closed_at should be set after close_remediation"
        );

        let second = store
            .open_remediation(svc_id, RemediationClass::Proxy)
            .await
            .unwrap();

        assert_ne!(
            first, second,
            "a new remediation should be opened once the prior one is closed"
        );

        let active_count = sqlx::query!(
            "SELECT COUNT(*) as count FROM remediations WHERE service_id = $1 AND closed_at IS NULL",
            svc_id
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .count
        .unwrap();

        assert_eq!(
            active_count, 1,
            "only the new remediation should be active after the old one was closed"
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn record_finding_scores_a_finding_on_a_service(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;

        let svc_id = service_id(host_id, 443, Proto::Tcp);
        store
            .record(Discovery::Service(Service {
                id: svc_id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Static,
                tls_library: None,
                tls_library_version: None,
                key_in_hardware: false,
            }))
            .await
            .unwrap();

        let id = finding_id(
            host_id,
            Some(svc_id),
            Primitive::Rsa,
            Some("1024"),
            Usage::Signature,
            "svc.test:443",
            HowFound::ActiveProbe,
        );
        let finding = Finding {
            id,
            host_id,
            service_id: Some(svc_id),
            primitive: Primitive::Rsa,
            parameter: Some("1024".into()),
            usage: Usage::Signature,
            location: "svc.test:443".into(),
            how_found: HowFound::ActiveProbe,
            risk_level: None,
            remediation_class: None,
        };

        store.record(Discovery::Finding(finding)).await.unwrap();

        let row = sqlx::query!(
            "SELECT risk_level, remediation_class FROM findings WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            row.risk_level.as_deref(),
            Some("critical"),
            "short RSA signature on a service must be scored, not left null"
        );
        assert!(
            row.remediation_class.is_some(),
            "a finding on a real service must get a remediation_class, not null"
        );
    }

    fn manifest_with(hosts: Vec<ScopeEntry>) -> ScopeManifest {
        ScopeManifest {
            version: 1,
            issued_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::days(1),
            hosts,
        }
    }

    fn bare_entry(host_id: Uuid, fqdn: &str, services: Vec<ScopeService>) -> ScopeEntry {
        ScopeEntry {
            host_id,
            fqdn: fqdn.into(),
            subnet: None,
            addresses: vec![],
            services,
            scan_paths: vec![],
        }
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn seed_from_manifest_creates_hosts_and_every_service(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        let manifest = manifest_with(vec![bare_entry(
            host_id,
            "seed.test",
            vec![
                ScopeService {
                    port: 443,
                    proto: Proto::Tcp,
                },
                ScopeService {
                    port: 53,
                    proto: Proto::Udp,
                },
            ],
        )]);

        store.seed_from_manifest(&manifest).await.unwrap();

        let host = sqlx::query!("SELECT fqdn, in_scope FROM hosts WHERE id = $1", host_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(host.fqdn, "seed.test");
        assert!(host.in_scope);

        let count = sqlx::query!(
            "SELECT COUNT(*) as c FROM services WHERE host_id = $1",
            host_id
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .c
        .unwrap();
        assert_eq!(count, 2, "both the tcp and udp service must be seeded");
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn seed_from_manifest_does_not_overwrite_a_discovered_service(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        let id = service_id(host_id, 443, Proto::Tcp);
        let manifest = manifest_with(vec![bare_entry(
            host_id,
            "seed2.test",
            vec![ScopeService {
                port: 443,
                proto: Proto::Tcp,
            }],
        )]);

        store.seed_from_manifest(&manifest).await.unwrap();

        store
            .record(Discovery::Service(Service {
                id,
                host_id,
                port: 443,
                proto: Proto::Tcp,
                link_type: LinkType::Dynamic,
                tls_library: Some("openssl".into()),
                tls_library_version: Some("3.5.0".into()),
                key_in_hardware: false,
            }))
            .await
            .unwrap();

        // A restart re-seeds from the same manifest; it must not clobber real data.
        store.seed_from_manifest(&manifest).await.unwrap();

        let row = sqlx::query!(
            "SELECT link_type, tls_library FROM services WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.link_type, "dynamic");
        assert_eq!(row.tls_library.as_deref(), Some("openssl"));
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn seed_from_manifest_marks_a_dropped_host_out_of_scope(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let kept = Uuid::new_v4();
        let dropped = Uuid::new_v4();

        store
            .seed_from_manifest(&manifest_with(vec![
                bare_entry(kept, "kept.test", vec![]),
                bare_entry(dropped, "dropped.test", vec![]),
            ]))
            .await
            .unwrap();

        store
            .seed_from_manifest(&manifest_with(vec![bare_entry(kept, "kept.test", vec![])]))
            .await
            .unwrap();

        let dropped_row = sqlx::query!("SELECT in_scope FROM hosts WHERE id = $1", dropped)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            !dropped_row.in_scope,
            "a host missing from the new manifest must be marked out of scope, not deleted"
        );

        let kept_row = sqlx::query!("SELECT in_scope FROM hosts WHERE id = $1", kept)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(kept_row.in_scope);
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn findings_open_a_remediation_or_a_plan_item(pool: PgPool) {
        let store = PgStore::new(pool.clone());
        let host_id = Uuid::new_v4();
        setup(&pool, host_id).await;
        let service = |port| Service {
            id: service_id(host_id, port, Proto::Tcp),
            host_id,
            port,
            proto: Proto::Tcp,
            link_type: LinkType::Dynamic,
            tls_library: Some("openssl".into()),
            tls_library_version: Some("3.5.0".into()),
            key_in_hardware: false,
        };
        let finding = |service: Option<Uuid>, primitive, usage| Finding {
            id: Uuid::new_v4(),
            host_id,
            service_id: service,
            primitive,
            parameter: None,
            usage,
            location: "test".into(),
            how_found: HowFound::ActiveProbe,
            risk_level: None,
            remediation_class: None,
        };
        let record = |f: Finding| store.record(Discovery::Finding(f));
        let open = |service: Uuid| {
            let pool = pool.clone();
            async move {
                let query = "SELECT class, state FROM remediations WHERE service_id = $1";
                let rows: Vec<(String, String)> = sqlx::query_as(query)
                    .bind(service)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
                rows
            }
        };
        let (nginx, java) = (service(443), service(8443));
        for s in [&nginx, &java] {
            store.record(Discovery::Service(s.clone())).await.unwrap();
        }

        // Its certificate needs the proxy, its key exchange only the interposer, which wins.
        record(finding(Some(nginx.id), Primitive::Rsa, Usage::Signature))
            .await
            .unwrap();
        assert_eq!(
            open(nginx.id).await,
            [("proxy".into(), "discovered".into())]
        );
        record(finding(
            Some(nginx.id),
            Primitive::X25519,
            Usage::KeyExchange,
        ))
        .await
        .unwrap();
        assert_eq!(
            open(nginx.id).await,
            [("interposer".into(), "discovered".into())]
        );
        record(finding(Some(nginx.id), Primitive::Rsa, Usage::Signature))
            .await
            .unwrap();
        assert_eq!(
            open(nginx.id).await,
            [("interposer".into(), "discovered".into())]
        );

        // Once staged, a remediation keeps its class.
        record(finding(Some(java.id), Primitive::Rsa, Usage::Signature))
            .await
            .unwrap();
        sqlx::query("UPDATE remediations SET state = 'staged' WHERE service_id = $1")
            .bind(java.id)
            .execute(&pool)
            .await
            .unwrap();
        record(finding(
            Some(java.id),
            Primitive::X25519,
            Usage::KeyExchange,
        ))
        .await
        .unwrap();
        assert_eq!(open(java.id).await, [("proxy".into(), "staged".into())]);

        // A key at rest has no agent to fix it: a plan item, once however often it is reported.
        let at_rest = finding(None, Primitive::Rsa, Usage::Signature);
        record(at_rest.clone()).await.unwrap();
        record(at_rest.clone()).await.unwrap();
        let plan: Vec<(Uuid,)> = sqlx::query_as("SELECT finding_id FROM plan_items")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(plan, [(at_rest.id,)]);

        // Already post-quantum: nothing to do.
        let modern = service(9443);
        store
            .record(Discovery::Service(modern.clone()))
            .await
            .unwrap();
        record(finding(
            Some(modern.id),
            Primitive::X25519Mlkem768,
            Usage::KeyExchange,
        ))
        .await
        .unwrap();
        assert!(open(modern.id).await.is_empty());
    }
}
