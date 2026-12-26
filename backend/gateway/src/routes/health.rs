use axum::{
    extract::Extension,
    http::{header::AUTHORIZATION, HeaderMap},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use uuid::Uuid;

use crate::{
    auth::{revocation::RevocationStore, service::TokenService},
    monitor::{HandshakeMetrics, HandshakeMonitor, Interval, ServiceHandshakeMetrics},
};

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

pub fn initialize_process_start() {
    let _ = PROCESS_START.set(Instant::now());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
    Down,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthBreach {
    pub service_id: Uuid,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub version: String,
    pub uptime_seconds: u64,
    pub checked_at: DateTime<Utc>,
    pub handshakes: HandshakeMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaches: Option<Vec<HealthBreach>>,
    /// Signed-in callers only, like `breaches`: each service's handshakes over the window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<BTreeMap<Uuid, ServiceHandshakeMetrics>>,
    /// Signed-in callers only: handshakes per ten seconds over the window, oldest first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub series: Option<Vec<Interval>>,
}

fn evaluate_health(metrics: &HandshakeMetrics) -> (HealthStatus, Vec<HealthBreach>) {
    let mut status = HealthStatus::Ok;
    let mut breaches = Vec::new();

    if !metrics.window_complete {
        status = HealthStatus::Degraded;
    }

    for (service_id, service) in &metrics.services {
        if !service.enough_data {
            continue;
        }

        let success_rate = service.success_rate.unwrap_or(0.0);

        if success_rate < 90.0 {
            status = HealthStatus::Down;
            breaches.push(HealthBreach {
                service_id: *service_id,
                reason: format!(
                    "Success rate {:.2}% is below the 90% down threshold",
                    success_rate
                ),
            });
        } else if success_rate < 99.0 {
            if status != HealthStatus::Down {
                status = HealthStatus::Degraded;
            }

            breaches.push(HealthBreach {
                service_id: *service_id,
                reason: format!(
                    "Success rate {:.2}% is below the 99% SLO target",
                    success_rate
                ),
            });
        }

        // Evaluate latency independently, even when success rate is below 90%.
        if let Some(p95) = service.p95_ms.filter(|p95| *p95 > 100.0) {
            if status != HealthStatus::Down {
                status = HealthStatus::Degraded;
            }

            breaches.push(HealthBreach {
                service_id: *service_id,
                reason: format!("p95 latency {:.2} ms exceeds the 100 ms SLO target", p95),
            });
        }
    }

    (status, breaches)
}

pub async fn health_check(
    headers: HeaderMap,
    Extension(handshake_monitor): Extension<Arc<HandshakeMonitor>>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(revocation_store): Extension<Arc<dyn RevocationStore>>,
) -> Json<HealthResponse> {
    let started = PROCESS_START.get_or_init(Instant::now);
    let metrics = handshake_monitor.snapshot();
    let (status, service_breaches) = evaluate_health(&metrics);

    // Fail closed: invalid tokens and revocation-store errors must not
    // expose protected breach details.
    let authenticated = if let Some(token) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
    {
        match token_service.verify(token) {
            Ok(claims) => {
                matches!(revocation_store.is_revoked(&claims.jti).await, Ok(false))
            }
            Err(_) => false,
        }
    } else {
        false
    };

    Json(HealthResponse {
        status,
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_seconds: started.elapsed().as_secs(),
        checked_at: Utc::now(),
        breaches: authenticated.then_some(service_breaches),
        services: authenticated.then(|| metrics.services.clone()),
        series: authenticated.then(|| metrics.series.clone()),
        handshakes: metrics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::HandshakeMonitor;
    use sentinella_types::event::HandshakeEvent;

    fn make_metrics(successes: usize, failures: usize, latency_us: u64) -> HandshakeMetrics {
        let monitor = HandshakeMonitor::new();
        let service_id = Uuid::new_v4();
        let now = Utc::now();

        for _ in 0..successes {
            monitor.record(&HandshakeEvent {
                service_id,
                at: now,
                success: true,
                group: None,
                sigalg: None,
                latency_us,
                failure: None,
            });
        }

        for _ in 0..failures {
            monitor.record(&HandshakeEvent {
                service_id,
                at: now,
                success: false,
                group: None,
                sigalg: None,
                latency_us: 0,
                failure: Some(sentinella_types::event::HandshakeFailure::Client),
            });
        }

        monitor.snapshot_at(now)
    }

    #[test]
    fn success_rate_of_95_percent_is_degraded() {
        let metrics = make_metrics(19, 1, 10_000);
        let (status, breaches) = evaluate_health(&metrics);

        assert_eq!(status, HealthStatus::Degraded);
        assert_eq!(breaches.len(), 1);
    }

    #[test]
    fn success_rate_of_85_percent_is_down() {
        let metrics = make_metrics(17, 3, 10_000);
        let (status, breaches) = evaluate_health(&metrics);

        assert_eq!(status, HealthStatus::Down);
        assert_eq!(breaches.len(), 1);
    }

    #[test]
    fn p95_above_100_ms_is_degraded() {
        let metrics = make_metrics(20, 0, 150_000);
        let (status, breaches) = evaluate_health(&metrics);

        assert_eq!(status, HealthStatus::Degraded);
        assert_eq!(breaches.len(), 1);
    }

    #[test]
    fn no_traffic_is_healthy() {
        let metrics = HandshakeMonitor::new().snapshot();
        let (status, breaches) = evaluate_health(&metrics);

        assert_eq!(status, HealthStatus::Ok);
        assert!(breaches.is_empty());
    }

    #[test]
    fn incomplete_window_is_degraded() {
        let monitor = HandshakeMonitor::new();
        monitor.record_lost(None, Utc::now(), 3);

        let metrics = monitor.snapshot();
        let (status, _) = evaluate_health(&metrics);

        assert_eq!(status, HealthStatus::Degraded);
    }

    #[test]
    fn service_ids_are_not_serialized_in_handshake_metrics() {
        let service_id = Uuid::new_v4();
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();

        for _ in 0..20 {
            monitor.record(&HandshakeEvent {
                service_id,
                at: now,
                success: true,
                group: None,
                sigalg: None,
                latency_us: 10_000,
                failure: None,
            });
        }

        let metrics = monitor.snapshot_at(now);
        let json = serde_json::to_string(&metrics).unwrap();

        assert!(metrics.services.contains_key(&service_id));
        assert!(!json.contains(&service_id.to_string()));
        assert!(!json.contains("\"services\""));
    }
}
