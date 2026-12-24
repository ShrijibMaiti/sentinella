use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sentinella_types::event::{HandshakeEvent, HandshakeFailure};
use tokio::sync::broadcast;
use uuid::Uuid;

pub const WINDOW_SECONDS: u64 = 300;
const WINDOW: Duration = Duration::from_secs(WINDOW_SECONDS);
const MIN_SAMPLE_SIZE: usize = 20;
const SUCCESS_RATE_TARGET: f64 = 99.0;
const P95_TARGET_MS: f64 = 100.0;

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct SloTargets {
    pub success_rate: f64,
    pub p95_ms: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize)]
pub struct FailureCounts {
    pub client: u64,
    pub service: u64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ServiceHandshakeMetrics {
    pub total: u64,
    pub succeeded: u64,
    pub failed: FailureCounts,
    pub refused: u64,
    pub success_rate: Option<f64>,
    pub p95_ms: Option<f64>,
    pub sample_count: u64,
    pub enough_data: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HandshakeMetrics {
    pub window_seconds: u64,
    pub total: u64,
    pub succeeded: u64,
    pub failed: FailureCounts,
    pub refused: u64,
    pub success_rate: Option<f64>,
    pub p95_ms: Option<f64>,
    pub slo: SloTargets,
    #[serde(skip)]
    pub services: BTreeMap<Uuid, ServiceHandshakeMetrics>,
    pub window_complete: bool,
    pub dropped_events: u64,
}

#[derive(Debug, Default)]
struct MonitorState {
    events: VecDeque<HandshakeEvent>,
    dropped_events: u64,
    incomplete_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
pub struct HandshakeMonitor {
    state: Mutex<MonitorState>,
}

impl HandshakeMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, event: &HandshakeEvent) {
        let now = Utc::now();
        let cutoff = now - chrono::Duration::from_std(WINDOW).expect("valid window");

        let mut state = self.state.lock().expect("handshake monitor poisoned");

        Self::prune(&mut state, now);

        // Do not retain events that are already outside the rolling window.
        if event.at >= cutoff && event.at <= now {
            state.events.push_back(event.clone());
        }
    }

    pub fn record_dropped(&self, count: u64) {
        let now = Utc::now();
        let mut state = self.state.lock().expect("handshake monitor poisoned");

        state.dropped_events = state.dropped_events.saturating_add(count);

        let until = now + chrono::Duration::from_std(WINDOW).expect("valid window");
        state.incomplete_until = Some(
            state
                .incomplete_until
                .map_or(until, |current| current.max(until)),
        );
    }

    fn prune(state: &mut MonitorState, now: DateTime<Utc>) {
        let cutoff = now - chrono::Duration::from_std(WINDOW).expect("valid window");

        state.events.retain(|event| event.at >= cutoff);

        if state.incomplete_until.is_some_and(|until| now >= until) {
            state.incomplete_until = None;
        }
    }

    pub fn snapshot(&self) -> HandshakeMetrics {
        self.snapshot_at(Utc::now())
    }

    pub fn snapshot_at(&self, now: DateTime<Utc>) -> HandshakeMetrics {
        let mut state = self.state.lock().expect("handshake monitor poisoned");
        Self::prune(&mut state, now);

        let mut grouped: HashMap<Uuid, Vec<&HandshakeEvent>> = HashMap::new();

        for event in &state.events {
            grouped.entry(event.service_id).or_default().push(event);
        }

        let services: BTreeMap<Uuid, ServiceHandshakeMetrics> = grouped
            .into_iter()
            .map(|(service_id, events)| (service_id, calculate_metrics(&events)))
            .collect();

        let all_events: Vec<&HandshakeEvent> = state.events.iter().collect();
        let aggregate = calculate_metrics(&all_events);

        HandshakeMetrics {
            window_seconds: WINDOW_SECONDS,
            total: aggregate.total,
            succeeded: aggregate.succeeded,
            failed: aggregate.failed,
            refused: aggregate.refused,
            success_rate: aggregate.success_rate,
            p95_ms: aggregate.p95_ms,
            slo: SloTargets {
                success_rate: SUCCESS_RATE_TARGET,
                p95_ms: P95_TARGET_MS,
            },
            services,
            window_complete: state.incomplete_until.is_none(),
            dropped_events: state.dropped_events,
        }
    }

    // Current coverage is limited to proxy-brokered handshakes.
    // Interposed services do not emit these events yet, so their outcomes
    // are not represented in this monitor's SLO calculations.
    pub fn start(self: &Arc<Self>, mut receiver: broadcast::Receiver<HandshakeEvent>) {
        let monitor = Arc::clone(self);

        tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(event) => monitor.record(&event),
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        monitor.record_dropped(count);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

fn calculate_metrics(events: &[&HandshakeEvent]) -> ServiceHandshakeMetrics {
    let mut total = 0_u64;
    let mut succeeded = 0_u64;
    let mut failed = FailureCounts::default();
    let mut refused = 0_u64;
    let mut successful_latencies = Vec::new();

    for event in events {
        total += 1;

        if event.success {
            succeeded += 1;
            successful_latencies.push(event.latency_us);
            continue;
        }

        match event.failure {
            Some(HandshakeFailure::Refused) => refused += 1,
            Some(HandshakeFailure::Client) => failed.client += 1,
            Some(HandshakeFailure::Service) => failed.service += 1,
            None => {
                // The shared event contract requires a failure category
                // whenever success is false.
                debug_assert!(false, "failed handshake has no failure category");
            }
        }
    }

    // Refused events are intentionally excluded from the SLO denominator.
    let sample_count = succeeded + failed.client + failed.service;
    let enough_data = sample_count >= MIN_SAMPLE_SIZE as u64;

    let success_rate = (sample_count > 0).then(|| succeeded as f64 / sample_count as f64 * 100.0);

    successful_latencies.sort_unstable();

    // Nearest-rank percentile: rank = ceil(0.95 * n).
    let p95_ms = if successful_latencies.is_empty() {
        None
    } else {
        let rank = (95 * successful_latencies.len()).div_ceil(100);
        Some(successful_latencies[rank - 1] as f64 / 1_000.0)
    };

    ServiceHandshakeMetrics {
        total,
        succeeded,
        failed,
        refused,
        success_rate,
        p95_ms,
        sample_count,
        enough_data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn event(
        service_id: Uuid,
        at: DateTime<Utc>,
        success: bool,
        latency_us: u64,
        failure: Option<HandshakeFailure>,
    ) -> HandshakeEvent {
        HandshakeEvent {
            service_id,
            at,
            success,
            group: None,
            sigalg: None,
            latency_us,
            failure,
        }
    }

    #[test]
    fn empty_monitor_has_no_rate_or_latency() {
        let monitor = HandshakeMonitor::new();
        let metrics = monitor.snapshot();

        assert_eq!(metrics.total, 0);
        assert_eq!(metrics.success_rate, None);
        assert_eq!(metrics.p95_ms, None);
        assert!(metrics.window_complete);
        assert!(metrics.services.is_empty());
    }

    #[test]
    fn calculates_success_rate_and_p95_per_service() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service_a = Uuid::new_v4();
        let service_b = Uuid::new_v4();

        for i in 0..19 {
            monitor.record(&event(service_a, now, true, 50_000, None));

            if i == 0 {
                monitor.record(&event(
                    service_b,
                    now,
                    false,
                    0,
                    Some(HandshakeFailure::Service),
                ));
            }
        }

        monitor.record(&event(
            service_a,
            now,
            false,
            0,
            Some(HandshakeFailure::Client),
        ));

        let metrics = monitor.snapshot_at(now);
        let a = &metrics.services[&service_a];
        let b = &metrics.services[&service_b];

        assert_eq!(a.sample_count, 20);
        assert!(a.enough_data);
        assert_eq!(a.success_rate, Some(95.0));
        assert_eq!(a.p95_ms, Some(50.0));

        assert_eq!(b.sample_count, 1);
        assert!(!b.enough_data);
        assert_eq!(b.success_rate, Some(0.0));
    }

    #[test]
    fn refused_events_are_excluded_from_success_rate() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service = Uuid::new_v4();

        monitor.record(&event(service, now, true, 10_000, None));

        for _ in 0..5 {
            monitor.record(&event(
                service,
                now,
                false,
                0,
                Some(HandshakeFailure::Refused),
            ));
        }

        let metrics = monitor.snapshot_at(now);
        let service_metrics = &metrics.services[&service];

        assert_eq!(service_metrics.total, 6);
        assert_eq!(service_metrics.succeeded, 1);
        assert_eq!(service_metrics.refused, 5);
        assert_eq!(service_metrics.sample_count, 1);
        assert_eq!(service_metrics.success_rate, Some(100.0));
    }

    #[test]
    fn events_older_than_five_minutes_are_removed() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service = Uuid::new_v4();

        monitor.record(&event(
            service,
            now - ChronoDuration::seconds(301),
            true,
            10_000,
            None,
        ));

        monitor.record(&event(service, now, true, 20_000, None));

        let metrics = monitor.snapshot_at(now);

        assert_eq!(metrics.total, 1);
        assert_eq!(metrics.succeeded, 1);
    }

    #[test]
    fn future_dated_events_are_rejected() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service = Uuid::new_v4();

        monitor.record(&event(
            service,
            now + ChronoDuration::seconds(60),
            true,
            10_000,
            None,
        ));

        let metrics = monitor.snapshot_at(now);

        assert_eq!(metrics.total, 0);
        assert!(metrics.services.is_empty());
    }

    #[test]
    fn broadcast_lag_marks_window_incomplete() {
        let monitor = HandshakeMonitor::new();

        monitor.record_dropped(4);

        let metrics = monitor.snapshot();

        assert!(!metrics.window_complete);
        assert_eq!(metrics.dropped_events, 4);
    }

    #[test]
    fn incomplete_window_recovers_after_five_minutes() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();

        monitor.record_dropped(2);

        let metrics = monitor.snapshot_at(now + ChronoDuration::seconds(301));

        assert!(metrics.window_complete);
        assert_eq!(metrics.dropped_events, 2);
    }
}
