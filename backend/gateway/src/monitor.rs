//! Handshake health over the last five minutes, kept as counts per ten seconds rather than as
//! the handshakes themselves, so memory stays the same however fast handshakes arrive.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use sentinella_types::event::{HandshakeEvent, HandshakeFailure};
use tokio::sync::broadcast;
use uuid::Uuid;

pub const WINDOW_SECONDS: u64 = 300;
/// Handshakes are counted per this many seconds. The window is the interval now under way and
/// the 29 before it, so it reaches back between 290 and 300 seconds.
pub const STEP_SECONDS: i64 = 10;
const STEPS: i64 = WINDOW_SECONDS as i64 / STEP_SECONDS;
const MIN_SAMPLE_SIZE: u64 = 20;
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
    /// Of `succeeded`, those whose key exchange used ML-KEM.
    pub hybrid: u64,
    pub failed: FailureCounts,
    pub refused: u64,
    pub success_rate: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub sample_count: u64,
    pub enough_data: bool,
    pub last_at: Option<DateTime<Utc>>,
    /// Handshakes that took place but were never reported.
    pub lost: u64,
}

/// Handshakes in one ten-second interval, for the console's chart.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Interval {
    pub start: DateTime<Utc>,
    pub classical: u64,
    pub hybrid: u64,
    pub refused: u64,
    pub failed: u64,
    /// Handshakes that took place but were never reported, so the counts above are short.
    pub lost: u64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HandshakeMetrics {
    pub window_seconds: u64,
    pub total: u64,
    pub succeeded: u64,
    pub hybrid: u64,
    pub failed: FailureCounts,
    pub refused: u64,
    pub success_rate: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub slo: SloTargets,
    /// Only signed-in callers see these, through the health response.
    #[serde(skip)]
    pub services: BTreeMap<Uuid, ServiceHandshakeMetrics>,
    #[serde(skip)]
    pub series: Vec<Interval>,
    /// Handshakes in the window that took place but were never reported.
    pub lost: u64,
    /// Whether every handshake in the window was counted: `lost` is 0.
    pub window_complete: bool,
    /// Handshakes never reported since the gateway started.
    pub dropped_events: u64,
}

/// Latencies in microseconds, counted in buckets no wider than 1/128 of the values they hold.
/// A percentile is the largest latency seen in the bucket it falls in: never below the exact
/// nearest-rank value, and at most 0.8% above it.
#[derive(Debug, Clone, Default)]
struct Latencies(BTreeMap<u32, (u64, u64)>);

impl Latencies {
    const SUB: u64 = 128;

    fn bucket(us: u64) -> u32 {
        if us < Self::SUB {
            return us as u32;
        }
        let shift = 63 - us.leading_zeros() - 7;
        let top = us >> shift;
        ((u64::from(shift) + 1) * Self::SUB + (top - Self::SUB)) as u32
    }

    fn add(&mut self, us: u64) {
        let (count, max) = self.0.entry(Self::bucket(us)).or_default();
        *count += 1;
        *max = (*max).max(us);
    }

    fn merge(&mut self, other: &Latencies) {
        for (&bucket, &(count, max)) in &other.0 {
            let (mine, my_max) = self.0.entry(bucket).or_default();
            *mine += count;
            *my_max = (*my_max).max(max);
        }
    }

    /// Nearest rank: the value at rank ceil(p/100 * n), in milliseconds.
    fn percentile_ms(&self, p: u64) -> Option<f64> {
        let n: u64 = self.0.values().map(|(count, _)| count).sum();
        let rank = (p * n).div_ceil(100).max(1);
        let mut seen = 0;
        for &(count, max) in self.0.values() {
            seen += count;
            if seen >= rank {
                return Some(max as f64 / 1_000.0);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Default)]
struct Counts {
    classical: u64,
    hybrid: u64,
    refused: u64,
    failed: FailureCounts,
    latencies: Latencies,
    last_at: Option<DateTime<Utc>>,
    lost: u64,
}

impl Counts {
    fn add(&mut self, event: &HandshakeEvent) {
        self.last_at = self.last_at.max(Some(event.at));
        if event.success {
            // The same test the console applies to a group name.
            match event.group.as_deref() {
                Some(group) if group.to_ascii_lowercase().contains("mlkem") => self.hybrid += 1,
                _ => self.classical += 1,
            }
            self.latencies.add(event.latency_us);
            return;
        }
        match event.failure {
            Some(HandshakeFailure::Refused) => self.refused += 1,
            Some(HandshakeFailure::Client) => self.failed.client += 1,
            Some(HandshakeFailure::Service) => self.failed.service += 1,
            None => {
                // The shared event contract requires a failure category
                // whenever success is false.
                debug_assert!(false, "failed handshake has no failure category");
            }
        }
    }

    fn merge(&mut self, other: &Counts) {
        self.classical += other.classical;
        self.hybrid += other.hybrid;
        self.refused += other.refused;
        self.failed.client += other.failed.client;
        self.failed.service += other.failed.service;
        self.latencies.merge(&other.latencies);
        self.last_at = self.last_at.max(other.last_at);
        self.lost += other.lost;
    }

    fn metrics(&self) -> ServiceHandshakeMetrics {
        let succeeded = self.classical + self.hybrid;
        // Refused handshakes are intentionally excluded from the SLO denominator.
        let sample_count = succeeded + self.failed.client + self.failed.service;
        ServiceHandshakeMetrics {
            total: sample_count + self.refused,
            succeeded,
            hybrid: self.hybrid,
            failed: self.failed,
            refused: self.refused,
            success_rate: (sample_count > 0)
                .then(|| succeeded as f64 / sample_count as f64 * 100.0),
            p50_ms: self.latencies.percentile_ms(50),
            p95_ms: self.latencies.percentile_ms(95),
            sample_count,
            enough_data: sample_count >= MIN_SAMPLE_SIZE,
            last_at: self.last_at,
            lost: self.lost,
        }
    }
}

#[derive(Debug, Default)]
struct MonitorState {
    /// Per service, the intervals that saw a handshake, oldest first, by the start of each.
    services: HashMap<Uuid, VecDeque<(i64, Counts)>>,
    /// Losses whose service the agent could not tell, in the same intervals.
    unattributed: VecDeque<(i64, Counts)>,
    dropped_events: u64,
}

#[derive(Debug, Default)]
pub struct HandshakeMonitor {
    state: Mutex<MonitorState>,
}

fn step_start(at: DateTime<Utc>) -> i64 {
    at.timestamp().div_euclid(STEP_SECONDS) * STEP_SECONDS
}

fn first_step(now: DateTime<Utc>) -> i64 {
    step_start(now) - (STEPS - 1) * STEP_SECONDS
}

/// The counts of the interval that starts at `start`, made if there are none yet.
fn interval(steps: &mut VecDeque<(i64, Counts)>, start: i64) -> &mut Counts {
    // Handshakes nearly always arrive in order, so the interval is almost always the last.
    let position = steps.iter().rposition(|(s, _)| *s <= start);
    let i = match position {
        Some(i) if steps[i].0 == start => i,
        _ => {
            let i = position.map_or(0, |i| i + 1);
            steps.insert(i, (start, Counts::default()));
            i
        }
    };
    &mut steps[i].1
}

impl HandshakeMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, event: &HandshakeEvent) {
        let now = Utc::now();
        // Neither one from before the window nor one dated in the future counts.
        if event.at > now || event.at.timestamp() < first_step(now) {
            return;
        }
        let start = step_start(event.at);
        let mut state = self.state.lock().expect("handshake monitor poisoned");
        Self::prune(&mut state, now);
        let steps = state.services.entry(event.service_id).or_default();
        interval(steps, start).add(event);
    }

    /// `count` handshakes that took place around `at` but were never reported: on `service`, or
    /// on one that cannot be told.
    pub fn record_lost(&self, service: Option<Uuid>, at: DateTime<Utc>, count: u64) {
        let now = Utc::now();
        let mut state = self.state.lock().expect("handshake monitor poisoned");
        Self::prune(&mut state, now);
        state.dropped_events = state.dropped_events.saturating_add(count);
        if at.timestamp() < first_step(now) {
            return;
        }
        let start = step_start(at.min(now));
        let steps = match service {
            Some(id) => state.services.entry(id).or_default(),
            None => &mut state.unattributed,
        };
        let counts = interval(steps, start);
        counts.lost = counts.lost.saturating_add(count);
    }

    fn prune(state: &mut MonitorState, now: DateTime<Utc>) {
        let first = first_step(now);
        let prune = |steps: &mut VecDeque<(i64, Counts)>| {
            while steps.front().is_some_and(|(start, _)| *start < first) {
                steps.pop_front();
            }
        };
        state.services.retain(|_, steps| {
            prune(steps);
            !steps.is_empty()
        });
        prune(&mut state.unattributed);
    }

    pub fn snapshot(&self) -> HandshakeMetrics {
        self.snapshot_at(Utc::now())
    }

    pub fn snapshot_at(&self, now: DateTime<Utc>) -> HandshakeMetrics {
        let mut state = self.state.lock().expect("handshake monitor poisoned");
        Self::prune(&mut state, now);

        let first = first_step(now);
        let mut series: Vec<Interval> = (0..STEPS)
            .map(|i| Interval {
                start: DateTime::from_timestamp(first + i * STEP_SECONDS, 0).unwrap_or(now),
                classical: 0,
                hybrid: 0,
                refused: 0,
                failed: 0,
                lost: 0,
            })
            .collect();
        let mut add = |steps: &VecDeque<(i64, Counts)>| {
            let mut counts = Counts::default();
            for (start, step) in steps {
                counts.merge(step);
                if let Some(interval) = usize::try_from((start - first) / STEP_SECONDS)
                    .ok()
                    .and_then(|i| series.get_mut(i))
                {
                    interval.classical += step.classical;
                    interval.hybrid += step.hybrid;
                    interval.refused += step.refused;
                    interval.failed += step.failed.client + step.failed.service;
                    interval.lost += step.lost;
                }
            }
            counts
        };
        let mut all = add(&state.unattributed);
        let mut services = BTreeMap::new();
        for (service_id, steps) in &state.services {
            let counts = add(steps);
            all.merge(&counts);
            services.insert(*service_id, counts.metrics());
        }
        let aggregate = all.metrics();

        HandshakeMetrics {
            window_seconds: WINDOW_SECONDS,
            total: aggregate.total,
            succeeded: aggregate.succeeded,
            hybrid: aggregate.hybrid,
            failed: aggregate.failed,
            refused: aggregate.refused,
            success_rate: aggregate.success_rate,
            p50_ms: aggregate.p50_ms,
            p95_ms: aggregate.p95_ms,
            slo: SloTargets {
                success_rate: SUCCESS_RATE_TARGET,
                p95_ms: P95_TARGET_MS,
            },
            services,
            series,
            lost: aggregate.lost,
            window_complete: aggregate.lost == 0,
            dropped_events: state.dropped_events,
        }
    }

    // Handshakes come from proxies and from the shims of interposed services. A shim reports no
    // signature algorithm, and nothing from a server that lets SSL_read finish the handshake.
    pub fn start(self: &Arc<Self>, mut receiver: broadcast::Receiver<HandshakeEvent>) {
        let monitor = Arc::clone(self);

        tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(event) => monitor.record(&event),
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        monitor.record_lost(None, Utc::now(), count);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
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
    fn percentiles_are_never_below_the_exact_value_and_close_to_it() {
        let mut latencies = Latencies::default();
        let mut exact: Vec<u64> = (0..5_000u64).map(|i| (i * 7_919) % 400_000 + 1).collect();
        for &us in &exact {
            latencies.add(us);
        }
        exact.sort_unstable();
        for p in [50, 90, 95, 99, 100] {
            let rank = (p * exact.len() as u64).div_ceil(100) as usize;
            let want = exact[rank - 1] as f64 / 1_000.0;
            let got = latencies.percentile_ms(p).unwrap();
            assert!(
                got >= want && got <= want * (1.0 + 1.0 / 128.0),
                "p{p}: {got} vs {want}"
            );
        }
        assert_eq!(Latencies::default().percentile_ms(95), None);
        // The largest latency still has a bucket.
        latencies.add(u64::MAX);
        assert_eq!(
            latencies.percentile_ms(100),
            Some(u64::MAX as f64 / 1_000.0)
        );
    }

    #[test]
    fn counts_per_interval_and_by_key_exchange() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service = Uuid::new_v4();
        let hybrid = |at| HandshakeEvent {
            group: Some("X25519MLKEM768".into()),
            ..event(service, at, true, 1_000, None)
        };
        monitor.record(&hybrid(now));
        monitor.record(&hybrid(now - ChronoDuration::seconds(STEP_SECONDS)));
        monitor.record(&event(service, now, true, 2_000, None));
        monitor.record(&event(
            service,
            now,
            false,
            0,
            Some(HandshakeFailure::Service),
        ));
        // Out of order, in an interval before the others.
        monitor.record(&event(
            service,
            now - ChronoDuration::seconds(3 * STEP_SECONDS),
            false,
            0,
            Some(HandshakeFailure::Refused),
        ));

        let metrics = monitor.snapshot_at(now);
        assert_eq!(metrics.series.len(), 30);
        let last = metrics.series.last().unwrap();
        assert_eq!((last.hybrid, last.classical, last.failed), (1, 1, 1));
        assert_eq!(metrics.series[28].hybrid, 1);
        assert_eq!(metrics.series[26].refused, 1);
        let total: u64 = metrics
            .series
            .iter()
            .map(|i| i.classical + i.hybrid + i.refused + i.failed)
            .sum();
        assert_eq!(total, metrics.total);
        let s = &metrics.services[&service];
        assert_eq!((s.total, s.hybrid, s.succeeded), (5, 2, 3));
        assert_eq!(s.last_at, Some(now));
        assert_eq!(s.p50_ms, Some(1.0));
    }

    #[test]
    fn memory_is_one_entry_per_interval_however_many_handshakes() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let service = Uuid::new_v4();
        for i in 0..50_000u64 {
            monitor.record(&event(service, now, true, 1_000 + i % 50, None));
        }
        let state = monitor.state.lock().unwrap();
        assert_eq!(state.services[&service].len(), 1);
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
    fn a_loss_marks_its_interval_and_its_service() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        let (service, other) = (Uuid::new_v4(), Uuid::new_v4());
        monitor.record(&event(service, now, true, 1_000, None));
        monitor.record(&event(other, now, true, 1_000, None));
        let earlier = now - ChronoDuration::seconds(60);
        monitor.record_lost(Some(service), earlier, 5);
        monitor.record_lost(None, now, 2);

        let metrics = monitor.snapshot_at(now);
        assert_eq!((metrics.lost, metrics.dropped_events), (7, 7));
        assert!(!metrics.window_complete);
        // Lost handshakes are not counted as handshakes, failed or otherwise.
        assert_eq!((metrics.total, metrics.success_rate), (2, Some(100.0)));
        assert_eq!(metrics.services[&service].lost, 5);
        assert_eq!(metrics.services[&other].lost, 0);
        let marked: Vec<_> = metrics.series.iter().filter(|i| i.lost > 0).collect();
        assert_eq!(marked.len(), 2);
        assert_eq!(marked[0].start.timestamp(), step_start(earlier));
        assert_eq!((marked[0].lost, marked[1].lost), (5, 2));
    }

    #[test]
    fn the_window_is_complete_again_once_its_losses_have_passed() {
        let monitor = HandshakeMonitor::new();
        let now = Utc::now();
        monitor.record_lost(Some(Uuid::new_v4()), now, 2);
        // Too old to be in any window, but still lost since the gateway started.
        monitor.record_lost(None, now - ChronoDuration::seconds(400), 1);

        assert_eq!(monitor.snapshot_at(now).lost, 2);
        let later = monitor.snapshot_at(now + ChronoDuration::seconds(301));
        assert!(later.window_complete);
        assert_eq!((later.lost, later.dropped_events), (0, 3));
        assert!(later.services.is_empty());
    }
}
