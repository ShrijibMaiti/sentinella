use std::convert::Infallible;
use std::future::ready;
use std::time::Duration;

use axum::{
    extract::{Extension, State},
    response::sse::{Event, KeepAlive, Sse},
};
use futures_util::{stream, Stream, StreamExt};
use serde::Serialize;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use sentinella_types::event::{HandshakeEvent, MigrationEvent};

use crate::auth::token::AuthClaims;

/// How long the token has left to live, clamped to zero if it's already expired (so a
/// stream request made with an about-to-expire token doesn't get a negative sleep).
fn time_until_expiry(exp: i64) -> Duration {
    let now = chrono::Utc::now().timestamp();
    let seconds_left = exp.saturating_sub(now);
    Duration::from_secs(seconds_left.max(0) as u64)
}

/// The shared channel of validated handshake events. Created and owned by whoever embeds
/// this router (the control plane, in production), not by the gateway itself — see
/// `crate::router`. Each SSE client calls `.subscribe()` independently.
pub type HandshakePublisher = broadcast::Sender<HandshakeEvent>;

/// The shared channel of migration state changes, owned the same way.
pub type MigrationPublisher = broadcast::Sender<MigrationEvent>;

/// One channel as SSE events named `name`. An item is `Err` when this subscriber fell behind.
fn named<T: Serialize + Clone + Send + 'static>(
    publisher: &broadcast::Sender<T>,
    name: &'static str,
) -> impl Stream<Item = Result<Option<Event>, ()>> {
    BroadcastStream::new(publisher.subscribe()).map(move |item| {
        item.map(|event| Event::default().event(name).json_data(&event).ok())
            .map_err(|_| ())
    })
}

/// Any authenticated role may read the stream (per Shrijib: viewer and up) — this endpoint
/// shows every host, service, algorithm and failure, so it must never be reachable without
/// a valid token, but it does not need a specific role beyond "is someone logged in".
///
/// It carries `handshake.completed` and `migration.state_changed` on one connection.
pub async fn event_stream(
    claims: AuthClaims,
    State(handshakes): State<HandshakePublisher>,
    Extension(migrations): Extension<MigrationPublisher>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    // On a lag in either channel, the stream must end rather than silently skip ahead: the
    // frontend reconnects and refetches rather than ever being asked to trust a gap.
    let events = stream::select(
        named(&handshakes, "handshake.completed"),
        named(&migrations, "migration.state_changed"),
    )
    .take_while(|item| ready(item.is_ok()))
    .filter_map(|item| ready(item.ok().flatten().map(Ok)));

    let expiry = tokio::time::sleep(time_until_expiry(claims.exp));
    let stream = events.take_until(expiry);

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("heartbeat"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;

    fn far_future_claims() -> AuthClaims {
        AuthClaims {
            sub: "test-user".to_string(),
            role: Role::Viewer,
            jti: "test-token".to_string(),
            exp: chrono::Utc::now().timestamp() + 3600,
        }
    }

    fn channels(capacity: usize) -> (HandshakePublisher, MigrationPublisher) {
        (
            broadcast::channel(capacity).0,
            broadcast::channel(capacity).0,
        )
    }

    async fn open(
        handshakes: &HandshakePublisher,
        migrations: &MigrationPublisher,
    ) -> axum::body::Body {
        event_stream(
            far_future_claims(),
            State(handshakes.clone()),
            Extension(migrations.clone()),
        )
        .await
        .into_response()
        .into_body()
    }

    async fn next_frame(body: &mut axum::body::Body) -> String {
        let frame = tokio::time::timeout(Duration::from_secs(3), body.frame())
            .await
            .expect("stream timed out")
            .expect("stream ended")
            .expect("SSE frame error");
        String::from_utf8_lossy(frame.data_ref().expect("expected a data frame")).into_owned()
    }

    async fn ends_within_three_seconds(body: &mut axum::body::Body) -> usize {
        let mut events = 0;
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(frame) = body.frame().await {
                if frame.expect("SSE frame error").data_ref().is_some() {
                    events += 1;
                }
            }
        })
        .await
        .expect("the stream did not close after a lag; it should close, not run forever");
        events
    }

    #[tokio::test]
    async fn both_kinds_of_event_arrive_on_the_one_stream() {
        let (handshakes, migrations) = channels(16);
        let mut body = open(&handshakes, &migrations).await;

        handshakes.send(crate::fixtures::handshake_event()).unwrap();
        assert!(next_frame(&mut body)
            .await
            .starts_with("event: handshake.completed"));

        migrations.send(crate::fixtures::migration_event()).unwrap();
        let text = next_frame(&mut body).await;
        assert!(text.starts_with("event: migration.state_changed"));
        assert!(text.contains(r#""remediation_id":"#));
        assert!(text.contains(r#""from":"#));
        assert!(text.contains(r#""to":"#));
    }

    #[tokio::test]
    async fn stream_ends_on_a_handshake_lag_instead_of_skipping_ahead() {
        // Capacity 2. Deliver one event first (delivery works at all), then flood far past
        // capacity without reading, so the next read is guaranteed to observe a lag.
        let (handshakes, migrations) = channels(2);
        let mut body = open(&handshakes, &migrations).await;

        handshakes.send(crate::fixtures::handshake_event()).unwrap();
        assert!(next_frame(&mut body)
            .await
            .starts_with("event: handshake.completed"));

        for _ in 0..10 {
            handshakes.send(crate::fixtures::handshake_event()).unwrap();
        }
        assert_eq!(
            ends_within_three_seconds(&mut body).await,
            0,
            "a flooded event was delivered"
        );
    }

    #[tokio::test]
    async fn stream_ends_on_a_migration_lag_too() {
        let (handshakes, migrations) = channels(2);
        let mut body = open(&handshakes, &migrations).await;

        migrations.send(crate::fixtures::migration_event()).unwrap();
        assert!(next_frame(&mut body)
            .await
            .starts_with("event: migration.state_changed"));

        for _ in 0..10 {
            migrations.send(crate::fixtures::migration_event()).unwrap();
        }
        assert_eq!(
            ends_within_three_seconds(&mut body).await,
            0,
            "a flooded event was delivered"
        );
    }
}
