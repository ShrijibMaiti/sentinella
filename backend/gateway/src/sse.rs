use std::convert::Infallible;
use std::time::Duration;

use axum::{
    extract::State,
    response::sse::{Event, KeepAlive, Sse},
};
use futures_util::{Stream, StreamExt};
use tokio::sync::broadcast;
use tokio_stream::wrappers::{errors::BroadcastStreamRecvError, BroadcastStream};

use sentinella_types::event::HandshakeEvent;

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

fn to_sse_event(event: HandshakeEvent) -> Result<Event, axum::Error> {
    Event::default()
        .event("handshake.completed")
        .json_data(&event)
        .map_err(axum::Error::new)
}

/// Any authenticated role may read the stream (per Shrijib: viewer and up) — this endpoint
/// shows every host, service, algorithm and failure, so it must never be reachable without
/// a valid token, but it does not need a specific role beyond "is someone logged in".
pub async fn event_stream(
    claims: AuthClaims,
    State(publisher): State<HandshakePublisher>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let receiver = publisher.subscribe();

    // On a lag, the stream must end rather than silently skip ahead: the frontend
    // reconnects and refetches rather than ever being asked to trust a gap. `scan`
    // tracks whether we have already lagged once, and `take_while` ends the stream
    // on the first `None` that follows.
    let events = BroadcastStream::new(receiver)
        .scan(false, |already_lagged, item| {
            if *already_lagged {
                return std::future::ready(None);
            }

            let mapped = match item {
                Ok(event) => match to_sse_event(event) {
                    Ok(sse_event) => Some(Ok(sse_event)),
                    Err(_) => None,
                },
                Err(BroadcastStreamRecvError::Lagged(_)) => {
                    *already_lagged = true;
                    None
                }
            };

            std::future::ready(Some(mapped))
        })
        .take_while(|item| std::future::ready(item.is_some()))
        .filter_map(|item| async move { item });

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
    use axum::extract::State;
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;
    use std::time::Duration;

    fn far_future_claims() -> AuthClaims {
        AuthClaims {
            sub: "test-user".to_string(),
            role: Role::Viewer,
            jti: "test-token".to_string(),
            exp: chrono::Utc::now().timestamp() + 3600,
        }
    }

    fn sample_event() -> HandshakeEvent {
        crate::fixtures::handshake_event()
    }

    #[tokio::test]
    async fn stream_ends_on_lag_instead_of_skipping_ahead() {
        // Capacity 2. We deliberately interleave sends with reads: send one event,
        // read it (proving delivery works at all), then flood far past capacity
        // without reading, so the *next* read is guaranteed to observe a Lagged
        // error rather than possibly seeing one before the stream is ever polled.
        let (tx, _rx) = broadcast::channel(2);

        let sse_response = event_stream(far_future_claims(), State(tx.clone())).await;
        let mut body = sse_response.into_response().into_body();

        let _ = tx.send(sample_event());

        let mut data_frame_count = 0usize;

        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            // First frame: the one event sent above should be delivered.
            let frame = body
                .frame()
                .await
                .expect("expected a frame, got none")
                .expect("frame error");
            if let Some(bytes) = frame.data_ref() {
                if bytes.starts_with(b"event: handshake.completed") {
                    data_frame_count += 1;
                }
            }

            // Now flood well past capacity without the stream being polled again
            // in between, guaranteeing the next read sees Lagged.
            for _ in 0..10 {
                let _ = tx.send(sample_event());
            }

            // The stream must now end: no more of the flooded events should ever
            // be delivered.
            while let Some(frame) = body.frame().await {
                let frame = frame.expect("frame error");
                if let Some(bytes) = frame.data_ref() {
                    if bytes.starts_with(b"event: handshake.completed") {
                        data_frame_count += 1;
                    }
                }
            }
        })
        .await;

        assert!(
            outcome.is_ok(),
            "stream did not end within 3 seconds after a lag; it should close, not run forever"
        );

        // Exactly the one pre-flood event should have been delivered. If this is
        // 11, the lag was never detected/acted on. If this is 0, the first send
        // was somehow lost or mismatched before any lag occurred at all.
        assert_eq!(
            data_frame_count, 1,
            "expected exactly the one event sent before the flood to arrive, got {data_frame_count}"
        );
    }
}
