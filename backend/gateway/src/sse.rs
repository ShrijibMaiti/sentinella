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

    let events = BroadcastStream::new(receiver).filter_map(|item| async move {
        match item {
            Ok(event) => match to_sse_event(event) {
                Ok(sse_event) => Some(Ok(sse_event)),
                Err(_) => None,
            },
            Err(BroadcastStreamRecvError::Lagged(skipped)) => Some(Ok(
                Event::default().comment(format!("lagged, skipped {skipped} events"))
            )),
        }
    });

    let expiry = tokio::time::sleep(time_until_expiry(claims.exp));
    let stream = events.take_until(expiry);

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("heartbeat"),
    )
}
