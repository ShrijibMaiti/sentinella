//! How often one client may try something: signing in, or asking for a scan.
//!
//! Counts live in this process, as the control plane is a single process: its ledger and its
//! Temporal worker are too.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header::RETRY_AFTER, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::errors::ApiError;

/// Past this many clients counted at once, a new one is refused until old counts expire, rather
/// than letting memory grow with every address an attacker can send from.
const MAX_KEYS: usize = 100_000;

pub struct RateLimiter {
    limit: u32,
    window: Duration,
    entries: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    /// At most `limit` attempts per key in each `window`.
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            entries: Mutex::default(),
        }
    }

    /// Counts one attempt for `key`. Over the limit, says how long until it may try again.
    pub fn check(&self, key: &str) -> Result<(), Limited> {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> Result<(), Limited> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= MAX_KEYS && !entries.contains_key(key) {
            entries.retain(|_, (start, _)| now.duration_since(*start) < self.window);
            if entries.len() >= MAX_KEYS {
                tracing::warn!(key, "too many clients counted at once: refusing a new one");
                return Err(Limited(self.window));
            }
        }
        let (start, count) = entries.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(*start) >= self.window {
            (*start, *count) = (now, 0);
        }
        if *count >= self.limit {
            return Err(Limited(self.window - now.duration_since(*start)));
        }
        *count += 1;
        Ok(())
    }
}

/// Refused for this long.
#[derive(Debug, PartialEq)]
pub struct Limited(pub Duration);

impl IntoResponse for Limited {
    fn into_response(self) -> Response {
        let seconds = self.0.as_secs().max(1);
        let mut response = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
            format!("Too many attempts. Try again in {}.", wait(seconds)),
        )
        .into_response();
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }
}

fn wait(seconds: u64) -> String {
    match seconds {
        1 => "a second".into(),
        s if s < 60 => format!("{s} seconds"),
        s if s < 120 => "a minute".into(),
        s => format!("{} minutes", s.div_ceil(60)),
    }
}

/// The address a request came from. Behind a reverse proxy on the same machine, which every
/// request then comes from, it is the address that proxy appended to `X-Forwarded-For`; that
/// header is ignored from anywhere else, where a client could write it. An IPv6 client counts
/// as its /64, which one machine can fill with addresses.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientAddr(pub Option<IpAddr>);

impl ClientAddr {
    pub fn key(&self) -> String {
        match self.0 {
            Some(IpAddr::V6(ip)) => {
                let s = ip.segments();
                Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).to_string() + "/64"
            }
            Some(ip) => ip.to_string(),
            None => "unknown".into(),
        }
    }
}

fn forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
}

impl<S: Send + Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip().to_canonical());
        Ok(ClientAddr(match peer {
            Some(ip) if ip.is_loopback() => forwarded(&parts.headers).or(Some(ip)),
            peer => peer,
        }))
    }
}

/// The limits the gateway applies. Each is a separate count.
pub struct Limits {
    /// Sign-in attempts from one address: enough for people who mistype, not for guessing.
    pub login_by_client: RateLimiter,
    /// Sign-in attempts for one account, from anywhere: guessing spread over many addresses.
    pub login_by_user: RateLimiter,
    /// Scan requests from one address.
    pub requests_by_client: RateLimiter,
    /// Scan requests from everyone: what a person can read in a day.
    pub requests_overall: RateLimiter,
}

impl Default for Limits {
    fn default() -> Self {
        const MINUTE: Duration = Duration::from_secs(60);
        Self {
            login_by_client: RateLimiter::new(20, 15 * MINUTE),
            login_by_user: RateLimiter::new(10, 15 * MINUTE),
            requests_by_client: RateLimiter::new(3, 60 * MINUTE),
            requests_overall: RateLimiter::new(100, 24 * 60 * MINUTE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_the_limit_per_window_then_says_how_long_to_wait() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let start = Instant::now();
        assert_eq!(limiter.check_at("a", start), Ok(()));
        assert_eq!(limiter.check_at("a", start), Ok(()));
        let later = start + Duration::from_secs(20);
        assert_eq!(
            limiter.check_at("a", later),
            Err(Limited(Duration::from_secs(40)))
        );
        assert_eq!(limiter.check_at("b", later), Ok(()), "keys count apart");
        assert_eq!(
            limiter.check_at("a", start + Duration::from_secs(60)),
            Ok(())
        );
    }

    #[tokio::test]
    async fn trusts_the_forwarded_address_only_from_a_local_proxy() {
        let parts = |peer: &str, forwarded_for: Option<&str>| {
            let mut request = axum::http::Request::builder();
            if let Some(value) = forwarded_for {
                request = request.header("x-forwarded-for", value);
            }
            let (mut parts, ()) = request.body(()).unwrap().into_parts();
            parts
                .extensions
                .insert(ConnectInfo::<SocketAddr>(peer.parse().unwrap()));
            parts
        };
        async fn addr(mut parts: Parts) -> String {
            ClientAddr::from_request_parts(&mut parts, &())
                .await
                .unwrap()
                .key()
        }
        // The proxy appends the address it saw; anything before it the client wrote.
        assert_eq!(
            addr(parts("127.0.0.1:5000", Some("6.6.6.6, 203.0.113.9"))).await,
            "203.0.113.9"
        );
        assert_eq!(
            addr(parts("198.51.100.7:5000", Some("203.0.113.9"))).await,
            "198.51.100.7"
        );
        assert_eq!(addr(parts("[::1]:5000", None)).await, "::/64");
        assert_eq!(
            addr(parts("[2001:db8:1:2:aaaa::1]:5000", None)).await,
            "2001:db8:1:2::/64"
        );
        assert_eq!(
            addr(parts("[::ffff:192.0.2.1]:5000", None)).await,
            "192.0.2.1"
        );
    }

    #[test]
    fn says_how_long_in_words() {
        assert_eq!(wait(1), "a second");
        assert_eq!(wait(30), "30 seconds");
        assert_eq!(wait(90), "a minute");
        assert_eq!(wait(14 * 60 + 1), "15 minutes");
    }
}
