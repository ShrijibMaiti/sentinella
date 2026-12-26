#![expect(
    dead_code,
    reason = "some API handlers are not yet used by the current runtime"
)]

pub mod routes {
    pub mod auth;
    pub mod cbom;
    pub mod coverage;
    pub mod estate;
    pub mod findings;
    pub mod health;
    pub mod ledger;
    pub mod plan_items;
    pub mod policy;
    pub mod remediations;
}

pub mod auth;
pub mod dotenv;
pub mod errors;
pub mod fixtures;
pub mod ledger_store;
pub mod limits;
pub mod monitor;
pub mod remediator;
pub mod scan_requests;
pub mod sse;
pub mod store;

use std::sync::Arc;

use axum::{
    http::StatusCode,
    routing::{get, post},
    Extension, Router,
};
use sentinella_types::event::HandshakeEvent;
use tokio::sync::broadcast;

use crate::auth::credentials::CredentialStore;
use crate::auth::refresh_store::RefreshTokenStore;
use crate::auth::revocation::RevocationStore;
use crate::auth::service::TokenService;
use crate::ledger_store::LedgerStore;
use crate::remediator::{NoRemediator, Remediator};
use crate::store::EstateStore;

/// Wraps the configured Origin accepted on cookie-mutating auth routes.
#[derive(Debug, Clone)]
pub struct AllowedOrigin(pub String);

/// Configuration required to build the gateway router.
pub struct RouterConfig {
    pub handshakes: broadcast::Sender<HandshakeEvent>,
    pub migration_events: sse::MigrationPublisher,
    pub token_service: Arc<TokenService>,
    pub revocation_store: Arc<dyn RevocationStore>,
    pub refresh_token_store: Arc<dyn RefreshTokenStore>,
    pub allowed_origin: AllowedOrigin,
    pub credential_store: Arc<dyn CredentialStore>,
    pub estate_store: Arc<dyn EstateStore>,
    pub ledger_store: Arc<dyn LedgerStore>,
    pub handshake_monitor: Arc<monitor::HandshakeMonitor>,
    pub remediator: Arc<dyn Remediator>,
    pub scan_requests: Arc<dyn scan_requests::ScanRequestStore>,
}

/// Builds the gateway router with no ledger and no migration events, as the standalone gateway
/// and the tests run it.
pub fn router(
    handshakes: broadcast::Sender<HandshakeEvent>,
    token_service: Arc<TokenService>,
    revocation_store: Arc<dyn RevocationStore>,
    refresh_token_store: Arc<dyn RefreshTokenStore>,
    allowed_origin: AllowedOrigin,
    credential_store: Arc<dyn CredentialStore>,
    estate_store: Arc<dyn EstateStore>,
) -> Router {
    let (migration_events, _migration_rx) = broadcast::channel(4096);

    router_with_ledger(RouterConfig {
        handshakes,
        migration_events,
        token_service,
        revocation_store,
        refresh_token_store,
        allowed_origin,
        credential_store,
        estate_store,
        ledger_store: Arc::new(crate::ledger_store::NoLedger),
        handshake_monitor: Arc::new(monitor::HandshakeMonitor::new()),
        remediator: Arc::new(NoRemediator),
        scan_requests: Arc::new(scan_requests::InMemoryScanRequestStore::default()),
    })
}

/// Builds the gateway router with the supplied ledger and monitor configuration.
pub fn router_with_ledger(config: RouterConfig) -> Router {
    let RouterConfig {
        handshakes,
        migration_events,
        token_service,
        revocation_store,
        refresh_token_store,
        allowed_origin,
        credential_store,
        estate_store,
        ledger_store,
        handshake_monitor,
        remediator,
        scan_requests,
    } = config;

    handshake_monitor.start(handshakes.subscribe());

    // Every route but health and auth needs a signed-in user: each handler takes `AuthClaims`.
    Router::new()
        // Estate
        .route("/api/estate", get(routes::estate::get_estate))
        .route("/api/coverage", get(routes::coverage::get_coverage))
        .route("/api/cbom/export", get(routes::cbom::export_cbom))
        .route("/api/estate/graph", get(routes::estate::get_estate_graph))
        // Findings
        .route("/api/findings", get(routes::findings::get_findings))
        .route(
            "/api/findings/summary",
            get(routes::findings::get_finding_summary),
        )
        .route(
            "/api/findings/{id}",
            get(routes::findings::get_finding_by_id),
        )
        // Plan items
        .route("/api/plan-items", get(routes::plan_items::get_plan_items))
        // Remediations
        .route(
            "/api/remediations",
            get(routes::remediations::get_remediations),
        )
        .route(
            "/api/remediations/{id}/stage",
            post(routes::remediations::stage_remediation),
        )
        .route(
            "/api/remediations/{id}/promote",
            post(routes::remediations::promote_remediation),
        )
        .route(
            "/api/remediations/{id}/rollback",
            post(routes::remediations::rollback_remediation),
        )
        // Policy
        .route("/api/policy/{service}", get(routes::policy::get_policy))
        .route(
            "/api/policy/{service}/non-downgradable",
            post(routes::policy::set_non_downgradable),
        )
        // Ledger
        .route("/api/ledger", get(routes::ledger::get_ledger))
        .route(
            "/api/ledger/public-key",
            get(routes::ledger::get_ledger_public_key),
        )
        .route(
            "/api/ledger/{id}/proof",
            get(routes::ledger::get_ledger_proof),
        )
        // Auth
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/refresh", post(routes::auth::refresh))
        .route("/api/auth/logout", post(routes::auth::logout))
        // Scan requests: anyone may send one, admins read them.
        .route(
            "/api/scan-requests",
            post(scan_requests::create).get(scan_requests::list),
        )
        .route(
            "/api/scan-requests/{id}/status",
            post(scan_requests::set_status),
        )
        // Health and SSE
        .route("/api/health", get(routes::health::health_check))
        .route("/api/stream", get(sse::event_stream))
        .fallback(fallback)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(handshakes)
        .layer(Extension(migration_events))
        .layer(Extension(token_service))
        .layer(Extension(revocation_store))
        .layer(Extension(refresh_token_store))
        .layer(Extension(allowed_origin))
        .layer(Extension(credential_store))
        .layer(Extension(estate_store))
        .layer(Extension(ledger_store))
        .layer(Extension(handshake_monitor))
        .layer(Extension(remediator))
        .layer(Extension(scan_requests))
        .layer(Extension(Arc::new(limits::Limits::default())))
}

/// Compatibility wrapper for callers using the monitor-oriented builder name.
pub fn router_with_monitor(config: RouterConfig) -> Router {
    router_with_ledger(config)
}

async fn fallback() -> impl axum::response::IntoResponse {
    errors::ApiError::not_found("no such route")
}

async fn method_not_allowed() -> impl axum::response::IntoResponse {
    errors::ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed",
    )
}

#[cfg(test)]
mod tests {
    use super::router;
    use crate::auth::credentials::{CredentialStore, StaticCredentialStore};
    use crate::auth::refresh_store::{InMemoryRefreshTokenStore, RefreshTokenStore};
    use crate::auth::revocation::{InMemoryRevocationStore, RevocationStore};
    use crate::auth::service::TokenService;
    use crate::remediator::RemediatorError;
    use crate::sse;
    use crate::store::{EstateStore, InMemoryEstateStore};
    use crate::AllowedOrigin;
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
        response::IntoResponse,
    };
    use http_body_util::BodyExt;
    use sentinella_types::remediation::{Policy, Remediation, State};
    use std::sync::Arc;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn test_token_service() -> Arc<TokenService> {
        Arc::new(TokenService::from_bytes(&[0x42; 32]).unwrap())
    }

    fn test_revocation_store() -> Arc<dyn RevocationStore> {
        Arc::new(InMemoryRevocationStore::new())
    }

    fn test_refresh_token_store() -> Arc<dyn RefreshTokenStore> {
        Arc::new(InMemoryRefreshTokenStore::new())
    }

    fn test_allowed_origin() -> AllowedOrigin {
        AllowedOrigin("http://127.0.0.1:3000".to_string())
    }

    fn test_credential_store() -> Arc<dyn CredentialStore> {
        Arc::new(StaticCredentialStore::new())
    }

    fn test_estate_store() -> Arc<dyn EstateStore> {
        Arc::new(InMemoryEstateStore::new())
    }

    async fn request(method: Method, uri: &str, body: &str) -> (StatusCode, String) {
        let (_tx, response) = request_with_sender(method, uri, body).await;
        response
    }

    fn viewer_token() -> String {
        use crate::auth::roles::Role;
        test_token_service()
            .issue("test-viewer", &Role::Viewer)
            .unwrap()
            .0
    }

    async fn request_with_sender(
        method: Method,
        uri: &str,
        body: &str,
    ) -> (sse::HandshakePublisher, (StatusCode, String)) {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx.clone(),
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", viewer_token()))
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();

        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();

        (tx, (status, body))
    }

    #[tokio::test]
    async fn get_findings_returns_expected_response() {
        let (status, body) = request(Method::GET, "/api/findings", "").await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(value["items"].as_array().unwrap().len(), 2);
        assert!(value["next_cursor"].is_null());

        assert_eq!(
            value["items"][0]["id"],
            "55555555-5555-5555-5555-555555555555"
        );

        assert_eq!(value["items"][0]["primitive"], "rsa");
        assert_eq!(value["items"][1]["primitive"], "ecdsa");
    }

    #[tokio::test]
    async fn get_finding_by_id_returns_expected_finding() {
        let (status, body) = request(
            Method::GET,
            "/api/findings/66666666-6666-6666-6666-666666666666",
            "",
        )
        .await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(value["id"], "66666666-6666-6666-6666-666666666666");
        assert_eq!(value["primitive"], "ecdsa");
        assert_eq!(value["risk_level"], "medium");
        assert!(value["risk_rationale"].is_string());
    }

    #[tokio::test]
    async fn get_finding_by_id_returns_not_found_for_unknown_id() {
        let (status, body) = request(
            Method::GET,
            "/api/findings/77777777-7777-7777-7777-777777777777",
            "",
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(value["error"]["code"], "not_found");
    }

    #[tokio::test]
    async fn get_remediations_returns_expected_response() {
        let (status, body) = request(Method::GET, "/api/remediations", "").await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(value["items"].is_array());
        assert!(!value["items"].as_array().unwrap().is_empty());
        assert!(value["next_cursor"].is_null());
    }

    #[tokio::test]
    async fn get_estate_returns_host_array() {
        let (status, body) = request(Method::GET, "/api/estate", "").await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(value.is_array());
    }

    #[tokio::test]
    async fn get_estate_graph_returns_nodes_and_edges() {
        let (status, body) = request(Method::GET, "/api/estate/graph", "").await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(value["nodes"].is_array());
        assert!(value["edges"].is_array());
    }

    #[tokio::test]
    async fn smoke_test_all_routes() {
        let routes = [
            (Method::GET, "/api/estate"),
            (Method::GET, "/api/coverage"),
            (Method::GET, "/api/cbom/export"),
            (Method::GET, "/api/estate/graph"),
            (Method::GET, "/api/findings"),
            (Method::GET, "/api/plan-items"),
            (Method::GET, "/api/findings/summary"),
            (Method::GET, "/api/remediations"),
            (Method::GET, "/api/ledger"),
            (Method::GET, "/api/ledger/public-key"),
            (Method::GET, "/api/health"),
            (Method::POST, "/api/auth/login"),
            (Method::POST, "/api/auth/refresh"),
            (Method::POST, "/api/auth/logout"),
            (Method::GET, "/api/stream"),
            (Method::GET, "/api/findings/not-a-uuid"),
            (Method::POST, "/api/remediations/not-a-uuid/stage"),
            (Method::POST, "/api/remediations/not-a-uuid/promote"),
            (Method::POST, "/api/remediations/not-a-uuid/rollback"),
            (Method::POST, "/api/policy/not-a-uuid/non-downgradable"),
            (Method::GET, "/api/ledger/not-a-uuid/proof"),
        ];

        for (method, uri) in routes {
            if uri == "/api/stream" {
                // SSE responses never end, so the generic `request()` helper (which calls
                // `.collect()` on the body) would hang forever here. Just check the status
                // without consuming the body.
                //
                // PASETO verification is active. A placeholder bearer token must be rejected.
                let (tx, _rx) = tokio::sync::broadcast::channel(1);
                let response = router(
                    tx,
                    test_token_service(),
                    test_revocation_store(),
                    test_refresh_token_store(),
                    test_allowed_origin(),
                    test_credential_store(),
                    test_estate_store(),
                )
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(uri)
                        .header("authorization", "Bearer placeholder")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::UNAUTHORIZED,
                    "{method} {uri}"
                );
                continue;
            }

            let (status, body) = request(method.clone(), uri, "{}").await;

            assert_ne!(
                status,
                StatusCode::NOT_FOUND,
                "{method} {uri} was not registered"
            );

            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {uri} has the wrong method"
            );

            if !status.is_success() {
                assert!(
                    body.contains(r#""error""#),
                    "{method} {uri} returned {status} without standard error body: {body}"
                );
            }
        }

        // Validate the expanded health response contract, as an anonymous caller sees it.
        let (status, health) =
            health_request_with_auth(None, test_token_service(), test_revocation_store()).await;
        assert_eq!(status, StatusCode::OK);

        assert!(health["status"].is_string());
        assert!(health["version"].is_string());
        assert!(health["uptime_seconds"].is_number());
        assert!(health["checked_at"].is_string());

        assert_eq!(health["handshakes"]["window_seconds"], 300);
        assert!(health["handshakes"]["total"].is_number());
        assert!(health["handshakes"]["succeeded"].is_number());
        assert!(health["handshakes"]["failed"]["client"].is_number());
        assert!(health["handshakes"]["failed"]["service"].is_number());
        assert!(health["handshakes"]["refused"].is_number());

        // These metrics are nullable when there is insufficient traffic.
        assert!(
            health["handshakes"]["success_rate"].is_number()
                || health["handshakes"]["success_rate"].is_null()
        );
        assert!(
            health["handshakes"]["p95_ms"].is_number() || health["handshakes"]["p95_ms"].is_null()
        );

        assert!(health["handshakes"]["slo"]["success_rate"].is_number());
        assert!(health["handshakes"]["slo"]["p95_ms"].is_number());

        // Unauthenticated health requests must not expose service IDs.
        assert!(health.get("breaches").is_none());
        assert!(health.get("services").is_none());
        assert!(health.get("series").is_none());

        let (status, body) = request(Method::GET, "/api/findings/not-a-uuid", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains(r#""error""#));

        let (status, body) = request(Method::POST, "/api/auth/login", "{invalid").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains(r#""error""#));

        let (status, body) = request(Method::GET, "/api/unknown-route", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains(r#""error""#));

        let (status, body) = request(Method::GET, "/api/auth/login", "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(body.contains(r#""error""#));
    }

    #[tokio::test]
    async fn login_succeeds_with_valid_credentials_and_sets_refresh_cookie() {
        let (status, body) = request(
            Method::POST,
            "/api/auth/login",
            r#"{"username":"viewer","password":"viewer-dev-pw"}"#,
        )
        .await;

        assert_eq!(status, StatusCode::OK);

        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(value["access_token"].is_string());
        assert_eq!(value["token_type"], "Bearer");
        assert_eq!(value["role"], "viewer");
    }

    #[tokio::test]
    async fn login_sets_httponly_refresh_cookie() {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"username":"viewer","password":"viewer-dev-pw"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let set_cookie = response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .expect("expected a Set-Cookie header")
            .to_str()
            .unwrap()
            .to_string();

        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("Secure"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Path=/api/auth"));
    }

    fn app() -> axum::Router {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);
        router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
    }

    fn from_client(method: Method, uri: &str, client: &str, body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("origin", "http://127.0.0.1:3000")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                client.parse().unwrap(),
            ));
        request
    }

    const SCAN_REQUEST: &str = r#"{"name":"Ada","email":"ada@example.org","organisation":"Example",
        "estate":"Two web servers","authorised":true}"#;

    #[tokio::test]
    async fn anyone_may_ask_for_a_scan_a_few_times_an_hour_and_only_admins_read_them() {
        let app = app();
        let send = |client: &str, body: &str| {
            app.clone().oneshot(from_client(
                Method::POST,
                "/api/scan-requests",
                client,
                body,
            ))
        };
        for _ in 0..3 {
            let response = send("198.51.100.7:4000", SCAN_REQUEST).await.unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }
        let refused = send("198.51.100.7:4001", SCAN_REQUEST).await.unwrap();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().contains_key("retry-after"));
        let other = send(
            "198.51.100.8:4000",
            r#"{"name":"","email":"x","organisation":"o","estate":"e","authorised":true}"#,
        )
        .await
        .unwrap();
        assert_eq!(
            other.status(),
            StatusCode::BAD_REQUEST,
            "another address is counted apart"
        );

        let mut foreign = from_client(
            Method::POST,
            "/api/scan-requests",
            "198.51.100.9:1",
            SCAN_REQUEST,
        );
        foreign
            .headers_mut()
            .insert("origin", "http://evil.example.com".parse().unwrap());
        assert_eq!(
            app.clone().oneshot(foreign).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let list = |token: String| {
            app.clone().oneshot(
                Request::builder()
                    .uri("/api/scan-requests")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(
            list(viewer_token()).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let (admin, _) = test_token_service()
            .issue("test-admin", &crate::auth::roles::Role::Admin)
            .unwrap();
        let response = list(admin.clone()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["status"], "new");

        let id = items[0]["id"].as_str().unwrap();
        let mut change = from_client(
            Method::POST,
            &format!("/api/scan-requests/{id}/status"),
            "127.0.0.1:1",
            r#"{"status":"contacted"}"#,
        );
        change
            .headers_mut()
            .insert("authorization", format!("Bearer {admin}").parse().unwrap());
        let changed = app.clone().oneshot(change).await.unwrap();
        assert_eq!(changed.status(), StatusCode::OK);
        let body = axum::body::to_bytes(changed.into_body(), usize::MAX)
            .await
            .unwrap();
        let changed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(changed["status"], "contacted");
        assert_eq!(changed["updated_by"], "test-admin");
    }

    #[tokio::test]
    async fn a_bot_filling_the_hidden_field_is_answered_but_not_kept() {
        let app = app();
        let bot =
            SCAN_REQUEST.replace(r#""authorised":true"#, r#""authorised":true,"website":"x""#);
        let response = app
            .clone()
            .oneshot(from_client(
                Method::POST,
                "/api/scan-requests",
                "198.51.100.7:1",
                &bot,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"id":null}"#);
    }

    #[tokio::test]
    async fn guessing_one_account_is_stopped_from_any_number_of_addresses() {
        let app = app();
        let guess = r#"{"username":"viewer","password":"wrong"}"#;
        for i in 0..10 {
            let client = format!("203.0.113.{i}:1");
            let response = app
                .clone()
                .oneshot(from_client(Method::POST, "/api/auth/login", &client, guess))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        // Even the right password waits now: the count comes before the check.
        let right = r#"{"username":" Viewer ","password":"viewer-dev-pw"}"#;
        let response = app
            .clone()
            .oneshot(from_client(
                Method::POST,
                "/api/auth/login",
                "203.0.113.50:1",
                right,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let other = r#"{"username":"operator","password":"wrong"}"#;
        let response = app
            .oneshot(from_client(
                Method::POST,
                "/api/auth/login",
                "203.0.113.50:1",
                other,
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "other accounts are unaffected"
        );
    }

    #[tokio::test]
    async fn login_rejects_wrong_password() {
        let (status, body) = request(
            Method::POST,
            "/api/auth/login",
            r#"{"username":"viewer","password":"wrong"}"#,
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains(r#""invalid_credentials""#));
    }

    #[tokio::test]
    async fn refresh_without_origin_header_is_forbidden() {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/refresh")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn refresh_with_wrong_origin_is_forbidden() {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/refresh")
                .header("origin", "http://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn full_login_then_refresh_rotates_the_refresh_cookie() {
        let token_service = test_token_service();
        let revocation_store = test_revocation_store();
        let refresh_token_store = test_refresh_token_store();
        let credential_store = test_credential_store();
        let estate_store = test_estate_store();

        let build_router = || {
            let (tx, _rx) = tokio::sync::broadcast::channel(16);
            router(
                tx,
                token_service.clone(),
                revocation_store.clone(),
                refresh_token_store.clone(),
                test_allowed_origin(),
                credential_store.clone(),
                estate_store.clone(),
            )
        };

        let login_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"username":"viewer","password":"viewer-dev-pw"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(login_response.status(), StatusCode::OK);

        let set_cookie = login_response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Extract just "sentinella_refresh=<value>" to forward as a request Cookie.
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        let refresh_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/refresh")
                    .header("origin", "http://127.0.0.1:3000")
                    .header("cookie", cookie_pair.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(refresh_response.status(), StatusCode::OK);

        let new_set_cookie = refresh_response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .expect("expected a rotated Set-Cookie header")
            .to_str()
            .unwrap()
            .to_string();

        let new_cookie_pair = new_set_cookie.split(';').next().unwrap().to_string();

        // Rotation must produce a different cookie value, not reissue the same one.
        assert_ne!(cookie_pair, new_cookie_pair);

        // Replaying the now-rotated-away original token must be rejected and
        // must revoke the whole family: a second refresh with the OLD cookie
        // should fail.
        let replay_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/refresh")
                    .header("origin", "http://127.0.0.1:3000")
                    .header("cookie", cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);

        let replay_bytes = replay_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let replay_body = String::from_utf8(replay_bytes.to_vec()).unwrap();
        assert!(replay_body.contains("refresh_token_reused"));

        // Reuse detection must also kill the NEW token from the same family:
        // the legitimate rotated token should no longer work either.
        let after_reuse_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/refresh")
                    .header("origin", "http://127.0.0.1:3000")
                    .header("cookie", new_cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(after_reuse_response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn logout_without_origin_header_is_forbidden() {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn logout_clears_cookie_and_revokes_refresh_family() {
        let token_service = test_token_service();
        let revocation_store = test_revocation_store();
        let refresh_token_store = test_refresh_token_store();
        let credential_store = test_credential_store();
        let estate_store = test_estate_store();

        let build_router = || {
            let (tx, _rx) = tokio::sync::broadcast::channel(16);
            router(
                tx,
                token_service.clone(),
                revocation_store.clone(),
                refresh_token_store.clone(),
                test_allowed_origin(),
                credential_store.clone(),
                estate_store.clone(),
            )
        };

        let login_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"username":"viewer","password":"viewer-dev-pw"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let set_cookie = login_response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let body = login_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let bearer = format!("Bearer {}", body["access_token"].as_str().unwrap());

        let logout_response = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/logout")
                    .header("origin", "http://127.0.0.1:3000")
                    .header("authorization", bearer.clone())
                    .header("cookie", cookie_pair.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(logout_response.status(), StatusCode::NO_CONTENT);

        let cleared_cookie = logout_response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .expect("expected logout to set a clearing Set-Cookie header")
            .to_str()
            .unwrap()
            .to_string();
        assert!(cleared_cookie.contains("Max-Age=0"));

        // The now-logged-out refresh token must no longer work.
        let refresh_after_logout = build_router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/auth/refresh")
                    .header("origin", "http://127.0.0.1:3000")
                    .header("cookie", cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(refresh_after_logout.status(), StatusCode::UNAUTHORIZED);

        // Nor the access token it was sent with.
        let read_after_logout = build_router()
            .oneshot(
                Request::builder()
                    .uri("/api/estate")
                    .header("authorization", bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_after_logout.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn every_read_needs_a_login() {
        for uri in [
            "/api/estate",
            "/api/estate/graph",
            "/api/coverage",
            "/api/cbom/export",
            "/api/findings",
            "/api/findings/66666666-6666-6666-6666-666666666666",
            "/api/plan-items",
            "/api/remediations",
            "/api/ledger",
            "/api/ledger/public-key",
            "/api/ledger/66666666-6666-6666-6666-666666666666/proof",
            "/api/policy/33333333-3333-3333-3333-333333333333",
        ] {
            let (tx, _rx) = tokio::sync::broadcast::channel(1);
            let response = router(
                tx,
                test_token_service(),
                test_revocation_store(),
                test_refresh_token_store(),
                test_allowed_origin(),
                test_credential_store(),
                test_estate_store(),
            )
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    const COMMANDS: [(&str, &str); 4] = [
        (
            "/api/remediations/77777777-7777-7777-7777-777777777777/stage",
            "",
        ),
        (
            "/api/remediations/77777777-7777-7777-7777-777777777777/promote",
            "",
        ),
        (
            "/api/remediations/77777777-7777-7777-7777-777777777777/rollback",
            r#"{"to":"staged"}"#,
        ),
        (
            "/api/policy/33333333-3333-3333-3333-333333333333/non-downgradable",
            r#"{"non_downgradable":true}"#,
        ),
    ];

    fn command(uri: &str, body: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn a_gateway_without_a_control_plane_refuses_commands() {
        use crate::auth::roles::Role;

        let (operator, _) = test_token_service()
            .issue("test-operator", &Role::Operator)
            .unwrap();
        for (uri, body) in COMMANDS {
            let (tx, _rx) = tokio::sync::broadcast::channel(1);
            let response = router(
                tx,
                test_token_service(),
                test_revocation_store(),
                test_refresh_token_store(),
                test_allowed_origin(),
                test_credential_store(),
                test_estate_store(),
            )
            .oneshot(command(uri, body, &operator))
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        }
    }

    /// Remembers what it was asked, and refuses everything as busy.
    #[derive(Default)]
    struct Recording(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl crate::remediator::Remediator for Recording {
        async fn stage(&self, id: Uuid, actor: &str) -> Result<Remediation, RemediatorError> {
            self.0.lock().unwrap().push(format!("{actor} stage {id}"));
            Err(RemediatorError::Busy)
        }
        async fn promote(&self, id: Uuid, actor: &str) -> Result<Remediation, RemediatorError> {
            self.0.lock().unwrap().push(format!("{actor} promote {id}"));
            Err(RemediatorError::Busy)
        }
        async fn rollback(
            &self,
            id: Uuid,
            to: State,
            actor: &str,
        ) -> Result<Remediation, RemediatorError> {
            self.0
                .lock()
                .unwrap()
                .push(format!("{actor} rollback {id} to {to}"));
            Err(RemediatorError::Busy)
        }
        async fn set_non_downgradable(
            &self,
            service: Uuid,
            on: bool,
            actor: &str,
        ) -> Result<Policy, RemediatorError> {
            self.0
                .lock()
                .unwrap()
                .push(format!("{actor} policy {service} {on}"));
            Err(RemediatorError::Busy)
        }
    }

    #[tokio::test]
    async fn commands_go_to_the_remediator_as_the_signed_in_operator() {
        use crate::auth::roles::Role;

        let recording = Arc::new(Recording::default());
        let app = |remediator: Arc<Recording>| {
            let (handshakes, _) = tokio::sync::broadcast::channel(1);
            let (migration_events, _) = tokio::sync::broadcast::channel(1);
            super::router_with_ledger(super::RouterConfig {
                handshakes,
                migration_events,
                token_service: test_token_service(),
                revocation_store: test_revocation_store(),
                refresh_token_store: test_refresh_token_store(),
                allowed_origin: test_allowed_origin(),
                credential_store: test_credential_store(),
                estate_store: test_estate_store(),
                ledger_store: Arc::new(crate::ledger_store::NoLedger),
                handshake_monitor: Arc::new(crate::monitor::HandshakeMonitor::new()),
                remediator,
                scan_requests: Arc::new(crate::scan_requests::InMemoryScanRequestStore::default()),
            })
        };
        let (sneha, _) = test_token_service()
            .issue("sneha", &Role::Operator)
            .unwrap();
        for (uri, body) in COMMANDS {
            let response = app(recording.clone())
                .oneshot(command(uri, body, &sneha))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{uri}");
        }
        assert_eq!(
            *recording.0.lock().unwrap(),
            [
                "sneha stage 77777777-7777-7777-7777-777777777777",
                "sneha promote 77777777-7777-7777-7777-777777777777",
                "sneha rollback 77777777-7777-7777-7777-777777777777 to staged",
                "sneha policy 33333333-3333-3333-3333-333333333333 true",
            ]
        );

        // Who did it comes from the token alone, and a viewer gets nowhere.
        let refused = [
            (
                "/api/policy/33333333-3333-3333-3333-333333333333/non-downgradable",
                r#"{"non_downgradable":true,"set_by":"someone-else"}"#,
            ),
            (
                "/api/remediations/77777777-7777-7777-7777-777777777777/rollback",
                "",
            ),
        ];
        for (uri, body) in refused {
            let response = app(recording.clone())
                .oneshot(command(uri, body, &sneha))
                .await
                .unwrap();
            assert!(
                response.status().is_client_error(),
                "{uri}: {}",
                response.status()
            );
        }
        let (viewer, _) = test_token_service().issue("v", &Role::Viewer).unwrap();
        let (uri, body) = COMMANDS[0];
        let response = app(recording.clone())
            .oneshot(command(uri, body, &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            recording.0.lock().unwrap().len(),
            4,
            "nothing more reached it"
        );
    }

    #[tokio::test]
    async fn stream_requires_authentication() {
        // An unauthenticated request must never reach the stream.
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            test_token_service(),
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn stream_accepts_valid_token() {
        use crate::auth::roles::Role;

        let service = test_token_service();
        let (token, _expires_at) = service.issue("test-user", &Role::Viewer).unwrap();

        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            service,
            test_revocation_store(),
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/stream")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        // Do not consume the SSE body: the stream is designed to remain open.
    }

    #[tokio::test]
    async fn stream_rejects_a_revoked_token() {
        use crate::auth::roles::Role;

        let service = test_token_service();
        let store = test_revocation_store();

        let (token, _) = service.issue("test-user", &Role::Viewer).unwrap();
        let jti = service.verify(&token).unwrap().jti;
        store.revoke(&jti).await.unwrap();

        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(
            tx,
            service,
            store,
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/stream")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert_eq!(value["error"]["code"], "token_revoked");
    }

    #[tokio::test]
    async fn stream_closes_when_the_token_is_already_expired() {
        // Exercise stream expiry behavior directly with already-expired claims.
        use crate::auth::roles::Role;
        use crate::auth::token::AuthClaims;
        use crate::sse::event_stream;
        use axum::extract::State;
        use std::time::Duration;

        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let already_expired = AuthClaims {
            sub: "test-user".to_string(),
            role: Role::Viewer,
            jti: "test-token".to_string(),
            exp: 0, // Unix epoch: unambiguously in the past.
        };

        let (migrations, _) = tokio::sync::broadcast::channel(16);
        let sse_response =
            event_stream(already_expired, State(tx), axum::Extension(migrations)).await;
        let mut body = sse_response.into_response().into_body();

        // The stream should end (no more frames) almost immediately, not run forever.
        // A generous-but-bounded timeout: if this fires, the stream never closed.
        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(frame) = body.frame().await {
                frame.expect("frame error");
            }
        })
        .await;

        assert!(
            outcome.is_ok(),
            "stream did not close within 3 seconds of an already-expired token"
        );
    }

    async fn health_request_with_auth(
        token: Option<&str>,
        token_service: Arc<TokenService>,
        revocation_store: Arc<dyn RevocationStore>,
    ) -> (StatusCode, serde_json::Value) {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let mut builder = Request::builder().method(Method::GET).uri("/api/health");

        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }

        let response = router(
            tx,
            token_service,
            revocation_store,
            test_refresh_token_store(),
            test_allowed_origin(),
            test_credential_store(),
            test_estate_store(),
        )
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();

        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap();

        (status, value)
    }

    #[tokio::test]
    async fn health_is_accessible_without_a_token() {
        let (status, value) =
            health_request_with_auth(None, test_token_service(), test_revocation_store()).await;

        assert_eq!(status, StatusCode::OK);
        assert!(value["status"].is_string());
        assert!(value.get("breaches").is_none());
        assert!(value.get("services").is_none());
    }

    #[tokio::test]
    async fn health_is_accessible_with_an_invalid_token() {
        let (status, value) = health_request_with_auth(
            Some("invalid-token"),
            test_token_service(),
            test_revocation_store(),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert!(value.get("breaches").is_none());
        assert!(value.get("services").is_none());
    }

    #[tokio::test]
    async fn valid_token_receives_breaches_field() {
        use crate::auth::roles::Role;

        let token_service = test_token_service();
        let (token, _) = token_service.issue("health-test", &Role::Viewer).unwrap();

        let (status, value) =
            health_request_with_auth(Some(&token), token_service, test_revocation_store()).await;

        assert_eq!(status, StatusCode::OK);
        assert!(value["breaches"].is_array());
        assert!(value["services"].is_object());
        assert_eq!(value["series"].as_array().map(Vec::len), Some(30));
    }

    #[tokio::test]
    async fn revoked_token_does_not_receive_breaches_field() {
        use crate::auth::roles::Role;

        let token_service = test_token_service();
        let (token, _) = token_service.issue("health-test", &Role::Viewer).unwrap();
        let claims = token_service.verify(&token).unwrap();

        let revocation_store = Arc::new(InMemoryRevocationStore::new());
        revocation_store.revoke(&claims.jti).await.unwrap();

        let (status, value) =
            health_request_with_auth(Some(&token), token_service, revocation_store).await;

        assert_eq!(status, StatusCode::OK);
        assert!(value.get("breaches").is_none());
        assert!(value.get("services").is_none());
    }
}
