#![expect(
    dead_code,
    reason = "auth, the ledger, and the auth gate on /api/stream are not wired up yet"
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

pub mod errors;
pub mod fixtures;
pub mod sse;

use std::sync::Arc;

use axum::{
    http::StatusCode,
    routing::{get, post},
    Extension, Router,
};

use crate::auth::revocation::RevocationStore;
use crate::auth::service::TokenService;
use sentinella_types::event::HandshakeEvent;
use tokio::sync::broadcast;

/// Builds the gateway's router. `handshakes` is the shared channel of validated handshake
/// events — created and owned by whoever embeds this router (the control plane, in
/// production; a throwaway channel that nothing publishes to, for standalone dev use).
/// Each `/api/stream` client subscribes to it independently via `.subscribe()`.
pub fn router(
    handshakes: broadcast::Sender<HandshakeEvent>,
    token_service: Arc<TokenService>,
    revocation_store: Arc<dyn RevocationStore>,
) -> Router {
    Router::new()
        // Estate
        .route("/api/estate", get(routes::estate::get_estate))
        .route("/api/coverage", get(routes::coverage::get_coverage))
        .route("/api/cbom/export", get(routes::cbom::export_cbom))
        .route("/api/estate/graph", get(routes::estate::get_estate_graph))
        // Findings
        .route("/api/findings", get(routes::findings::get_findings))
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
        .route(
            "/api/policy/{service}/non-downgradable",
            post(routes::policy::set_non_downgradable),
        )
        // Ledger
        .route("/api/ledger", get(routes::ledger::get_ledger))
        .route(
            "/api/ledger/{id}/proof",
            get(routes::ledger::get_ledger_proof),
        )
        // Auth
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/refresh", post(routes::auth::refresh))
        .route("/api/auth/logout", post(routes::auth::logout))
        // Health and SSE
        .route("/api/health", get(routes::health::health_check))
        .route("/api/stream", get(sse::event_stream))
        .fallback(fallback)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(handshakes)
        .layer(Extension(token_service))
        .layer(Extension(revocation_store))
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
    use crate::auth::revocation::{InMemoryRevocationStore, RevocationStore};
    use crate::auth::service::TokenService;
    use crate::sse;
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
        response::IntoResponse,
    };
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_token_service() -> Arc<TokenService> {
        Arc::new(TokenService::from_bytes(&[0x42; 32]).unwrap())
    }

    fn test_revocation_store() -> Arc<dyn RevocationStore> {
        Arc::new(InMemoryRevocationStore::new())
    }

    async fn request(method: Method, uri: &str, body: &str) -> (StatusCode, String) {
        let (_tx, response) = request_with_sender(method, uri, body).await;
        response
    }

    async fn request_with_sender(
        method: Method,
        uri: &str,
        body: &str,
    ) -> (sse::HandshakePublisher, (StatusCode, String)) {
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(tx.clone(), test_token_service(), test_revocation_store())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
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
            (Method::GET, "/api/remediations"),
            (Method::GET, "/api/ledger"),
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
                let response = router(tx, test_token_service(), test_revocation_store())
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
    async fn ledger_returns_not_implemented_until_signed_storage_is_connected() {
        let (status, body) = request(Method::GET, "/api/ledger", "").await;

        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(body.contains(r#""error""#));
    }

    #[tokio::test]
    async fn stream_requires_authentication() {
        // An unauthenticated request must never reach the stream.
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(tx, test_token_service(), test_revocation_store())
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

        let response = router(tx, service, test_revocation_store())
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
        store.revoke(&jti);

        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let response = router(tx, service, store)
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

        let sse_response = event_stream(already_expired, State(tx)).await;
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
}
