#![expect(
    dead_code,
    reason = "auth, the stream and the ledger are not wired up yet"
)]

mod routes {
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

mod auth {
    pub mod roles;
    pub mod token;
}

mod errors;
mod fixtures;
mod sse;

use axum::{
    http::StatusCode,
    routing::{get, post},
    Router,
};

use tokio::net::TcpListener;

fn app() -> Router {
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
}

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("Failed to bind to port 3000");

    println!("Sentinella Gateway running at http://127.0.0.1:3000");

    axum::serve(listener, app()).await.expect("Server failed");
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
    use super::app;
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn request(method: Method, uri: &str, body: &str) -> (StatusCode, String) {
        let response = app()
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

        (status, body)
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

        // Invalid path parameter
        let (status, body) = request(Method::GET, "/api/findings/not-a-uuid", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains(r#""error""#));

        // Malformed JSON
        let (status, body) = request(Method::POST, "/api/auth/login", "{invalid").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains(r#""error""#));

        // Unknown route
        let (status, body) = request(Method::GET, "/api/unknown-route", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains(r#""error""#));

        // Wrong HTTP method
        let (status, body) = request(Method::GET, "/api/auth/login", "").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(body.contains(r#""error""#));
    }
}
