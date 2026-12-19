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
    routing::{get, post},
    Router,
};

use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let app = Router::new()
        // Estate
        .route("/api/estate", get(routes::estate::get_estate))
        .route("/api/coverage", get(routes::coverage::get_coverage))
        .route("/api/cbom/export", get(routes::cbom::export_cbom))
        .route("/api/estate/graph", get(routes::estate::get_estate_graph))

        // Findings
        .route("/api/findings", get(routes::findings::get_findings))
        .route("/api/findings/{id}", get(routes::findings::get_finding_by_id))

        // Plan items
        .route("/api/plan-items", get(routes::plan_items::get_plan_items))

        // Remediations
        .route("/api/remediations", get(routes::remediations::get_remediations))
        .route("/api/remediations/{id}/stage", post(routes::remediations::stage_remediation))
        .route("/api/remediations/{id}/promote", post(routes::remediations::promote_remediation))
        .route("/api/remediations/{id}/rollback", post(routes::remediations::rollback_remediation))

        // Policy
        .route("/api/policy/{service}/non-downgradable", post(routes::policy::set_non_downgradable))

        // Ledger
        .route("/api/ledger", get(routes::ledger::get_ledger))
        .route("/api/ledger/{id}/proof", get(routes::ledger::get_ledger_proof))

        // Auth
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/refresh", post(routes::auth::refresh))
        .route("/api/auth/logout", post(routes::auth::logout))

        // Health and SSE
        .route("/api/health", get(routes::health::health_check))
        .route("/api/stream", get(sse::event_stream));

    let listener = TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("Failed to bind to port 3000");

    println!("Sentinella Gateway running at http://127.0.0.1:3000");

    axum::serve(listener, app)
        .await
        .expect("Server failed");
}
