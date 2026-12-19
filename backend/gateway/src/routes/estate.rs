use axum::Json;
use serde::Serialize;

use crate::fixtures;

#[derive(Serialize)]
pub struct EstateGraph {
    nodes: Vec<sentinella_types::service::Service>,
    edges: Vec<sentinella_types::service::GraphEdge>,
}

/// `GET /api/estate` — hosts, each with its services and the discovery methods that found them.
pub async fn get_estate() -> Json<Vec<fixtures::EstateHost>> {
    Json(fixtures::estate())
}

/// `GET /api/estate/graph` — `{nodes, edges}` for the dependency graph.
pub async fn get_estate_graph() -> Json<EstateGraph> {
    Json(EstateGraph {
        nodes: fixtures::services(),
        edges: fixtures::graph_edges(),
    })
}
