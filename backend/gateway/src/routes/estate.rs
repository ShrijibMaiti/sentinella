use std::sync::Arc;

use axum::{Extension, Json};
use serde::Serialize;

use crate::store::EstateStore;

#[derive(Serialize)]
pub struct EstateGraph {
    nodes: Vec<sentinella_types::service::Service>,
    edges: Vec<sentinella_types::service::GraphEdge>,
}

/// GET /api/estate
pub async fn get_estate(
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<Vec<crate::fixtures::EstateHost>> {
    Json(store.estate())
}

/// GET /api/estate/graph
pub async fn get_estate_graph(
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<EstateGraph> {
    Json(EstateGraph {
        nodes: store.services(),
        edges: store.graph_edges(),
    })
}
