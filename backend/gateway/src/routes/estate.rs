use std::sync::Arc;

use axum::{Extension, Json};
use serde::Serialize;

use crate::auth::token::AuthClaims;
use crate::store::EstateStore;

#[derive(Serialize)]
pub struct EstateGraph {
    nodes: Vec<sentinella_types::service::Service>,
    edges: Vec<sentinella_types::service::GraphEdge>,
}

/// GET /api/estate
pub async fn get_estate(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<Vec<crate::fixtures::EstateHost>> {
    Json(store.estate())
}

/// GET /api/estate/graph
pub async fn get_estate_graph(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<EstateGraph> {
    Json(EstateGraph {
        nodes: store.services(),
        edges: store.graph_edges(),
    })
}
