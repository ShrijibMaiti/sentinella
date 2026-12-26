use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use serde::Serialize;

use crate::auth::token::AuthClaims;
use crate::errors::ApiError;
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
) -> Result<Json<Vec<crate::fixtures::EstateHost>>, (StatusCode, Json<ApiError>)> {
    Ok(Json(store.estate().await?))
}

/// GET /api/estate/graph
pub async fn get_estate_graph(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<EstateGraph>, (StatusCode, Json<ApiError>)> {
    Ok(Json(EstateGraph {
        nodes: store.services().await?,
        edges: store.graph_edges().await?,
    }))
}
