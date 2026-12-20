use axum::response::IntoResponse;

use crate::errors::ApiError;

pub async fn event_stream() -> impl IntoResponse {
    ApiError::not_implemented("the event stream is not implemented yet")
}
