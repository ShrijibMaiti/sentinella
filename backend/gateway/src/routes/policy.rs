use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sentinella_types::remediation::Policy;

use crate::auth::require_operator;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiJson, ApiPath};
use crate::routes::remediations::not_wired;
use crate::store::EstateStore;

/// `GET /api/policy/{service}`. `set_by` and `set_at` are `None` if no one has set it, and the
/// service then allows classical clients.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PolicyView {
    pub service_id: Uuid,
    pub non_downgradable: bool,
    pub set_by: Option<String>,
    pub set_at: Option<DateTime<Utc>>,
}

pub async fn get_policy(
    ApiPath(service): ApiPath<Uuid>,
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<PolicyView>, (StatusCode, Json<ApiError>)> {
    if !store.services().iter().any(|s| s.id == service) {
        return Err(ApiError::not_found(format!("service {service}")));
    }
    let policy = store.policy(service);
    Ok(Json(PolicyView {
        service_id: service,
        non_downgradable: policy.as_ref().is_some_and(|p| p.non_downgradable),
        set_by: policy.as_ref().map(|p| p.set_by.clone()),
        set_at: policy.map(|p| p.set_at),
    }))
}

/// Request body intentionally has no `set_by` field — it must never be settable by the
/// caller. If a client sends one, it's silently ignored (serde just drops unknown fields
/// by default; add `#[serde(deny_unknown_fields)]` here if we want to reject it loudly
/// instead — worth deciding deliberately rather than by accident).
#[derive(Debug, Deserialize)]
pub struct SetPolicyRequest {
    pub non_downgradable: bool,
}

/// `POST /api/policy/{service}/non-downgradable` — role-gated. `set_by` will come from the
/// verified token's `sub`, never from the request body. Refused until commands reach agents,
/// because the agent is what refuses classical handshakes.
pub async fn set_non_downgradable(
    ApiPath(service): ApiPath<Uuid>,
    claims: AuthClaims,
    ApiJson(_body): ApiJson<SetPolicyRequest>,
) -> Result<Json<Policy>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    Err(not_wired(format!("the policy of service {service}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;
    use crate::store::InMemoryEstateStore;

    fn viewer() -> AuthClaims {
        AuthClaims {
            sub: "test-viewer".into(),
            role: Role::Viewer,
            jti: "test".into(),
            exp: 0,
        }
    }

    fn store() -> Extension<Arc<dyn EstateStore>> {
        Extension(Arc::new(InMemoryEstateStore::new()))
    }

    #[tokio::test]
    async fn a_service_no_one_has_set_allows_classical() {
        let service = crate::fixtures::services()[0].id;
        let Json(view) = get_policy(ApiPath(service), viewer(), store())
            .await
            .unwrap();
        assert_eq!(
            view,
            PolicyView {
                service_id: service,
                non_downgradable: false,
                set_by: None,
                set_at: None,
            }
        );
    }

    #[tokio::test]
    async fn an_unknown_service_has_no_policy() {
        let (status, _) = get_policy(ApiPath(Uuid::nil()), viewer(), store())
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
