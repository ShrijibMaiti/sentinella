//! Requests for a scan from the public site: anyone may send one, only admins read them.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::auth::require_admin;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiJson, ApiPath};
use crate::limits::{ClientAddr, Limits};
use crate::store::StoreError;
use crate::AllowedOrigin;

type Refusal = (StatusCode, Json<ApiError>);

/// What the form sends. `website` is a field people never see: only a bot fills it in.
#[derive(Debug, Deserialize)]
pub struct ScanRequestForm {
    pub name: String,
    pub email: String,
    pub organisation: String,
    /// What they want scanned, in their words.
    pub estate: String,
    /// That they are allowed to have it scanned.
    pub authorised: bool,
    #[serde(default)]
    pub website: String,
}

/// A form that passed [`validate`], trimmed.
#[derive(Debug, Clone, PartialEq)]
pub struct NewScanRequest {
    pub name: String,
    pub email: String,
    pub organisation: String,
    pub estate: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    New,
    Contacted,
    Closed,
}

impl RequestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Contacted => "contacted",
            Self::Closed => "closed",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "new" => Ok(Self::New),
            "contacted" => Ok(Self::Contacted),
            "closed" => Ok(Self::Closed),
            other => Err(StoreError(format!("status: unknown value {other:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanRequest {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    pub organisation: String,
    pub estate: String,
    pub status: RequestStatus,
    pub received_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The admin who last changed the status.
    pub updated_by: Option<String>,
}

fn bad(field: &str, why: &str) -> Refusal {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        format!("{field}: {why}"),
    )
}

/// Trims each field and checks it is there, not too long, and holds no control characters
/// (`estate` may have line breaks). The email only has to look like one: whether it works shows
/// when someone answers.
pub fn validate(form: ScanRequestForm) -> Result<NewScanRequest, Refusal> {
    let field = |name: &str, value: &str, max: usize, lines: bool| {
        let value = value.trim().replace("\r\n", "\n");
        if value.is_empty() {
            return Err(bad(name, "required"));
        }
        if value.chars().count() > max {
            return Err(bad(name, &format!("at most {max} characters")));
        }
        if value
            .chars()
            .any(|c| c.is_control() && !(lines && c == '\n'))
        {
            return Err(bad(name, "has characters that cannot be shown"));
        }
        Ok(value)
    };
    let email = field("email", &form.email, 254, false)?;
    let looks_like_email = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && !email.contains(char::is_whitespace)
    });
    if !looks_like_email {
        return Err(bad("email", "not an email address"));
    }
    if !form.authorised {
        return Err(bad(
            "authorised",
            "Sentinella only scans systems whose owner agrees to it",
        ));
    }
    Ok(NewScanRequest {
        name: field("name", &form.name, 100, false)?,
        email,
        organisation: field("organisation", &form.organisation, 200, false)?,
        estate: field("estate", &form.estate, 2000, true)?,
    })
}

#[async_trait]
pub trait ScanRequestStore: Send + Sync {
    async fn add(&self, request: NewScanRequest) -> Result<Uuid, StoreError>;
    /// Newest first, `limit` of them, from before `cursor` when given.
    async fn page(
        &self,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, ScanRequest)>, StoreError>;
    async fn set_status(
        &self,
        id: Uuid,
        status: RequestStatus,
        by: &str,
    ) -> Result<Option<ScanRequest>, StoreError>;
}

/// For the standalone gateway and the tests. Lost on restart.
#[derive(Default)]
pub struct InMemoryScanRequestStore(Mutex<Vec<ScanRequest>>);

#[async_trait]
impl ScanRequestStore for InMemoryScanRequestStore {
    async fn add(&self, request: NewScanRequest) -> Result<Uuid, StoreError> {
        let now = Utc::now();
        let id = Uuid::new_v4();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ScanRequest {
                id,
                name: request.name,
                email: request.email,
                organisation: request.organisation,
                estate: request.estate,
                status: RequestStatus::New,
                received_at: now,
                updated_at: now,
                updated_by: None,
            });
        Ok(id)
    }

    async fn page(
        &self,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, ScanRequest)>, StoreError> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let end = cursor.map_or(all.len(), |c| {
            usize::try_from(c).unwrap_or(0).min(all.len())
        });
        Ok((0..end)
            .rev()
            .take(limit)
            .map(|i| (i as i64, all[i].clone()))
            .collect())
    }

    async fn set_status(
        &self,
        id: Uuid,
        status: RequestStatus,
        by: &str,
    ) -> Result<Option<ScanRequest>, StoreError> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(all.iter_mut().find(|r| r.id == id).map(|r| {
            (r.status, r.updated_at, r.updated_by) = (status, Utc::now(), Some(by.to_owned()));
            r.clone()
        }))
    }
}

pub struct PgScanRequestStore {
    pool: PgPool,
}

impl PgScanRequestStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// The columns `row` reads: sqlx takes only literal SQL.
macro_rules! columns {
    () => {
        "seq, id, name, email, organisation, estate, status, received_at, updated_at, updated_by"
    };
}

fn row(row: &sqlx::postgres::PgRow) -> Result<(i64, ScanRequest), StoreError> {
    let status: String = row.try_get("status")?;
    Ok((
        row.try_get("seq")?,
        ScanRequest {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            email: row.try_get("email")?,
            organisation: row.try_get("organisation")?,
            estate: row.try_get("estate")?,
            status: RequestStatus::parse(&status)?,
            received_at: row.try_get("received_at")?,
            updated_at: row.try_get("updated_at")?,
            updated_by: row.try_get("updated_by")?,
        },
    ))
}

#[async_trait]
impl ScanRequestStore for PgScanRequestStore {
    async fn add(&self, request: NewScanRequest) -> Result<Uuid, StoreError> {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO scan_requests (id, name, email, organisation, estate) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(&request.name)
        .bind(&request.email)
        .bind(&request.organisation)
        .bind(&request.estate)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn page(
        &self,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<Vec<(i64, ScanRequest)>, StoreError> {
        let query = concat!(
            "SELECT ",
            columns!(),
            " FROM scan_requests WHERE $1::bigint IS NULL OR seq < $1 ORDER BY seq DESC LIMIT $2"
        );
        let rows = sqlx::query(query)
            .bind(cursor)
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(row).collect()
    }

    async fn set_status(
        &self,
        id: Uuid,
        status: RequestStatus,
        by: &str,
    ) -> Result<Option<ScanRequest>, StoreError> {
        let query = concat!(
            "UPDATE scan_requests SET status = $2, updated_at = now(), updated_by = $3 ",
            "WHERE id = $1 RETURNING ",
            columns!()
        );
        let updated = sqlx::query(query)
            .bind(id)
            .bind(status.as_str())
            .bind(by)
            .fetch_optional(&self.pool)
            .await?;
        Ok(updated.as_ref().map(row).transpose()?.map(|(_, r)| r))
    }
}

#[derive(Debug, Serialize)]
pub struct Received {
    pub id: Option<Uuid>,
}

/// `POST /api/scan-requests` — open to anyone, from the console's own origin only, a few times
/// an hour per address and a hundred a day in all.
pub async fn create(
    headers: HeaderMap,
    client: ClientAddr,
    Extension(origin): Extension<AllowedOrigin>,
    Extension(limits): Extension<Arc<Limits>>,
    Extension(store): Extension<Arc<dyn ScanRequestStore>>,
    ApiJson(form): ApiJson<ScanRequestForm>,
) -> Result<impl IntoResponse, axum::response::Response> {
    crate::routes::auth::check_origin(&headers, &origin).map_err(IntoResponse::into_response)?;
    limits
        .requests_by_client
        .check(&client.key())
        .map_err(IntoResponse::into_response)?;
    if !form.website.is_empty() {
        // Answered as if taken, so a bot learns nothing from it.
        tracing::info!(client = %client.key(), "scan request from a bot dropped");
        return Ok((StatusCode::ACCEPTED, Json(Received { id: None })));
    }
    let request = validate(form).map_err(IntoResponse::into_response)?;
    // Only well-formed requests count towards everyone's limit, so junk cannot use it up.
    limits
        .requests_overall
        .check("all")
        .map_err(IntoResponse::into_response)?;
    let id = store
        .add(request)
        .await
        .map_err(|e| <Refusal>::from(e).into_response())?;
    tracing::info!(%id, "scan request received");
    Ok((StatusCode::ACCEPTED, Json(Received { id: Some(id) })))
}

#[derive(Debug, Deserialize)]
pub struct PageQuery {
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RequestPage {
    pub items: Vec<ScanRequest>,
    pub next_cursor: Option<String>,
}

const PAGE: usize = 50;

/// `GET /api/scan-requests?cursor=` — admins only, newest first.
pub async fn list(
    claims: AuthClaims,
    axum::extract::Query(query): axum::extract::Query<PageQuery>,
    Extension(store): Extension<Arc<dyn ScanRequestStore>>,
) -> Result<Json<RequestPage>, Refusal> {
    require_admin(&claims)?;
    let cursor = query.cursor.as_deref().map(str::parse::<i64>).transpose();
    let cursor = cursor.map_err(|_| ApiError::bad_request("cursor must be a next_cursor value"))?;
    let mut rows = store.page(cursor, PAGE + 1).await?;
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    Ok(Json(RequestPage {
        next_cursor: more
            .then(|| rows.last().map(|(seq, _)| seq.to_string()))
            .flatten(),
        items: rows.into_iter().map(|(_, r)| r).collect(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct StatusChange {
    pub status: RequestStatus,
}

/// `POST /api/scan-requests/{id}/status` — admins only.
pub async fn set_status(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
    Extension(store): Extension<Arc<dyn ScanRequestStore>>,
    ApiJson(change): ApiJson<StatusChange>,
) -> Result<Json<ScanRequest>, Refusal> {
    require_admin(&claims)?;
    store
        .set_status(id, change.status, &claims.sub)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such scan request"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> ScanRequestForm {
        ScanRequestForm {
            name: "  Ada  ".into(),
            email: "ada@example.org".into(),
            organisation: "Example".into(),
            estate: "Two web servers\r\nand a payments API".into(),
            authorised: true,
            website: String::new(),
        }
    }

    #[test]
    fn a_request_is_trimmed_and_checked_field_by_field() {
        let request = validate(form()).unwrap();
        assert_eq!(request.name, "Ada");
        assert_eq!(request.estate, "Two web servers\nand a payments API");

        let refused = |change: fn(&mut ScanRequestForm)| {
            let mut f = form();
            change(&mut f);
            validate(f).unwrap_err().1 .0.error.message
        };
        assert_eq!(refused(|f| f.name = "   ".into()), "name: required");
        assert_eq!(
            refused(|f| f.authorised = false).split(':').next(),
            Some("authorised")
        );
        for email in [
            "ada",
            "ada@",
            "@example.org",
            "ada@example",
            "a da@example.org",
            "ada@x@y.org",
            "ada@.org",
        ] {
            let mut f = form();
            f.email = email.into();
            let message = validate(f).unwrap_err().1 .0.error.message;
            assert!(message.starts_with("email:"), "{email}: {message}");
        }
        assert!(refused(|f| f.organisation = "a\u{7}b".into()).contains("cannot be shown"));
        assert!(refused(|f| f.estate = "x".repeat(2001)).contains("2000"));
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn requests_are_stored_newest_first_and_their_status_changes(pool: PgPool) {
        let store = PgScanRequestStore::new(pool);
        let first = store.add(validate(form()).unwrap()).await.unwrap();
        let second = store.add(validate(form()).unwrap()).await.unwrap();
        let page = store.page(None, 10).await.unwrap();
        let ids: Vec<_> = page.iter().map(|(_, r)| r.id).collect();
        assert_eq!(ids, [second, first]);
        let older = store.page(Some(page[0].0), 10).await.unwrap();
        assert_eq!(older.len(), 1);
        assert_eq!(older[0].1.id, first);

        let changed = store
            .set_status(first, RequestStatus::Contacted, "admin")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed.status, RequestStatus::Contacted);
        assert_eq!(changed.updated_by.as_deref(), Some("admin"));
        assert!(store
            .set_status(Uuid::new_v4(), RequestStatus::Closed, "admin")
            .await
            .unwrap()
            .is_none());
    }
}
