//! Deletes sign-in rows that can no longer matter.

use sqlx::PgPool;

use super::service::{ACCESS_TOKEN_LIFETIME_SECONDS, REFRESH_TOKEN_LIFETIME_SECONDS};

/// A family is rotated each time it is used, so one left alone longer than a refresh token lives
/// has no token left that could be presented: deleting it changes nothing, since an unknown
/// family is refused like a reused one. An access token was issued before it was revoked, so it
/// has expired once its revocation is older than an access token lives.
///
/// A closed scan request goes 90 days after it was closed: it holds someone's name and email.
///
/// Returns how many families, revoked tokens and closed scan requests were deleted.
pub async fn prune(pool: &PgPool) -> Result<(u64, u64, u64), sqlx::Error> {
    let families = sqlx::query(
        "DELETE FROM refresh_token_families WHERE updated_at < now() - make_interval(secs => $1)",
    )
    .bind(REFRESH_TOKEN_LIFETIME_SECONDS as f64)
    .execute(pool)
    .await?;
    let tokens = sqlx::query(
        "DELETE FROM revoked_tokens WHERE revoked_at < now() - make_interval(secs => $1)",
    )
    .bind(ACCESS_TOKEN_LIFETIME_SECONDS as f64)
    .execute(pool)
    .await?;
    let requests = sqlx::query(
        "DELETE FROM scan_requests WHERE status = 'closed' AND updated_at < now() - interval '90 days'",
    )
    .execute(pool)
    .await?;
    Ok((
        families.rows_affected(),
        tokens.rows_affected(),
        requests.rows_affected(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = "../migrations")]
    async fn deletes_only_rows_that_no_longer_matter(pool: PgPool) {
        sqlx::query(
            "INSERT INTO refresh_token_families (family_id, current_jti, updated_at) VALUES
                ('stale', 'a', now() - interval '8 days'),
                ('used', 'b', now() - interval '6 days')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO revoked_tokens (jti, revoked_at) VALUES
                ('expired', now() - interval '6 minutes'),
                ('live', now() - interval '4 minutes')",
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO scan_requests (id, name, email, organisation, estate, status, updated_at) VALUES
                (gen_random_uuid(), 'a', 'a@b.c', 'o', 'e', 'closed', now() - interval '91 days'),
                (gen_random_uuid(), 'a', 'a@b.c', 'o', 'e', 'new', now() - interval '91 days'),
                (gen_random_uuid(), 'a', 'a@b.c', 'o', 'e', 'closed', now() - interval '89 days')",
        )
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(prune(&pool).await.unwrap(), (1, 1, 1));
        let left = |table: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, String>(table)
                    .fetch_all(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            left("SELECT family_id FROM refresh_token_families").await,
            ["used"]
        );
        assert_eq!(left("SELECT jti FROM revoked_tokens").await, ["live"]);
    }
}
