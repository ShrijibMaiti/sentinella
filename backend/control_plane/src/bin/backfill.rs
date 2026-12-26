//! Scores every stored finding that predates the risk/remediation scorer.
//! Safe to re-run: already-scored findings are left untouched.

use sentinella_control_plane::store::PgStore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    gateway::dotenv::load()?;
    tracing_subscriber::fmt::init();
    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL must be set (e.g. postgres://user:pass@localhost/sentinella)")?;
    let pool = sqlx::PgPool::connect(&database_url).await?;
    let store = PgStore::new(pool);
    let scored = store.backfill_scores().await?;
    println!("scored {scored} finding(s)");
    Ok(())
}
