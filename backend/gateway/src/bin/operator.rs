use std::error::Error;
use std::io::{self, Write};

use sqlx::postgres::PgPoolOptions;

use gateway::auth::password::hash_password;
use gateway::auth::roles::Role;

fn parse_role(value: &str) -> Result<Role, &'static str> {
    match value {
        "viewer" => Ok(Role::Viewer),
        "operator" => Ok(Role::Operator),
        "admin" => Ok(Role::Admin),
        _ => Err("role must be viewer, operator, or admin"),
    }
}

fn role_as_str(role: &Role) -> &'static str {
    match role {
        Role::Viewer => "viewer",
        Role::Operator => "operator",
        Role::Admin => "admin",
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    gateway::dotenv::load()?;
    let args: Vec<String> = std::env::args().skip(1).collect();

    let [command, username, role_name] = args.as_slice() else {
        return Err("usage: sentinella-operator add <name> <role>\n\
             roles: viewer, operator, admin\n\
             password is read from stdin"
            .into());
    };

    if command != "add" {
        return Err("supported command: add".into());
    }

    if username.trim().is_empty() {
        return Err("username cannot be empty".into());
    }

    let role = parse_role(role_name)?;

    let database_url =
        std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not configured")?;

    eprint!("Password: ");
    io::stderr().flush()?;

    let mut password = String::new();
    io::stdin().read_line(&mut password)?;

    while password.ends_with('\n') || password.ends_with('\r') {
        password.pop();
    }

    if password.is_empty() {
        return Err("password cannot be empty".into());
    }

    let password_hash =
        hash_password(&password).map_err(|err| format!("failed to hash password: {err:?}"))?;
    drop(password);

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO operators (username, password_hash, role)
        VALUES ($1, $2, $3)
        "#,
    )
    .bind(username)
    .bind(password_hash)
    .bind(role_as_str(&role))
    .execute(&pool)
    .await?;

    pool.close().await;

    println!(
        "Operator '{username}' created with role '{}'.",
        role_as_str(&role)
    );

    Ok(())
}
