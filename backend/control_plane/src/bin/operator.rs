//! Adds someone who can sign in to the console, or changes their password and role.

use std::error::Error;
use std::io::{self, IsTerminal};
use std::process::Command;

use gateway::auth::password::hash_password;
use gateway::auth::roles::Role;
use sqlx::PgPool;

const USAGE: &str = "usage: sentinella-operator <username> <viewer|operator|admin>
Reads the password from standard input, and asks for it twice on a terminal.
Adds the operator, or gives an existing one this password and role. Sessions open already keep the
role they had until they sign in again. DATABASE_URL must be set.";

const MIN_PASSWORD: usize = 12;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    gateway::dotenv::load()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [username, role] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let role = Role::parse(role).ok_or(USAGE)?;
    let database_url = std::env::var("DATABASE_URL").map_err(|_| USAGE)?;

    let password = read_password()?;
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("the password needs at least {MIN_PASSWORD} characters").into());
    }
    let hash = hash_password(&password).map_err(|e| e.to_string())?;

    let pool = PgPool::connect(&database_url).await?;
    sqlx::migrate!("../migrations").run(&pool).await?;
    // `xmax` is 0 exactly for a row that this statement inserted rather than updated.
    let added: bool = sqlx::query_scalar(
        "INSERT INTO operators (username, password_hash, role) VALUES ($1, $2, $3)
         ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role
         RETURNING xmax = 0",
    )
    .bind(username)
    .bind(hash)
    .bind(role.as_str())
    .fetch_one(&pool)
    .await?;

    let done = if added { "added" } else { "updated" };
    println!("{done} {username}, as {}", role.as_str());
    Ok(())
}

fn read_password() -> io::Result<String> {
    let terminal = io::stdin().is_terminal();
    let ask = |prompt: &str| {
        if terminal {
            eprint!("{prompt}");
            echo(false);
        }
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line);
        if terminal {
            echo(true);
            eprintln!();
        }
        read.map(|_| line.trim_end_matches(['\r', '\n']).to_owned())
    };
    let password = ask("password: ")?;
    if terminal && ask("again: ")? != password {
        return Err(io::Error::other("the two passwords differ"));
    }
    Ok(password)
}

/// Whether the terminal shows what is typed.
fn echo(on: bool) {
    let _ = Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .status();
}
