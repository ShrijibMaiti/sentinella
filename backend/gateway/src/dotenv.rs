//! Local settings from a `.env` file, as in `backend/.env.example`.

/// Reads `.env` from the working directory or one above it, for variables not already set. No file
/// is fine; one that does not parse is an error, so no setting is silently ignored.
pub fn load() -> Result<(), dotenvy::Error> {
    match dotenvy::dotenv() {
        Err(error) if !error.not_found() => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_missing_file_is_fine_and_a_broken_one_is_not() {
        let missing = dotenvy::from_filename("no-such.env").unwrap_err();
        assert!(missing.not_found());
        let broken = std::env::temp_dir().join(format!("sentinella-{}.env", std::process::id()));
        std::fs::write(&broken, "NOT A SETTING\n").unwrap();
        let error = dotenvy::from_path(&broken).unwrap_err();
        std::fs::remove_file(&broken).unwrap();
        assert!(!error.not_found());
    }
}
