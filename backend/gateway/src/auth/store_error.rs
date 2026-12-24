/// Internal error returned by persistent authentication stores.
///
/// Database details must never be exposed in authentication API responses.
#[derive(Debug)]
pub enum AuthStoreError {
    Database(sqlx::Error),
    InvalidStoredRole(String),
}

impl From<sqlx::Error> for AuthStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}
