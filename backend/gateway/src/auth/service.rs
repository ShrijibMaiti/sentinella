use std::path::Path;

use pasetors::{
    keys::SymmetricKey,
    token::{Local, UntrustedToken},
    version4::{LocalToken, V4},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::roles::Role;

pub const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 5 * 60;
pub const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    KeyRead,
    InvalidKey,
    InvalidSubject,
    Encryption,
    InvalidToken,
    InvalidClaims,
    Expired,
    WrongTokenKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub sub: String,
    pub role: Role,
    pub exp: i64,
    pub jti: String,
    /// Present only on refresh tokens: the stable id of the rotation chain this
    /// token belongs to. `None` for access tokens, which have no lineage.
    pub family_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenPayload {
    sub: String,
    role: String,
    kind: String,
    exp: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    family_id: Option<String>,
}

/// Owns the gateway's PASETO v4.local encryption key.
///
/// Construct once during startup and share through the router.
pub struct TokenService {
    key: SymmetricKey<V4>,
}

impl TokenService {
    /// Constructs a service from exactly 32 bytes of key material.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenError> {
        let key = SymmetricKey::<V4>::from(bytes).map_err(|_| TokenError::InvalidKey)?;
        Ok(Self { key })
    }

    /// Loads an existing raw 32-byte key. This function never creates a key.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, TokenError> {
        let bytes = std::fs::read(path).map_err(|_| TokenError::KeyRead)?;
        Self::from_bytes(&bytes)
    }

    /// Issues a five-minute PASETO v4.local access token.
    pub fn issue(&self, sub: &str, role: &Role) -> Result<(String, i64), TokenError> {
        let (token, exp, _jti) =
            self.issue_token(sub, role, "access", ACCESS_TOKEN_LIFETIME_SECONDS, None)?;
        Ok((token, exp))
    }

    /// Issues a seven-day PASETO v4.local refresh token, starting a brand new
    /// rotation family. Returns the token, its expiry, its `jti`, and the new
    /// `family_id` so the caller can track this chain for rotation/reuse
    /// detection. Use this only at login; use `issue_refresh_with_family` when
    /// rotating an existing refresh token so the family id carries forward.
    pub fn issue_refresh(
        &self,
        sub: &str,
        role: &Role,
    ) -> Result<(String, i64, String, String), TokenError> {
        let family_id = Uuid::new_v4().to_string();
        let (token, exp, jti) = self.issue_token(
            sub,
            role,
            "refresh",
            REFRESH_TOKEN_LIFETIME_SECONDS,
            Some(family_id.clone()),
        )?;
        Ok((token, exp, jti, family_id))
    }

    /// Issues a seven-day PASETO v4.local refresh token as the next member of an
    /// existing rotation family. Used when rotating a refresh token: the new
    /// token's `family_id` matches the one being rotated away, so reuse of the
    /// old token can be recognized as belonging to the same chain.
    pub fn issue_refresh_with_family(
        &self,
        sub: &str,
        role: &Role,
        family_id: &str,
    ) -> Result<(String, i64, String), TokenError> {
        self.issue_token(
            sub,
            role,
            "refresh",
            REFRESH_TOKEN_LIFETIME_SECONDS,
            Some(family_id.to_owned()),
        )
    }

    fn issue_token(
        &self,
        sub: &str,
        role: &Role,
        kind: &str,
        lifetime_seconds: i64,
        family_id: Option<String>,
    ) -> Result<(String, i64, String), TokenError> {
        if sub.trim().is_empty() {
            return Err(TokenError::InvalidSubject);
        }

        let now = chrono::Utc::now().timestamp();
        let exp = now
            .checked_add(lifetime_seconds)
            .ok_or(TokenError::InvalidClaims)?;

        let jti = Uuid::new_v4().to_string();

        let payload = TokenPayload {
            sub: sub.to_owned(),
            role: role_to_string(role).to_owned(),
            kind: kind.to_owned(),
            exp,
            jti: jti.clone(),
            family_id,
        };

        let json = serde_json::to_string(&payload).map_err(|_| TokenError::InvalidClaims)?;

        let token = LocalToken::encrypt(&self.key, &json, None, None)
            .map_err(|_| TokenError::Encryption)?;

        Ok((token, exp, jti))
    }

    /// Authenticates and validates a PASETO v4.local access token.
    pub fn verify(&self, token: &str) -> Result<VerifiedClaims, TokenError> {
        self.verify_kind(token, "access")
    }

    /// Authenticates and validates a PASETO v4.local refresh token. Rejects an
    /// access token presented here, and vice versa for `verify`.
    pub fn verify_refresh(&self, token: &str) -> Result<VerifiedClaims, TokenError> {
        self.verify_kind(token, "refresh")
    }

    fn verify_kind(&self, token: &str, expected_kind: &str) -> Result<VerifiedClaims, TokenError> {
        let untrusted =
            UntrustedToken::<Local, V4>::try_from(token).map_err(|_| TokenError::InvalidToken)?;

        let trusted = LocalToken::decrypt(&self.key, &untrusted, None, None)
            .map_err(|_| TokenError::InvalidToken)?;

        let payload: TokenPayload =
            serde_json::from_str(trusted.payload()).map_err(|_| TokenError::InvalidClaims)?;

        if payload.sub.trim().is_empty() || payload.jti.trim().is_empty() {
            return Err(TokenError::InvalidClaims);
        }

        if payload.kind != expected_kind {
            return Err(TokenError::WrongTokenKind);
        }

        let role = role_from_string(&payload.role).ok_or(TokenError::InvalidClaims)?;

        if payload.exp <= chrono::Utc::now().timestamp() {
            return Err(TokenError::Expired);
        }

        Ok(VerifiedClaims {
            sub: payload.sub,
            role,
            exp: payload.exp,
            jti: payload.jti,
            family_id: payload.family_id,
        })
    }
}

fn role_to_string(role: &Role) -> &'static str {
    match role {
        Role::Viewer => "viewer",
        Role::Operator => "operator",
        Role::Admin => "admin",
    }
}

fn role_from_string(value: &str) -> Option<Role> {
    match value {
        "viewer" => Some(Role::Viewer),
        "operator" => Some(Role::Operator),
        "admin" => Some(Role::Admin),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> TokenService {
        TokenService::from_bytes(&[0x42; 32]).unwrap()
    }

    #[test]
    fn issues_and_verifies_access_token() {
        let service = service();
        let (token, exp) = service.issue("operator-123", &Role::Operator).unwrap();

        assert!(token.starts_with("v4.local."));
        assert!(exp > chrono::Utc::now().timestamp());

        let claims = service.verify(&token).unwrap();

        assert_eq!(claims.sub, "operator-123");
        assert_eq!(claims.role, Role::Operator);
        assert_eq!(claims.exp, exp);
        assert!(!claims.jti.is_empty());
    }

    #[test]
    fn rejects_wrong_key_length() {
        assert_eq!(
            TokenService::from_bytes(&[0x42; 31]).err(),
            Some(TokenError::InvalidKey)
        );
    }

    #[test]
    fn rejects_tampered_token() {
        let service = service();
        let (mut token, _) = service.issue("operator-123", &Role::Operator).unwrap();
        token.push('x');

        assert_eq!(service.verify(&token), Err(TokenError::InvalidToken));
    }

    #[test]
    fn rejects_empty_subject() {
        let service = service();

        assert_eq!(
            service.issue("  ", &Role::Operator),
            Err(TokenError::InvalidSubject)
        );
    }

    #[test]
    fn rejects_token_encrypted_with_another_key() {
        let issuer = service();
        let verifier = TokenService::from_bytes(&[0x24; 32]).unwrap();

        let (token, _) = issuer.issue("operator-123", &Role::Operator).unwrap();

        assert_eq!(verifier.verify(&token), Err(TokenError::InvalidToken));
    }

    #[test]
    fn issues_and_verifies_refresh_token() {
        let service = service();
        let (token, exp, jti, family_id) = service
            .issue_refresh("operator-123", &Role::Operator)
            .unwrap();

        assert!(token.starts_with("v4.local."));
        assert!(exp > chrono::Utc::now().timestamp());
        assert!(!jti.is_empty());
        assert!(!family_id.is_empty());

        let claims = service.verify_refresh(&token).unwrap();

        assert_eq!(claims.sub, "operator-123");
        assert_eq!(claims.role, Role::Operator);
        assert_eq!(claims.exp, exp);
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.family_id, Some(family_id));
    }

    #[test]
    fn rotating_a_refresh_token_keeps_the_same_family() {
        let service = service();
        let (_, _, _, family_id) = service
            .issue_refresh("operator-123", &Role::Operator)
            .unwrap();

        let (rotated_token, _, rotated_jti) = service
            .issue_refresh_with_family("operator-123", &Role::Operator, &family_id)
            .unwrap();

        let claims = service.verify_refresh(&rotated_token).unwrap();
        assert_eq!(claims.jti, rotated_jti);
        assert_eq!(claims.family_id, Some(family_id));
    }

    #[test]
    fn access_tokens_carry_no_family_id() {
        let service = service();
        let (token, _) = service.issue("operator-123", &Role::Operator).unwrap();
        let claims = service.verify(&token).unwrap();

        assert_eq!(claims.family_id, None);
    }

    #[test]
    fn refresh_token_lifetime_exceeds_access_token_lifetime() {
        let service = service();
        let (_, access_exp) = service.issue("operator-123", &Role::Operator).unwrap();
        let (_, refresh_exp, _, _) = service
            .issue_refresh("operator-123", &Role::Operator)
            .unwrap();

        assert!(refresh_exp > access_exp);
    }

    #[test]
    fn access_token_is_rejected_by_verify_refresh() {
        let service = service();
        let (token, _) = service.issue("operator-123", &Role::Operator).unwrap();

        assert_eq!(
            service.verify_refresh(&token),
            Err(TokenError::WrongTokenKind)
        );
    }

    #[test]
    fn refresh_token_is_rejected_by_verify() {
        let service = service();
        let (token, _, _, _) = service
            .issue_refresh("operator-123", &Role::Operator)
            .unwrap();

        assert_eq!(service.verify(&token), Err(TokenError::WrongTokenKind));
    }
}
