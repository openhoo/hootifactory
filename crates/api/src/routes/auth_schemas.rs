//! Auth request body schemas. Port of `apps/api/src/routes/auth-schemas.ts`
//! (zod strictObject bounds become serde `deny_unknown_fields` + validation
//! fns from `contracts`).

use serde::Deserialize;

use contracts::{BoundedString, TrimmedString};

type Username = TrimmedString<1, 128>;
type DisplayName = BoundedString<1, 256>;
/// Password bounds: min enforced post-parse (8..=1024).
pub type Password = String;

fn validate_email(email: &str) -> Result<(), &'static str> {
    if email.len() > 320 {
        return Err("email must be at most 320 characters");
    }
    contracts::EmailAddress::validate(email).map_err(|_| "invalid email address")
}

fn lowercase_email(email: &str) -> Result<String, String> {
    let trimmed = email.trim();
    validate_email(trimmed).map_err(str::to_owned)?;
    Ok(trimmed.to_lowercase())
}

/// POST /api/auth/register body (`RegisterBodySchema`, with the TS transform:
/// a missing displayName falls back to the username).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterBody {
    pub username: String,
    #[serde(deserialize_with = "deserialize_email")]
    pub email: String,
    pub password: Password,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl RegisterBody {
    /// Post-parse normalization parity: trim username/displayName, lowercase
    /// email is applied by the deserializer, password length checked here
    /// because serde cannot express cross-field ranges.
    pub fn normalized(self) -> Result<NormalizedRegisterBody, String> {
        let username = self.username.trim().to_owned();
        if username.is_empty() || username.len() > 128 {
            return Err("username must be 1-128 characters".to_owned());
        }
        let display_name = match self.display_name.map(|d| d.trim().to_owned()) {
            Some(d) if !d.is_empty() => {
                if d.len() > 256 {
                    return Err("displayName must be at most 256 characters".to_owned());
                }
                d
            }
            _ => username.clone(),
        };
        if !(8..=1024).contains(&self.password.len()) {
            return Err("password must be 8-1024 characters".to_owned());
        }
        Ok(NormalizedRegisterBody {
            username,
            email: self.email,
            password: self.password,
            display_name,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedRegisterBody {
    pub username: String,
    pub email: String,
    pub password: String,
    pub display_name: String,
}

fn deserialize_email<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    lowercase_email(&raw).map_err(serde::de::Error::custom)
}

/// POST /api/auth/login body (`LoginBodySchema`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}

impl LoginBody {
    pub fn normalized(self) -> Result<Self, String> {
        let username = self.username.trim().to_owned();
        if username.is_empty() || username.len() > 128 {
            return Err("username must be 1-128 characters".to_owned());
        }
        if self.password.is_empty() || self.password.len() > 1024 {
            return Err("password must be 1-1024 characters".to_owned());
        }
        Ok(Self { username, password: self.password })
    }
}

/// POST /api/auth/password-reset/request body.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetRequestBody {
    #[serde(deserialize_with = "deserialize_email")]
    pub email: String,
}

/// POST /api/auth/password-reset/confirm body (`PasswordResetConfirmBodySchema`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetConfirmBody {
    pub token: String,
    pub password: String,
}

impl PasswordResetConfirmBody {
    pub fn validated(self) -> Result<Self, String> {
        if !(16..=512).contains(&self.token.len()) {
            return Err("token must be 16-512 characters".to_owned());
        }
        if !(8..=1024).contains(&self.password.len()) {
            return Err("password must be 8-1024 characters".to_owned());
        }
        Ok(self)
    }
}

// Keep the type aliases referenced so clippy does not flag dead code while the
// wire structs above carry the actual bounds.
#[allow(dead_code)]
fn typecheck_aliases(u: Username, d: DisplayName) -> (String, String) {
    (u.as_str().to_owned(), d.0.clone())
}
