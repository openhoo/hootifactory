//! Const-array-derived vocabularies from `packages/types/src/index.ts`.
//!
//! Every enum's wire representation matches the TS string union exactly; the
//! `wire_enum!` macro generates `ALL`, `as_str`, `Display`, and a strict
//! `FromStr` (the Rust counterpart of the TS `isXxx(...)` type guards).

/// Error returned when parsing an unknown wire value into a vocabulary enum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseEnumError {
    /// Name of the enum that rejected the value (e.g. `"RepoKind"`).
    pub type_name: &'static str,
    /// The offending value.
    pub value: String,
}

impl std::fmt::Display for ParseEnumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unknown {} {:?}", self.type_name, self.value)
    }
}

impl std::error::Error for ParseEnumError {}

/// Defines a vocabulary enum whose variants map to fixed wire strings.
macro_rules! wire_enum {
    (
        $(#[$outer:meta])*
        $name:ident, $type_name:literal {
            $( $variant:ident => $wire:literal ),+ $(,)?
        }
    ) => {
        $(#[$outer])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $(
                #[serde(rename = $wire)]
                $variant,
            )+
        }

        impl $name {
            /// All variants in declaration (wire) order, mirroring the TS const array.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The exact wire string used on the wire and in the database.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( $name::$variant => $wire, )+
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::enums::ParseEnumError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $wire => Ok($name::$variant), )+
                    _ => Err($crate::enums::ParseEnumError {
                        type_name: $type_name,
                        value: s.to_owned(),
                    }),
                }
            }
        }
    };
}

wire_enum! {
    /// How a repository is served (`REPO_KINDS`).
    RepoKind, "RepoKind" {
        Hosted => "hosted",
        Proxy => "proxy",
        Virtual => "virtual",
    }
}

wire_enum! {
    /// Repository visibility (`VISIBILITIES`).
    Visibility, "Visibility" {
        Private => "private",
        Public => "public",
    }
}

wire_enum! {
    /// Registry action verb (`ACTIONS`).
    Action, "Action" {
        Read => "read",
        Write => "write",
        Delete => "delete",
        Admin => "admin",
    }
}

wire_enum! {
    /// Kind of API token (`TOKEN_TYPES`).
    TokenType, "TokenType" {
        Personal => "personal",
        Robot => "robot",
    }
}

wire_enum! {
    /// Lifecycle state of a CAS blob (`BLOB_STATES`).
    BlobState, "BlobState" {
        Active => "active",
        PendingDelete => "pending_delete",
    }
}

wire_enum! {
    /// Lifecycle state of a resumable upload session (`UPLOAD_STATES`).
    UploadState, "UploadState" {
        Open => "open",
        Closed => "closed",
        Committed => "committed",
        Aborted => "aborted",
    }
}

wire_enum! {
    /// Outcome recorded by policy/audit evaluation (`AUDIT_RESULTS`).
    AuditResult, "AuditResult" {
        Allow => "allow",
        Deny => "deny",
        Success => "success",
        Failure => "failure",
    }
}

wire_enum! {
    /// Policy namespace selector, `*` meaning all policies (`POLICY_NAMES`).
    PolicyName, "PolicyName" {
        Scan => "scan",
        Quota => "quota",
        Retention => "retention",
        Star => "*",
    }
}

wire_enum! {
    /// Whether a grant/token targets its owner or the whole org (`TOKEN_TARGETS`).
    TokenTarget, "TokenTarget" {
        SelfTarget => "self",
        Org => "org",
    }
}

wire_enum! {
    /// Process log verbosity (`LOG_LEVELS`).
    LogLevel, "LogLevel" {
        Debug => "debug",
        Info => "info",
        Warn => "warn",
        Error => "error",
        Silent => "silent",
    }
}

wire_enum! {
    /// Isolation runtime used to launch CLI scanners (`SCANNER_CLI_RUNTIMES`).
    ScannerCliRuntime, "ScannerCliRuntime" {
        Auto => "auto",
        Docker => "docker",
        Host => "host",
        Disabled => "disabled",
    }
}

wire_enum! {
    /// Purpose of an auth email token; doubles as the email template id
    /// (`AUTH_EMAIL_TOKEN_PURPOSES` / `EMAIL_TEMPLATES`).
    AuthEmailTokenPurpose, "AuthEmailTokenPurpose" {
        PasswordReset => "password_reset",
        OidcLink => "oidc_link",
    }
}

wire_enum! {
    /// Resource type addressed by authorization checks (`ResourceType`).
    ResourceType, "ResourceType" {
        Org => "org",
        Repository => "repository",
        Package => "package",
        Artifact => "artifact",
        Policy => "policy",
        Token => "token",
        System => "system",
    }
}

wire_enum! {
    /// Machine-readable denial reason attached to a negative [`crate::Decision`].
    DenialCode, "DenialCode" {
        Unauthenticated => "unauthenticated",
        CrossOrg => "cross_org",
        NotMember => "not_member",
        InsufficientScope => "insufficient_scope",
        Forbidden => "forbidden",
    }
}

/// TS aliases: `EMAIL_TEMPLATE = AUTH_EMAIL_TOKEN_PURPOSE`.
pub type EmailTemplate = AuthEmailTokenPurpose;

/// `REPO_KINDS`
pub const REPO_KINDS: &[RepoKind] = RepoKind::ALL;
/// `VISIBILITIES`
pub const VISIBILITIES: &[Visibility] = Visibility::ALL;
/// `ACTIONS`
pub const ACTIONS: &[Action] = Action::ALL;
/// `TOKEN_TYPES`
pub const TOKEN_TYPES: &[TokenType] = TokenType::ALL;
/// `BLOB_STATES`
pub const BLOB_STATES: &[BlobState] = BlobState::ALL;
/// `UPLOAD_STATES`
pub const UPLOAD_STATES: &[UploadState] = UploadState::ALL;
/// `AUDIT_RESULTS`
pub const AUDIT_RESULTS: &[AuditResult] = AuditResult::ALL;
/// `POLICY_NAMES`
pub const POLICY_NAMES: &[PolicyName] = PolicyName::ALL;
/// `TOKEN_TARGETS`
pub const TOKEN_TARGETS: &[TokenTarget] = TokenTarget::ALL;
/// `LOG_LEVELS`
pub const LOG_LEVELS: &[LogLevel] = LogLevel::ALL;
/// `SCANNER_CLI_RUNTIMES`
pub const SCANNER_CLI_RUNTIMES: &[ScannerCliRuntime] = ScannerCliRuntime::ALL;
/// `AUTH_EMAIL_TOKEN_PURPOSES` (aliased as `EMAIL_TEMPLATES` in TS)
pub const AUTH_EMAIL_TOKEN_PURPOSES: &[AuthEmailTokenPurpose] = AuthEmailTokenPurpose::ALL;
/// `EMAIL_TEMPLATES`
pub const EMAIL_TEMPLATES: &[EmailTemplate] = AuthEmailTokenPurpose::ALL;

pub(crate) use wire_enum;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_shared_enum_values_stable() {
        // Ported from packages/types/src/index.test.ts.
        assert_eq!(
            REPO_KINDS.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["hosted", "proxy", "virtual"]
        );
        assert_eq!(
            VISIBILITIES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["private", "public"]
        );
        assert_eq!(
            ACTIONS.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["read", "write", "delete", "admin"]
        );
        assert_eq!(
            TOKEN_TYPES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["personal", "robot"]
        );
        assert_eq!(
            BLOB_STATES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["active", "pending_delete"]
        );
        assert_eq!(
            UPLOAD_STATES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["open", "closed", "committed", "aborted"]
        );
        assert_eq!(
            AUDIT_RESULTS.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["allow", "deny", "success", "failure"]
        );
        assert_eq!(
            POLICY_NAMES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["scan", "quota", "retention", "*"]
        );
        assert_eq!(TOKEN_TARGETS.iter().map(|e| e.as_str()).collect::<Vec<_>>(), ["self", "org"]);
        assert_eq!(
            LOG_LEVELS.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["debug", "info", "warn", "error", "silent"]
        );
        assert_eq!(
            SCANNER_CLI_RUNTIMES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["auto", "docker", "host", "disabled"]
        );
        assert_eq!(
            AUTH_EMAIL_TOKEN_PURPOSES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            ["password_reset", "oidc_link"]
        );
        assert_eq!(EMAIL_TEMPLATES, AUTH_EMAIL_TOKEN_PURPOSES);
    }

    #[test]
    fn guards_reject_unknown_repository_values() {
        assert_eq!("hosted".parse::<RepoKind>().ok(), Some(RepoKind::Hosted));
        assert_eq!("mirror".parse::<RepoKind>().err().map(|e| e.value), Some("mirror".to_owned()));
        assert!("public".parse::<Visibility>().is_ok());
        assert!("internal".parse::<Visibility>().is_err());
        assert!("write".parse::<Action>().is_ok());
        assert!("publish".parse::<Action>().is_err());
        assert!("pending_delete".parse::<BlobState>().is_ok());
        assert!("deleted".parse::<BlobState>().is_err());
        assert!("committed".parse::<UploadState>().is_ok());
        assert!("expired".parse::<UploadState>().is_err());
    }

    #[test]
    fn guards_reject_unknown_policy_and_auth_values() {
        assert!("success".parse::<AuditResult>().is_ok());
        assert!("partial".parse::<AuditResult>().is_err());
        assert!("retention".parse::<PolicyName>().is_ok());
        assert!("routing".parse::<PolicyName>().is_err());
        assert!("*".parse::<PolicyName>().is_ok());
        assert!("org".parse::<TokenTarget>().is_ok());
        assert!("repository".parse::<TokenTarget>().is_err());
        assert!("warn".parse::<LogLevel>().is_ok());
        assert!("verbose".parse::<LogLevel>().is_err());
        assert!("docker".parse::<ScannerCliRuntime>().is_ok());
        assert!("local".parse::<ScannerCliRuntime>().is_err());
        assert!("password_reset".parse::<AuthEmailTokenPurpose>().is_ok());
        assert!("invite".parse::<AuthEmailTokenPurpose>().is_err());
        assert!("oidc_link".parse::<EmailTemplate>().is_ok());
        assert!("newsletter".parse::<EmailTemplate>().is_err());
    }

    #[test]
    fn parse_error_is_descriptive() -> Result<(), Box<dyn std::error::Error>> {
        let err = "mirror".parse::<RepoKind>().err().ok_or("expected parse failure")?;
        assert_eq!(err.type_name, "RepoKind");
        assert_eq!(err.value, "mirror");
        assert_eq!(err.to_string(), r#"unknown RepoKind "mirror""#);
        Ok(())
    }

    #[test]
    fn serde_uses_exact_wire_strings() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(serde_json::to_string(&RepoKind::Proxy)?, r#""proxy""#);
        assert_eq!(serde_json::to_string(&Visibility::Public)?, r#""public""#);
        assert_eq!(serde_json::to_string(&TokenType::Robot)?, r#""robot""#);
        assert_eq!(serde_json::to_string(&BlobState::PendingDelete)?, r#""pending_delete""#);
        assert_eq!(serde_json::to_string(&UploadState::Committed)?, r#""committed""#);
        assert_eq!(serde_json::to_string(&AuditResult::Failure)?, r#""failure""#);
        assert_eq!(serde_json::to_string(&PolicyName::Star)?, r#""*""#);
        assert_eq!(serde_json::to_string(&TokenTarget::SelfTarget)?, r#""self""#);
        assert_eq!(serde_json::to_string(&LogLevel::Warn)?, r#""warn""#);
        assert_eq!(serde_json::to_string(&ScannerCliRuntime::Docker)?, r#""docker""#);
        assert_eq!(serde_json::to_string(&DenialCode::CrossOrg)?, r#""cross_org""#);
        assert_eq!(
            serde_json::from_str::<DenialCode>(r#""insufficient_scope""#)?,
            DenialCode::InsufficientScope
        );
        assert_eq!(
            serde_json::from_str::<AuthEmailTokenPurpose>(r#""oidc_link""#)?,
            AuthEmailTokenPurpose::OidcLink
        );
        assert!(serde_json::from_str::<RepoKind>(r#""mirror""#).is_err());
        Ok(())
    }
}
