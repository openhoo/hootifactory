//! Module descriptors, capability flags, and error-response kinds.
//!
//! Port of `plugin/capabilities.ts` + the descriptor half of
//! `plugin/adapter.ts` (pinned by `docs/ARCHITECTURE-RUST.md` §4.7).

use serde::{Deserialize, Serialize};

/// The four capability flags a registry module can declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapabilityFlag {
    ContentAddressable,
    ResumableUploads,
    Proxyable,
    Virtualizable,
}

impl CapabilityFlag {
    /// All flags in declaration order (`RegistryCapabilityFlag` keys).
    pub const ALL: &'static [CapabilityFlag] = &[
        CapabilityFlag::ContentAddressable,
        CapabilityFlag::ResumableUploads,
        CapabilityFlag::Proxyable,
        CapabilityFlag::Virtualizable,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CapabilityFlag::ContentAddressable => "contentAddressable",
            CapabilityFlag::ResumableUploads => "resumableUploads",
            CapabilityFlag::Proxyable => "proxyable",
            CapabilityFlag::Virtualizable => "virtualizable",
        }
    }
}

/// `RegistryCapabilities`: all four default to `false`
/// (`DEFAULT_REGISTRY_CAPABILITIES`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub content_addressable: bool,
    pub resumable_uploads: bool,
    pub proxyable: bool,
    pub virtualizable: bool,
}

impl Capabilities {
    pub const fn new() -> Self {
        Self {
            content_addressable: false,
            resumable_uploads: false,
            proxyable: false,
            virtualizable: false,
        }
    }

    /// `registryCapabilities(...flags)`.
    pub fn from_flags(flags: &[CapabilityFlag]) -> Self {
        let mut caps = Self::default();
        for flag in flags {
            caps.set(*flag, true);
        }
        caps
    }

    pub fn set(&mut self, flag: CapabilityFlag, value: bool) {
        match flag {
            CapabilityFlag::ContentAddressable => self.content_addressable = value,
            CapabilityFlag::ResumableUploads => self.resumable_uploads = value,
            CapabilityFlag::Proxyable => self.proxyable = value,
            CapabilityFlag::Virtualizable => self.virtualizable = value,
        }
    }

    /// Builder-style flag setter for declarative module definitions.
    pub fn with(mut self, flag: CapabilityFlag) -> Self {
        self.set(flag, true);
        self
    }

    pub const fn get(&self, flag: CapabilityFlag) -> bool {
        match flag {
            CapabilityFlag::ContentAddressable => self.content_addressable,
            CapabilityFlag::ResumableUploads => self.resumable_uploads,
            CapabilityFlag::Proxyable => self.proxyable,
            CapabilityFlag::Virtualizable => self.virtualizable,
        }
    }

    /// Merge explicit overrides over the all-false defaults.
    pub const fn from_overrides(
        content_addressable: bool,
        resumable_uploads: bool,
        proxyable: bool,
        virtualizable: bool,
    ) -> Self {
        Self { content_addressable, resumable_uploads, proxyable, virtualizable }
    }
}

/// `RegistryErrorResponseKind` — how a module renders its protocol errors
/// (`"registry"` | `"singleError"` | `"errorsDetail"` on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ErrorResponseKind {
    /// OCI-style `{ errors: [{ code, message, detail }] }`.
    Registry,
    /// `{ error: "<message>" }` (npm/pypi-style envelope; the value is the
    /// bare message string — parity with TS `Response.json({error})`).
    SingleError,
    /// `{ errors: [{ detail: "<message>" }] }` (ansible-galaxy style).
    ErrorsDetail,
}

/// `RegistryModuleDescriptor` (§4.7). All string collections are compile-time
/// constants declared by format adapters.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleDescriptor {
    pub id: &'static str,
    pub display_name: &'static str,
    pub mount_segment: &'static str,
    pub aliases: &'static [&'static str],
    pub capabilities: Capabilities,
    pub accepts_registry_bearer_token: bool,
    pub api_key_headers: &'static [&'static str],
    pub error_response_kind: ErrorResponseKind,
    pub compressible_content_types: &'static [&'static str],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_default_to_false() {
        assert_eq!(Capabilities::new(), Capabilities::default());
        assert!(!Capabilities::new().content_addressable);
        assert!(!Capabilities::new().proxyable);
    }

    #[test]
    fn from_flags_sets_only_named_flags() {
        let caps = Capabilities::from_flags(&[
            CapabilityFlag::ContentAddressable,
            CapabilityFlag::Virtualizable,
        ]);
        assert!(caps.content_addressable);
        assert!(caps.virtualizable);
        assert!(!caps.resumable_uploads);
        assert!(!caps.proxyable);
    }

    #[test]
    fn builder_and_get_roundtrip() {
        let caps = Capabilities::new()
            .with(CapabilityFlag::Proxyable)
            .with(CapabilityFlag::ResumableUploads);
        assert!(caps.get(CapabilityFlag::Proxyable));
        assert!(caps.get(CapabilityFlag::ResumableUploads));
        assert_eq!(caps.clone(), caps);
    }

    #[test]
    fn capability_flag_wire_strings_match_ts_keys() {
        assert_eq!(CapabilityFlag::ALL.len(), 4);
        assert_eq!(CapabilityFlag::ContentAddressable.as_str(), "contentAddressable");
    }

    #[test]
    fn error_response_kind_serializes_to_ts_wire_strings() {
        assert_eq!(
            serde_json::to_value(ErrorResponseKind::Registry).unwrap(),
            serde_json::json!("registry")
        );
        // camelCase renames must be exact: platform dispatch matches on them.
        assert_eq!(
            serde_json::to_string(&ErrorResponseKind::SingleError).unwrap(),
            "\"singleError\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponseKind::ErrorsDetail).unwrap(),
            "\"errorsDetail\""
        );
    }

    #[test]
    fn descriptor_roundtrips_with_camel_case_fields() {
        let descriptor = ModuleDescriptor {
            id: "npm",
            display_name: "npm",
            mount_segment: "npm",
            aliases: &[],
            capabilities: Capabilities::new().with(CapabilityFlag::Proxyable),
            accepts_registry_bearer_token: false,
            api_key_headers: &["x-npm-apikey"],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &["application/json"],
        };
        let json = serde_json::to_value(&descriptor).unwrap();
        assert_eq!(json["displayName"], "npm");
        assert_eq!(json["mountSegment"], "npm");
        assert_eq!(json["acceptsRegistryBearerToken"], false);
        assert_eq!(json["apiKeyHeaders"][0], "x-npm-apikey");
        assert_eq!(json["errorResponseKind"], "singleError");
        assert_eq!(json["capabilities"]["contentAddressable"], false);
        assert_eq!(json["compressibleContentTypes"][0], "application/json");
    }
}
