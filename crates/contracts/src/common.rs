//! Shared `/api/v1` scalars, pagination, path parameters, and envelopes.
//!
//! Rust port of `packages/contracts/src/api-v1-common.ts`.

use std::borrow::Cow;
use std::fmt;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::validation::{ContractError, utf16_len};

// ---------------------------------------------------------------------------
// V1Uuid
// ---------------------------------------------------------------------------

/// Stable UUID identifier (`z.uuid()`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct V1Uuid(uuid::Uuid);

impl V1Uuid {
    #[must_use]
    pub const fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn as_uuid(self) -> uuid::Uuid {
        self.0
    }
}

impl fmt::Display for V1Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.hyphenated())
    }
}

impl From<V1Uuid> for uuid::Uuid {
    fn from(value: V1Uuid) -> Self {
        value.0
    }
}

impl From<uuid::Uuid> for V1Uuid {
    fn from(value: uuid::Uuid) -> Self {
        Self(value)
    }
}

impl TryFrom<&str> for V1Uuid {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        uuid::Uuid::parse_str(value).map(Self).map_err(|_| ContractError::new("", "Invalid UUID"))
    }
}

impl TryFrom<String> for V1Uuid {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl Serialize for V1Uuid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V1Uuid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw.as_str()).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// V1WireTimestamp
// ---------------------------------------------------------------------------

/// ISO 8601 timestamp serialized in UTC (`z.iso.datetime()`).
///
/// Serialization mirrors `Date.toISOString()`: millisecond precision with a
/// `Z` suffix. Parsing accepts any RFC 3339 offset and normalizes to UTC.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct V1WireTimestamp(DateTime<Utc>);

/// The exact wire form used when serializing timestamps.
pub const WIRE_TIMESTAMP_ERR: &str = "Invalid ISO datetime";

impl V1WireTimestamp {
    #[must_use]
    pub const fn from_datetime(value: DateTime<Utc>) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn as_datetime(self) -> DateTime<Utc> {
        self.0
    }

    #[must_use]
    pub fn to_wire(self) -> String {
        self.0.to_rfc3339_opts(SecondsFormat::Millis, true)
    }
}

impl fmt::Display for V1WireTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire())
    }
}

impl From<V1WireTimestamp> for DateTime<Utc> {
    fn from(value: V1WireTimestamp) -> Self {
        value.0
    }
}

impl From<DateTime<Utc>> for V1WireTimestamp {
    fn from(value: DateTime<Utc>) -> Self {
        Self(value)
    }
}

impl TryFrom<&str> for V1WireTimestamp {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        DateTime::parse_from_rfc3339(value)
            .map(|parsed| Self(parsed.with_timezone(&Utc)))
            .map_err(|_| ContractError::new("", WIRE_TIMESTAMP_ERR))
    }
}

impl TryFrom<String> for V1WireTimestamp {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl Serialize for V1WireTimestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_rfc3339_opts(SecondsFormat::Millis, true))
    }
}

impl<'de> Deserialize<'de> for V1WireTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw.as_str()).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// V1JsonObject / V1Digest / V1RegistryModuleId
// ---------------------------------------------------------------------------

/// Module-specific JSON metadata (`z.record(z.string(), z.unknown())`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct V1JsonObject(serde_json::Value);

const JSON_OBJECT_ERR: &str = "Expected a record of values";

impl V1JsonObject {
    #[must_use]
    pub fn into_inner(self) -> serde_json::Value {
        self.0
    }

    #[must_use]
    pub fn as_value(&self) -> &serde_json::Value {
        &self.0
    }

    #[must_use]
    pub fn from_map(map: serde_json::Map<String, serde_json::Value>) -> Self {
        Self(serde_json::Value::Object(map))
    }
}

impl From<serde_json::Map<String, serde_json::Value>> for V1JsonObject {
    fn from(value: serde_json::Map<String, serde_json::Value>) -> Self {
        Self(serde_json::Value::Object(value))
    }
}

impl TryFrom<serde_json::Value> for V1JsonObject {
    type Error = ContractError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        if value.is_object() {
            Ok(Self(value))
        } else {
            Err(ContractError::new("", JSON_OBJECT_ERR))
        }
    }
}

impl Serialize for V1JsonObject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V1JsonObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Self::try_from(value).map_err(de::Error::custom)
    }
}

/// Content digest in `sha256:<64 lowercase hex characters>` form.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct V1Digest(String);

pub const DIGEST_ERR: &str = "Invalid digest: expected sha256:<64 lowercase hex characters>";

impl V1Digest {
    /// Validates the `^sha256:[a-f0-9]{64}$` wire pattern.
    ///
    /// # Errors
    /// Returns a [`ContractError`] when the digest is malformed.
    pub fn validate(raw: &str) -> Result<(), ContractError> {
        let hex = raw.strip_prefix("sha256:");
        let valid = match hex {
            Some(hex) => {
                hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'a'..=b'f' | b'0'..=b'9'))
            }
            None => false,
        };
        if valid { Ok(()) } else { Err(ContractError::new("", DIGEST_ERR)) }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for V1Digest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for V1Digest {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl TryFrom<String> for V1Digest {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl Serialize for V1Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V1Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::validate(&raw).map_err(de::Error::custom)?;
        Ok(Self(raw))
    }
}

/// Registry module identifier (`z.string().trim().min(1).max(128).regex(...)`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct V1RegistryModuleId(String);

pub const REGISTRY_MODULE_ID_ERR: &str = "Invalid registry module identifier";

impl V1RegistryModuleId {
    /// Validates the trimmed `^[A-Za-z0-9][A-Za-z0-9._-]*$` identifier form.
    ///
    /// # Errors
    /// Returns a [`ContractError`] on empty/oversized/malformed ids.
    pub fn validate(raw: &str) -> Result<(), ContractError> {
        let len = utf16_len(raw);
        if len == 0 || len > 128 {
            return Err(ContractError::new("", REGISTRY_MODULE_ID_ERR));
        }
        let mut chars = raw.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
        if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err(ContractError::new("", REGISTRY_MODULE_ID_ERR));
        }
        Ok(())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for V1RegistryModuleId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for V1RegistryModuleId {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        Self::validate(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }
}

impl TryFrom<String> for V1RegistryModuleId {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim().to_owned();
        Self::validate(&trimmed)?;
        Ok(Self(trimmed))
    }
}

impl Serialize for V1RegistryModuleId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for V1RegistryModuleId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Bounded string helpers
// ---------------------------------------------------------------------------

/// String bounded by UTF-16 length in `[MIN, MAX]` (zod `.min()/.max()`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BoundedString<const MIN: usize, const MAX: usize>(pub String);

impl<const MIN: usize, const MAX: usize> BoundedString<MIN, MAX> {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// # Errors
    /// Fails when the UTF-16 length leaves the inclusive bounds.
    pub fn validate(raw: &str) -> Result<(), ContractError> {
        validate_utf16_bounds::<MIN, MAX>(raw)
    }
}

fn validate_utf16_bounds<const MIN: usize, const MAX: usize>(
    raw: &str,
) -> Result<(), ContractError> {
    let len = utf16_len(raw);
    if len < MIN {
        Err(ContractError::new("", format!("String must contain at least {MIN} character(s)")))
    } else if len > MAX {
        Err(ContractError::new("", format!("String must contain at most {MAX} character(s)")))
    } else {
        Ok(())
    }
}

impl<const MIN: usize, const MAX: usize> AsRef<str> for BoundedString<MIN, MAX> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<&str> for BoundedString<MIN, MAX> {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<String> for BoundedString<MIN, MAX> {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl<const MIN: usize, const MAX: usize> Serialize for BoundedString<MIN, MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for BoundedString<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Whitespace-trimmed then bounds-checked string (zod `.trim().min/.max`).
///
/// Mirrors the zod transform chain: the parsed output is the *trimmed* value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TrimmedString<const MIN: usize, const MAX: usize>(pub String);

impl<const MIN: usize, const MAX: usize> TrimmedString<MIN, MAX> {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const MIN: usize, const MAX: usize> AsRef<str> for TrimmedString<MIN, MAX> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<&str> for TrimmedString<MIN, MAX> {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        validate_utf16_bounds::<MIN, MAX>(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<String> for TrimmedString<MIN, MAX> {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim().to_owned();
        validate_utf16_bounds::<MIN, MAX>(&trimmed)?;
        Ok(Self(trimmed))
    }
}

impl<const MIN: usize, const MAX: usize> Serialize for TrimmedString<MIN, MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for TrimmedString<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Optional-only upper-bounded string without trimming (`.max(n)`).
pub type BoundedText<const MAX: usize> = BoundedString<0, MAX>;

/// Trimmed optional-only upper-bounded string (`.trim().max(n)`).
pub type TrimmedText<const MAX: usize> = TrimmedString<0, MAX>;

// ---------------------------------------------------------------------------
// Bounded unsigned integers + literal booleans
// ---------------------------------------------------------------------------

/// Unsigned integer bounded inclusively by `[MIN, MAX]`
/// (zod `.int().min(MIN).max(MAX)`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BoundedUInt<const MIN: u64, const MAX: u64>(pub u64);

impl<const MIN: u64, const MAX: u64> BoundedUInt<MIN, MAX> {
    /// # Errors
    /// Fails when the value leaves the inclusive bounds.
    pub fn validate(value: u64) -> Result<(), ContractError> {
        if value < MIN {
            Err(ContractError::new("", format!("Number must be greater than or equal to {MIN}")))
        } else if value > MAX {
            Err(ContractError::new("", format!("Number must be less than or equal to {MAX}")))
        } else {
            Ok(())
        }
    }
}

impl<const MIN: u64, const MAX: u64> From<BoundedUInt<MIN, MAX>> for u64 {
    fn from(value: BoundedUInt<MIN, MAX>) -> Self {
        value.0
    }
}

impl<const MIN: u64, const MAX: u64> Serialize for BoundedUInt<MIN, MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for BoundedUInt<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        Self::validate(raw).map_err(de::Error::custom)?;
        Ok(Self(raw))
    }
}

impl<const MIN: u64, const MAX: u64> TryFrom<u64> for BoundedUInt<MIN, MAX> {
    type Error = ContractError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value))
    }
}

/// `z.number().int().safe().min(0)` — non-negative integer within the IEEE 754
/// double safe-integer range (`Number.MAX_SAFE_INTEGER`).
pub type SafeJsonInteger = BoundedUInt<0, 9_007_199_254_740_991>;

/// `z.literal(true)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct JsonTrue;

impl Serialize for JsonTrue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        true.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JsonTrue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match bool::deserialize(deserializer)? {
            true => Ok(Self),
            false => Err(de::Error::custom("expected `true`")),
        }
    }
}

/// `z.literal(false)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct JsonFalse;

impl Serialize for JsonFalse {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        false.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JsonFalse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match bool::deserialize(deserializer)? {
            false => Ok(Self),
            true => Err(de::Error::custom("expected `false`")),
        }
    }
}

// ---------------------------------------------------------------------------
// Nullish wrapper
// ---------------------------------------------------------------------------

/// A nullish field: absent | value | null (zod `.nullable().optional()` /
/// `.nullish()`).
///
/// - missing key or explicit `null` deserializes to `Nullish(None)`;
/// - `Nullish(None)` serializes to `null`;
/// - omit entirely with `skip_serializing_if = "Nullish::is_absent"`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nullish<T>(pub Option<T>);

impl<T> Default for Nullish<T> {
    fn default() -> Self {
        Self(None)
    }
}

/// Serde field helpers preserving zod's optional-vs-nullable distinction on
/// `Option<T>` fields (plain `Option` conflates absent and `null`).
pub(crate) mod serde_opts {
    use serde::{Deserialize, Deserializer};

    /// Required-nullable: the key must be present; explicit `null` becomes
    /// [`None`] (zod `.nullable()`).
    pub fn required_nullable<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer)
    }

    /// Optional-only: the key may be absent (pair with `default`); an
    /// explicit `null` is rejected (zod `.optional()`).
    pub fn optional_only<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Some)
    }
}

impl<T> Nullish<T> {
    #[must_use]
    pub fn is_absent(&self) -> bool {
        self.0.is_none()
    }

    #[must_use]
    pub fn into_option(self) -> Option<T> {
        self.0
    }

    #[must_use]
    pub fn as_ref(&self) -> Option<&T> {
        self.0.as_ref()
    }
}

impl<T: Serialize> Serialize for Nullish<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Nullish<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Option::<T>::deserialize(deserializer)?;
        Ok(Self(value))
    }
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

/// Offset pagination controls (`z.coerce.number()` fields — numeric strings
/// are accepted like JS `Number(...)` coercion).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize)]
pub struct V1PaginationQuery {
    pub limit: u64,
    pub offset: u64,
}

impl Default for V1PaginationQuery {
    fn default() -> Self {
        Self { limit: 100, offset: 0 }
    }
}

/// Numeric-string-tolerant `u64` (mirrors `z.coerce.number()`).
pub(crate) struct CoercedU64(u64);

impl<'de> Deserialize<'de> for CoercedU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CoercedU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a number or numeric string")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(CoercedU64(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 {
                    Err(E::custom("Number must be greater than or equal to 0"))
                } else {
                    Ok(CoercedU64(v as u64))
                }
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                // JS `Number.isInteger`: integral doubles pass `.int()`.
                if v.fract() == 0.0 && v >= 0.0 && v <= u64::MAX as f64 {
                    Ok(CoercedU64(v as u64))
                } else {
                    Err(E::custom("Expected an integer"))
                }
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                // JS `Number(str)`: trims surrounding whitespace.
                let parsed: f64 = v.trim().parse().map_err(|_| E::custom("Expected a number"))?;
                if parsed.fract() == 0.0 && (0.0..=u64::MAX as f64).contains(&parsed) {
                    Ok(CoercedU64(parsed as u64))
                } else {
                    Err(E::custom("Expected an integer"))
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Shared accumulator for pagination keys inside query objects.
#[derive(Default)]
pub(crate) struct RawPagination {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

impl RawPagination {
    /// Applies defaults and range checks (`limit ∈ [1,500]`, default 100).
    pub(crate) fn finish(self) -> Result<V1PaginationQuery, ContractError> {
        let limit = match self.limit {
            None => 100,
            Some(v) if v < 1 => {
                return Err(ContractError::new(
                    "limit",
                    "Number must be greater than or equal to 1",
                ));
            }
            Some(v) if v > 500 => {
                return Err(ContractError::new(
                    "limit",
                    "Number must be less than or equal to 500",
                ));
            }
            Some(v) => v,
        };
        Ok(V1PaginationQuery { limit, offset: self.offset.unwrap_or(0) })
    }
}

/// Visits map entries, delegating unknown-to-pagination keys to `extra`.
/// `extra` returns `true` when it consumed the key.
pub(crate) fn visit_query_map<'de, A, F>(
    map: &mut A,
    raw: &mut RawPagination,
    mut extra: F,
) -> Result<(), A::Error>
where
    A: MapAccess<'de>,
    F: FnMut(&str, &mut A) -> Result<bool, A::Error>,
{
    while let Some(key) = map.next_key::<Cow<'_, str>>()? {
        let consumed = extra(&key, map)?;
        if consumed {
            continue;
        }
        match &*key {
            "limit" => raw.limit = Some(map.next_value::<CoercedU64>()?.0),
            "offset" => raw.offset = Some(map.next_value::<CoercedU64>()?.0),
            other => return Err(de::Error::custom(format!("Unrecognized key `{other}`"))),
        }
    }
    Ok(())
}

struct PaginationQueryVisitor;

impl<'a> Visitor<'a> for PaginationQueryVisitor {
    type Value = V1PaginationQuery;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a pagination query object")
    }

    fn visit_map<A: MapAccess<'a>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut raw = RawPagination::default();
        visit_query_map(&mut map, &mut raw, |_, _| Ok(false))?;
        raw.finish().map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for V1PaginationQuery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(PaginationQueryVisitor)
    }
}

/// Pagination metadata for list responses (all fields required, non-negative).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V1PaginationMeta {
    pub limit: u64,
    pub offset: u64,
    pub total: u64,
}

impl<'de> Deserialize<'de> for V1PaginationMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            limit: u64,
            offset: u64,
            total: u64,
        }
        let raw = Raw::deserialize(deserializer)?;
        if raw.limit < 1 {
            return Err(de::Error::custom("limit: Number must be greater than or equal to 1"));
        }
        Ok(Self { limit: raw.limit, offset: raw.offset, total: raw.total })
    }
}

// ---------------------------------------------------------------------------
// Path-parameter schemas
// ---------------------------------------------------------------------------

macro_rules! strict_params {
    (
        $(#[$meta:meta])*
        $name:ident { $( $field:ident : $ty:ty ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name {
            $( pub $field: $ty, )+
        }
    };
}

strict_params! {
    /// Organization path parameters.
    V1OrgIdParams { org_id: V1Uuid }
}
strict_params! {
    /// Repository path parameters.
    V1RepoIdParams { repo_id: V1Uuid }
}
strict_params! {
    /// Package path parameters.
    V1PackageIdParams { package_id: V1Uuid }
}
strict_params! {
    /// Package version path parameters.
    V1PackageVersionParams {
        package_id: V1Uuid,
        version: BoundedString<1, 256>,
    }
}
strict_params! {
    /// Artifact path parameters.
    V1ArtifactIdParams { artifact_id: V1Uuid }
}
strict_params! {
    /// Token path parameters.
    V1TokenIdParams { token_id: V1Uuid }
}
strict_params! {
    /// User path parameters.
    V1UserIdParams { user_id: V1Uuid }
}
strict_params! {
    /// Organization user path parameters.
    V1OrgUserParams { org_id: V1Uuid, user_id: V1Uuid }
}
strict_params! {
    /// Group path parameters.
    V1GroupIdParams { group_id: V1Uuid }
}
strict_params! {
    /// Organization group path parameters.
    V1OrgGroupParams { org_id: V1Uuid, group_id: V1Uuid }
}
strict_params! {
    /// Organization group member path parameters.
    V1OrgGroupUserParams { org_id: V1Uuid, group_id: V1Uuid, user_id: V1Uuid }
}
strict_params! {
    /// Organization token path parameters.
    V1OrgTokenParams { org_id: V1Uuid, token_id: V1Uuid }
}

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

/// Error details body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1ErrorBody {
    pub code: String,
    pub message: String,
    /// Structured validation issues, when available (`z.unknown().optional()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues: Option<serde_json::Value>,
}

/// API v1 error response envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1ErrorResponse {
    pub error: V1ErrorBody,
}

/// Successful mutation marker (`{ ok: true }`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Ok {
    pub ok: JsonTrue,
}

/// API v1 data response envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1DataResponse<T> {
    pub data: T,
}

/// API v1 paginated list response envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1ListResponse<T> {
    pub data: Vec<T>,
    pub pagination: V1PaginationMeta,
}

// ---------------------------------------------------------------------------
// Bounded vec helper (used by request schemas in sibling modules)
// ---------------------------------------------------------------------------

/// Array bounded inclusively by element count in `[MIN, MAX]`.
#[derive(Clone, Debug, PartialEq)]
pub struct BoundedVec<T, const MIN: usize, const MAX: usize>(pub Vec<T>);

impl<T, const MIN: usize, const MAX: usize> BoundedVec<T, MIN, MAX> {
    /// # Errors
    /// Fails when the element count leaves the inclusive bounds.
    pub fn validate(items: &[T]) -> Result<(), ContractError> {
        let len = items.len();
        if len < MIN {
            Err(ContractError::new("", format!("Array must contain at least {MIN} element(s)")))
        } else if len > MAX {
            Err(ContractError::new("", format!("Array must contain at most {MAX} element(s)")))
        } else {
            Ok(())
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MIN: usize, const MAX: usize> From<BoundedVec<T, MIN, MAX>> for Vec<T> {
    fn from(value: BoundedVec<T, MIN, MAX>) -> Self {
        value.0
    }
}

impl<T: Serialize, const MIN: usize, const MAX: usize> Serialize for BoundedVec<T, MIN, MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const MIN: usize, const MAX: usize> Deserialize<'de>
    for BoundedVec<T, MIN, MAX>
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        Self::validate(&items).map_err(de::Error::custom)?;
        Ok(Self(items))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::PermissionKey;

    const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const UUID2: &str = "00000000-0000-4000-8000-000000000000";
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TS: &str = "2024-01-01T00:00:00.000Z";

    fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    fn to_value<T: Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).unwrap()
    }

    // -- scalar schemas ------------------------------------------------------

    #[test]
    fn v1uuid_accepts_uuids_and_rejects_non_uuids() {
        let parsed: V1Uuid = parse(UUID.into()).unwrap();
        assert_eq!(parsed.to_string(), UUID);
        assert!(parse::<V1Uuid>("not-a-uuid".into()).is_err());
    }

    #[test]
    fn v1wiretimestamp_accepts_iso_datetimes_only() {
        let parsed: V1WireTimestamp = parse(TS.into()).unwrap();
        assert_eq!(to_value(&parsed), serde_json::Value::from(TS)); // millisecond/Z parity
        assert!(parse::<V1WireTimestamp>("yesterday".into()).is_err());
        // Offsets normalize to UTC.
        let offset: V1WireTimestamp = parse("2024-01-01T02:00:00+02:00".into()).unwrap();
        assert_eq!(to_value(&offset), serde_json::Value::from(TS));
    }

    #[test]
    fn v1jsonobject_accepts_records_and_rejects_arrays() {
        let parsed: V1JsonObject = parse(serde_json::json!({ "a": 1 })).unwrap();
        assert_eq!(parsed.into_inner(), serde_json::json!({ "a": 1 }));
        assert!(parse::<V1JsonObject>(serde_json::json!([1, 2])).is_err());
    }

    #[test]
    fn v1digest_enforces_the_sha256_hex_form() {
        let parsed: V1Digest = parse(DIGEST.into()).unwrap();
        assert_eq!(parsed.as_str(), DIGEST);
        assert!(parse::<V1Digest>("sha256:zz".into()).is_err());
        assert!(parse::<V1Digest>(format!("sha512:{}", "a".repeat(64)).into()).is_err());
        // Uppercase hex is rejected by the TS regex too.
        assert!(parse::<V1Digest>(format!("sha256:{}", "A".repeat(64)).into()).is_err());
    }

    #[test]
    fn v1registrymoduleid_validates_the_identifier_pattern() {
        assert_eq!(V1RegistryModuleId::try_from("npm").unwrap().as_str(), "npm");
        assert_eq!(V1RegistryModuleId::try_from("registry.oci").unwrap().as_str(), "registry.oci");
        // Trimming happens before validation (zod transform order).
        assert_eq!(V1RegistryModuleId::try_from("  npm  ").unwrap().as_str(), "npm");
        assert!(V1RegistryModuleId::try_from("-bad").is_err());
        assert!(V1RegistryModuleId::try_from("").is_err());
    }

    #[test]
    fn bounded_string_counts_utf16_units() {
        assert!(BoundedString::<1, 4>::try_from("ab").is_ok());
        assert!(BoundedString::<1, 4>::try_from("abcde").is_err());
        // One astral char counts twice, like JS `.length`.
        assert!(BoundedString::<2, 2>::try_from("\u{1F600}").is_ok());
    }

    // -- pagination ----------------------------------------------------------

    #[test]
    fn v1paginationquery_coerces_and_applies_defaults() {
        let empty: V1PaginationQuery = parse(serde_json::json!({})).unwrap();
        assert_eq!(empty.limit, 100);
        assert_eq!(empty.offset, 0);
        let coerced: V1PaginationQuery =
            parse(serde_json::json!({ "limit": "50", "offset": "10" })).unwrap();
        assert_eq!((coerced.limit, coerced.offset), (50, 10));
        assert!(parse::<V1PaginationQuery>(serde_json::json!({ "limit": 0 })).is_err());
        assert!(parse::<V1PaginationQuery>(serde_json::json!({ "limit": 501 })).is_err());
        assert!(parse::<V1PaginationQuery>(serde_json::json!({ "unexpected": true })).is_err());
        // Roundtrip keeps the resolved defaults on the wire.
        assert_eq!(to_value(&empty), serde_json::json!({ "limit": 100, "offset": 0 }));
    }

    #[test]
    fn v1paginationmeta_validates_returned_metadata() {
        let meta: V1PaginationMeta =
            parse(serde_json::json!({ "limit": 10, "offset": 0, "total": 3 })).unwrap();
        assert_eq!((meta.limit, meta.offset, meta.total), (10, 0, 3));
        assert!(
            parse::<V1PaginationMeta>(serde_json::json!({ "limit": 0, "offset": 0, "total": 0 }))
                .is_err()
        );
        assert!(
            parse::<V1PaginationMeta>(serde_json::json!({ "limit": -10, "offset": 0, "total": 0 }))
                .is_err()
        );
    }

    // -- path parameters -----------------------------------------------------

    #[test]
    fn param_schemas_require_their_identifiers() {
        let org: V1OrgIdParams = parse(serde_json::json!({ "orgId": UUID })).unwrap();
        assert_eq!(org.org_id.to_string(), UUID);
        assert!(parse::<V1OrgIdParams>(serde_json::json!({})).is_err());
        assert!(parse::<V1OrgIdParams>(serde_json::json!({ "extra": 1, "orgId": UUID })).is_err());

        let _: V1RepoIdParams = parse(serde_json::json!({ "repoId": UUID })).unwrap();
        let _: V1PackageIdParams = parse(serde_json::json!({ "packageId": UUID })).unwrap();
        let _: V1ArtifactIdParams = parse(serde_json::json!({ "artifactId": UUID })).unwrap();
        let _: V1TokenIdParams = parse(serde_json::json!({ "tokenId": UUID })).unwrap();

        let org_token: V1OrgTokenParams =
            parse(serde_json::json!({ "orgId": UUID, "tokenId": UUID2 })).unwrap();
        assert_eq!(org_token.token_id.to_string(), UUID2);

        let version: V1PackageVersionParams =
            parse(serde_json::json!({ "packageId": UUID, "version": "1.0.0" })).unwrap();
        assert_eq!(version.version.as_str(), "1.0.0");
        assert!(
            parse::<V1PackageVersionParams>(
                serde_json::json!({ "packageId": UUID, "version": "" })
            )
            .is_err()
        );
    }

    // -- envelopes ------------------------------------------------------------

    #[test]
    fn v1ok_requires_ok_true() {
        let ok: V1Ok = parse(serde_json::json!({ "ok": true })).unwrap();
        assert_eq!(ok.ok, JsonTrue);
        assert!(parse::<V1Ok>(serde_json::json!({ "ok": false })).is_err());
    }

    #[test]
    fn v1errorresponse_validates_the_error_envelope() {
        let err: V1ErrorResponse =
            parse(serde_json::json!({ "error": { "code": "BAD", "message": "nope" } })).unwrap();
        assert_eq!(err.error.code, "BAD");
        assert!(parse::<V1ErrorResponse>(serde_json::json!({ "error": {} })).is_err());
    }

    #[test]
    fn data_response_wraps_an_inner_schema() {
        let wrapped: V1DataResponse<V1Ok> =
            parse(serde_json::json!({ "data": { "ok": true } })).unwrap();
        assert_eq!(wrapped.data.ok, JsonTrue);
        assert!(
            parse::<V1DataResponse<V1Ok>>(serde_json::json!({ "data": { "ok": false } })).is_err()
        );
    }

    #[test]
    fn list_response_wraps_items_with_pagination() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Item {
            name: String,
        }
        let list: V1ListResponse<Item> = parse(serde_json::json!({
            "data": [{ "name": "lib" }],
            "pagination": { "limit": 10, "offset": 0, "total": 1 },
        }))
        .unwrap();
        assert_eq!(list.pagination.total, 1);
        assert!(
            parse::<V1ListResponse<Item>>(serde_json::json!({
                "data": [],
                "pagination": { "limit": 0, "offset": 0, "total": 1 },
            }))
            .is_err()
        );
    }

    #[test]
    fn nullish_fields_accept_absent_null_and_values() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        #[serde(deny_unknown_fields)]
        struct Host {
            #[serde(default)]
            note: Nullish<BoundedString<1, 8>>,
        }
        let absent: Host = parse(serde_json::json!({})).unwrap();
        assert!(absent.note.is_absent());
        let null: Host = parse(serde_json::json!({ "note": null })).unwrap();
        assert_eq!(to_value(&null), serde_json::json!({ "note": null }));
        let value: Host = parse(serde_json::json!({ "note": "hi" })).unwrap();
        assert_eq!(value.note.into_option().unwrap().as_str(), "hi");
    }

    #[test]
    fn bounded_uint_enforces_inclusive_ranges() {
        assert!(BoundedUInt::<1, 10>::try_from(5_u64).is_ok());
        assert!(BoundedUInt::<1, 10>::try_from(0_u64).is_err());
        assert!(BoundedUInt::<1, 10>::try_from(11_u64).is_err());
    }

    #[test]
    fn permission_key_passthrough_keeps_wire_strings() {
        let key: PermissionKey = parse("repository.read".into()).unwrap();
        assert_eq!(key, PermissionKey::RepositoryRead);
        assert!(parse::<PermissionKey>("repository.superuser".into()).is_err());
    }
}
