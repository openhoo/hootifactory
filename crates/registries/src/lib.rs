//! Built-in Hootifactory registry format adapters (Rust port of the
//! TypeScript `packages/registry-*` plugin packages).
//!
//! Layout mirrors docs/ARCHITECTURE-RUST.md §2: one module per format under
//! `formats/`, grouped into disjoint families; the frozen static manifest
//! binding ids/aliases to constructors lives in [`manifest`].

pub mod formats;
pub mod manifest;

/// Compiles a regex whose pattern is a compile-time literal and therefore
/// cannot fail to parse. Panics only on programmer error in the literal.
#[allow(clippy::expect_used)] // infallible by construction: literal pattern
pub(crate) fn static_regex(pattern: &'static str) -> regex::Regex {
    regex::Regex::new(pattern).expect("valid static regex")
}
