//! Scanner plugin vocabulary — Rust port of `packages/scanner/src/types.ts`,
//! with the trait pinned by `docs/ARCHITECTURE-RUST.md` §4.8.
//!
//! A plugin implements exactly the one scan entry point its
//! [`ScannerCapabilities::input_kind`] selects (`create_stream_consumer` for
//! `Stream`, `scan_content` for `Content`, `scan_dependencies` for
//! `Dependencies`); the remaining entry points keep their `Unsupported`
//! defaults. [`ScannerPlugin::implements_entry_point`] is the cooperative
//! marker the registry validates at registration (Rust cannot structurally
//! detect a defaulted-trait-method override the way the TS registry's
//! `typeof plugin[entryPoint] === "function"` check does).

use std::any::Any;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use config::ScannerCliRuntime;
use futures::Stream;
use scan_core::{FindingType, NormalizedFinding};

use crate::error::ScanError;
use crate::runtime::RuntimeOptions;

/// Incremental artifact byte stream handed to `stream`-input scanners.
///
/// The scanner SDK is infrastructure-free (no storage crate), so this alias is
/// defined here and callers adapt their own sources into it. Item errors are
/// [`std::io::Error`] so any source error maps losslessly.
pub type ByteStream = Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>;

/// Build a [`ByteStream`] from an in-memory buffer (tests, small artifacts).
#[must_use]
pub fn byte_stream_from_bytes(bytes: Vec<u8>) -> ByteStream {
    if bytes.is_empty() {
        Box::pin(futures::stream::empty())
    } else {
        Box::pin(futures::stream::once(async move { Ok(Bytes::from(bytes)) }))
    }
}

/// Build a [`ByteStream`] that replays the given chunks in order (tests).
#[must_use]
pub fn byte_stream_from_chunks(chunks: Vec<Vec<u8>>) -> ByteStream {
    Box::pin(futures::stream::iter(chunks.into_iter().map(|chunk| Ok(Bytes::from(chunk)))))
}

/// What payload shape a scanner consumes (`ScannerInputKind`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum InputKind {
    /// Fed the artifact byte stream incrementally (signature match).
    Stream,
    /// Handed a materialized file + a lazy whole-bytes source.
    Content,
    /// Handed a resolved dependency set extracted by the registry plugin.
    Dependencies,
}

impl InputKind {
    /// TS wire value (`"stream" | "content" | "dependencies"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Content => "content",
            Self::Dependencies => "dependencies",
        }
    }

    /// The scan entry point name the TS registry validates against.
    #[must_use]
    pub const fn entry_point_name(self) -> &'static str {
        match self {
            Self::Stream => "createStreamConsumer",
            Self::Content => "scanContent",
            Self::Dependencies => "scanDependencies",
        }
    }
}

impl std::fmt::Display for InputKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a scanner consumes and what it can emit (`ScannerCapabilities`).
#[derive(Clone, Debug)]
pub struct ScannerCapabilities {
    /// The payload shape the orchestrator must hand this scanner.
    pub input_kind: InputKind,
    /// The finding types this scanner can emit.
    pub finding_types: &'static [FindingType],
    /// Whether the scanner reaches the network at scan time (informational).
    pub network: bool,
}

/// Context for resolving a scanner's own configuration (`ScannerConfigContext`).
///
/// The environment itself is the validated [`config::Env`]; production status
/// and runtime knobs are derivable from it, so plugins receive the single
/// frozen object rather than a loose string map.
#[derive(Clone, Debug)]
pub struct ScannerConfigContext<'a> {
    /// Validated environment (`Env::load_from` / `Env::from_env`).
    pub env: &'a config::Env,
    /// Generic runtime knobs, so a plugin can validate against the active runtime.
    pub runtime: &'a RuntimeOptions,
    /// Whether the process runs in production (gates strict image-pin checks).
    pub is_production: bool,
}

/// Runtime context passed to availability checks and scan invocations
/// (`ScannerRunContext`).
#[derive(Clone, Debug)]
pub struct RunCtx {
    /// The generic, cross-scanner runtime knobs resolved once per process.
    pub options: Arc<RuntimeOptions>,
}

impl RunCtx {
    /// Wrap resolved runtime options.
    #[must_use]
    pub fn new(options: Arc<RuntimeOptions>) -> Self {
        Self { options }
    }

    /// Scan timeout convenience accessor.
    #[must_use]
    pub fn timeout(&self) -> std::time::Duration {
        self.options.timeout
    }
}

/// Incremental consumer for `stream`-input scanners (`ScannerStreamConsumer`).
pub trait ScannerStreamConsumer: Send {
    /// Feed the next chunk of the artifact byte stream.
    fn update(&mut self, chunk: &[u8]);

    /// The findings accumulated after the stream is exhausted.
    fn findings(&self) -> Vec<NormalizedFinding>;
}

/// Lazily loads the artifact bytes (TS `ContentScanTarget.bytes()`).
type BytesLoader =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = std::io::Result<Vec<u8>>> + Send>> + Send + Sync>;

/// Materialized payload for `content`-input scanners (`ContentScanTarget`).
#[derive(Clone)]
pub struct ContentScanTarget {
    /// A path to the artifact bytes on disk (sandbox-mounted for CLI scanners).
    pub path: std::path::PathBuf,
    bytes_loader: BytesLoader,
}

impl std::fmt::Debug for ContentScanTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentScanTarget").field("path", &self.path).finish_non_exhaustive()
    }
}

impl ContentScanTarget {
    /// A target backed by its materialized file; `bytes()` lazily reads it.
    #[must_use]
    pub fn from_path(path: impl Into<std::path::PathBuf>) -> Self {
        let path = path.into();
        let loader_path = path.clone();
        Self {
            bytes_loader: Arc::new(move || {
                let path = loader_path.clone();
                Box::pin(async move { tokio::fs::read(path).await })
            }),
            path,
        }
    }

    /// A target whose bytes are already in memory (tests, small artifacts).
    #[must_use]
    pub fn from_bytes(path: impl Into<std::path::PathBuf>, bytes: Vec<u8>) -> Self {
        Self::from_loader(path, Arc::<[u8]>::from(bytes))
    }

    /// A target with an explicit lazy byte source over the given path.
    ///
    /// The shared slice is cloned per `bytes()` call, so repeated scans of one
    /// target never alias mutable state.
    #[must_use]
    pub fn from_loader(path: impl Into<std::path::PathBuf>, bytes: Arc<[u8]>) -> Self {
        Self::from_fn(path, move || {
            let bytes = bytes.clone();
            async move { Ok((*bytes).to_vec()) }
        })
    }

    /// A target with a fully custom loader closure.
    #[must_use]
    pub fn from_fn<F, Fut>(path: impl Into<std::path::PathBuf>, loader: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<Vec<u8>>> + Send + 'static,
    {
        Self { path: path.into(), bytes_loader: Arc::new(move || Box::pin(loader())) }
    }

    /// Lazily read the whole artifact bytes (e.g. to POST to a REST scanner).
    ///
    /// # Errors
    /// Propagates I/O failures from the underlying byte source.
    pub async fn bytes(&self) -> std::io::Result<Vec<u8>> {
        (self.bytes_loader)().await
    }
}

/// Resolved dependency set for `dependencies`-input scanners (`DependencyScanTarget`).
///
/// Dependencies are kept in a `BTreeMap` so iteration (and therefore finding
/// order) is deterministic regardless of manifest insertion order.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DependencyScanTarget {
    /// Ecosystem identifier (e.g. `npm`, `pypi`).
    pub ecosystem: String,
    /// Package name → resolved version or manifest constraint.
    pub deps: BTreeMap<String, String>,
    /// PURL type override for emitted `pkg:` identifiers.
    pub purl_type: Option<String>,
}

impl DependencyScanTarget {
    /// Convenience constructor (`ecosystem`, deps, optional purl type).
    #[must_use]
    pub fn new<S1: Into<String>, S2: Into<String>, I: IntoIterator<Item = (S1, S2)>>(
        ecosystem: impl Into<String>,
        deps: I,
        purl_type: Option<impl Into<String>>,
    ) -> Self {
        Self {
            ecosystem: ecosystem.into(),
            deps: deps.into_iter().map(|(k, v)| (k.into(), v.into())).collect(),
            purl_type: purl_type.map(Into::into),
        }
    }
}

/// A self-contained scanner plugin — ARCHITECTURE-RUST §4.8 pinned seam.
///
/// The agnostic worker discovers these through the
/// [`crate::ScannerPluginRegistry`] and dispatches purely by
/// `capabilities.input_kind`, so adding a scanner never touches the worker.
#[async_trait]
pub trait ScannerPlugin: Send + Sync {
    /// Unique registration id (e.g. `"grype"`).
    fn id(&self) -> &'static str;

    /// Human-readable name surfaced in UI/logs.
    fn display_name(&self) -> &'static str;

    /// The payload shape + emission capabilities of this scanner.
    fn capabilities(&self) -> ScannerCapabilities;

    /// An irreducible, offline, always-available baseline scanner that the
    /// operator allowlist (`SCANNERS`) must NOT be able to disable.
    fn baseline(&self) -> bool {
        false
    }

    /// Persisted scan provenance (maps to `scans.scannerVersion`).
    fn version(&self) -> &'static str;

    /// Persisted advisory/db provenance (maps to `scans.dbVersion`).
    fn db_version(&self) -> Option<&'static str> {
        None
    }

    /// Resolve this scanner's own config from the environment. Errors on
    /// misconfiguration (surfaced as a startup failure by the resolver).
    ///
    /// # Errors
    /// Implementation-defined misconfiguration (e.g. unpinned image in production).
    fn config_from_env(
        &self,
        env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError>;

    /// Whether this scanner can actually run now (binary / docker / endpoint).
    fn available(&self, cfg: &dyn Any, opts: &RuntimeOptions) -> bool;

    /// Whether the operator explicitly configured this scanner to use an
    /// external runtime/endpoint. Lets the worker stay fail-closed. Defaults
    /// to false (TS `requiresExternalRuntime?`).
    fn requires_external_runtime(&self, _cfg: &dyn Any) -> bool {
        false
    }

    /// Cooperative marker consumed by the registry's entry-point-presence
    /// validation: concrete plugins MUST return true exactly when they
    /// implement the entry point selected by `capabilities().input_kind`.
    fn implements_entry_point(&self) -> bool {
        false
    }

    /// `inputKind: 'stream'` — make a consumer fed the artifact byte stream.
    fn create_stream_consumer(&self, _cfg: &dyn Any) -> Option<Box<dyn ScannerStreamConsumer>> {
        None
    }

    /// `inputKind: 'content'` — scan a materialized artifact file / byte source.
    ///
    /// # Errors
    /// Defaults to [`ScanError::Unsupported`]; concrete content scanners override.
    async fn scan_content(
        &self,
        _cfg: &dyn Any,
        _target: &ContentScanTarget,
        _ctx: &RunCtx,
    ) -> Result<Vec<NormalizedFinding>, ScanError> {
        Err(ScanError::Unsupported(InputKind::Content.as_str()))
    }

    /// `inputKind: 'dependencies'` — scan a resolved dependency set.
    ///
    /// # Errors
    /// Defaults to [`ScanError::Unsupported`]; concrete dep scanners override.
    async fn scan_dependencies(
        &self,
        _cfg: &dyn Any,
        _target: &DependencyScanTarget,
        _ctx: &RunCtx,
    ) -> Result<Vec<NormalizedFinding>, ScanError> {
        Err(ScanError::Unsupported(InputKind::Dependencies.as_str()))
    }
}

/// A registered scanner with its environment-resolved config and a one-shot
/// availability verdict (`ResolvedScanner`). Runtime resolves these once at
/// startup so the hot scan path never re-probes Docker/host availability.
#[derive(Clone)]
pub struct ResolvedScanner {
    /// The registered plugin.
    pub plugin: Arc<dyn ScannerPlugin>,
    /// Type-erased plugin config produced by `config_from_env`.
    pub config: Option<Arc<dyn Any + Send + Sync>>,
    /// One-shot availability verdict.
    pub available: bool,
    /// Startup failure recorded instead of aborting the whole resolution
    /// (the TS resolver threw); callers fail closed on non-None in production.
    pub startup_error: Option<Arc<ScanError>>,
}

impl std::fmt::Debug for ResolvedScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedScanner")
            .field("id", &self.plugin.id())
            .field("available", &self.available)
            .field("startup_error", &self.startup_error.as_ref().map(ToString::to_string))
            .finish()
    }
}

impl ResolvedScanner {
    /// Downcast the erased config into a concrete plugin config reference.
    #[must_use]
    pub fn config_as<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.config.as_deref().and_then(|cfg| cfg.downcast_ref::<T>())
    }
}

/// The scanner set as resolved for this process (`ScannerRuntime`):
/// generic runtime knobs + resolved scanners.
#[derive(Clone, Debug)]
pub struct ScannerRuntime {
    /// Generic cross-scanner knobs shared with every [`RunCtx`].
    pub options: Arc<RuntimeOptions>,
    /// Per-plugin resolved configs + availability verdicts.
    pub scanners: Vec<ResolvedScanner>,
}

/// Default CLI isolation runtime when none is configured (TS `?? "docker"`).
#[must_use]
pub const fn default_cli_runtime() -> ScannerCliRuntime {
    ScannerCliRuntime::Docker
}
