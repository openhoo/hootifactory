//! Sandboxed CLI/Docker scanner execution — port of
//! `packages/scanner/src/runtime.ts`, byte-for-byte in argv shape and error
//! text, with Bun.spawn replaced by `tokio::process` and the bounded pipe
//! drains kept concurrency-safe.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use config::ScannerCliRuntime;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::ScanError;

/// Hard ceiling for scanner stdout (a crafted artifact can make a scanner emit
/// unbounded JSON). Matches `SCANNER_MAX_OUTPUT_BYTES`'s config default.
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;

/// stderr is only quoted in error messages, so a small excerpt suffices.
pub const MAX_STDERR_BYTES: u64 = 1024 * 1024;

/// Default scan timeout (`SCANNER_TIMEOUT_MS`'s config default).
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

const DOCKER_AVAILABLE_CACHE_LIMIT: usize = 16;

/// Generic, cross-scanner sandbox/runtime knobs (`ScannerRuntimeOptions`).
///
/// These carry no per-scanner identity (no image names, no endpoints) — those
/// live in each plugin's own config — so the agnostic runtime builds this once
/// from [`config::Env::scanner`] and hands it to every scanner.
#[derive(Clone, Debug)]
pub struct RuntimeOptions {
    /// Isolation runtime used to launch CLI scanners.
    pub cli_runtime: ScannerCliRuntime,
    /// Scan timeout (`SCANNER_TIMEOUT_MS`).
    pub timeout: Duration,
    /// Hard ceiling for buffered scanner stdout; past it the scan fails.
    pub max_output_bytes: u64,
    /// Docker-compatible CLI command (`SCANNER_DOCKER_COMMAND`).
    pub docker_command: String,
    /// Container memory limit (`SCANNER_DOCKER_MEMORY`).
    pub docker_memory: String,
    /// Container CPU limit (`SCANNER_DOCKER_CPUS`).
    pub docker_cpus: String,
    /// Container PID limit (`SCANNER_DOCKER_PIDS_LIMIT`).
    pub docker_pids_limit: u64,
    /// Optional container storage limit (`SCANNER_DOCKER_STORAGE_SIZE`).
    pub docker_storage_size: Option<String>,
}

impl RuntimeOptions {
    /// Build from the validated `ScannerConfig` (all defaults already applied
    /// by `config`; the fallbacks here mirror the TS option-shape defaults for
    /// directly-constructed options).
    #[must_use]
    pub fn from_env(cfg: &config::ScannerConfig) -> Self {
        Self {
            cli_runtime: cfg.cli_runtime,
            timeout: Duration::from_millis(cfg.timeout_ms.max(1)),
            max_output_bytes: cfg.max_output_bytes.max(1),
            docker_command: cfg.docker_command.clone(),
            docker_memory: cfg.docker_memory.clone(),
            docker_cpus: cfg.docker_cpus.clone(),
            docker_pids_limit: cfg.docker_pids_limit,
            docker_storage_size: cfg.docker_storage_size.clone(),
        }
    }

    /// Options mirroring the TS defaults (tests, direct construction).
    #[must_use]
    pub fn new(cli_runtime: ScannerCliRuntime) -> Self {
        Self {
            cli_runtime,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            docker_command: "docker".to_owned(),
            docker_memory: "1g".to_owned(),
            docker_cpus: "2".to_owned(),
            docker_pids_limit: 512,
            docker_storage_size: None,
        }
    }
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self::new(ScannerCliRuntime::Docker)
    }
}

/// Whether a host binary is on PATH (`hostBinAvailable`).
#[must_use]
pub fn host_bin_available(bin: &str) -> bool {
    if bin.contains('/') {
        return is_executable_file(std::path::Path::new(bin));
    }
    let Ok(path) = std::env::var("PATH") else { return false };
    path.split(':')
        .any(|dir| !dir.is_empty() && is_executable_file(&std::path::Path::new(dir).join(bin)))
}

fn is_executable_file(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Cached `docker info` verdicts keyed by CLI command (`dockerAvailableCache`).
static DOCKER_AVAILABLE_CACHE: LazyLock<Mutex<BoundedBoolCache>> =
    LazyLock::new(|| Mutex::new(BoundedBoolCache::new(DOCKER_AVAILABLE_CACHE_LIMIT)));

/// Tiny insertion-bounded cache standing in for TS `BoundedLruCache` here (the
/// probe set is at most a handful of distinct commands and never re-keyed hot).
struct BoundedBoolCache {
    limit: usize,
    entries: Vec<(String, bool)>,
}

impl BoundedBoolCache {
    fn new(limit: usize) -> Self {
        Self { limit, entries: Vec::new() }
    }

    fn get(&self, key: &str) -> Option<bool> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| *v)
    }

    fn set(&mut self, key: String, value: bool) {
        if self.get(&key).is_none() {
            if self.entries.len() >= self.limit {
                self.entries.remove(0);
            }
            self.entries.push((key, value));
        } else if let Some(entry) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            entry.1 = value;
        }
    }
}

/// Whether a Docker-compatible CLI is installed and its daemon reachable
/// (cached per command; the probe runs synchronously like TS `spawnSync`).
#[must_use]
pub fn docker_available(command: &str) -> bool {
    let mut cache =
        DOCKER_AVAILABLE_CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(cached) = cache.get(command) {
        return cached;
    }
    let ok = host_bin_available(command)
        && std::process::Command::new(command)
            .arg("info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
    cache.set(command.to_owned(), ok);
    ok
}

/// Whether a CLI scanner backed by `host_bins` (or a Docker image) can run
/// under the configured runtime (`scannerCliAvailable`).
#[must_use]
pub fn scanner_cli_available(host_bins: &[&str], options: &RuntimeOptions) -> bool {
    match options.cli_runtime {
        ScannerCliRuntime::Disabled => false,
        ScannerCliRuntime::Docker => docker_available(&options.docker_command),
        ScannerCliRuntime::Host => host_bins.iter().any(|bin| host_bin_available(bin)),
        ScannerCliRuntime::Auto => {
            docker_available(&options.docker_command)
                || host_bins.iter().any(|bin| host_bin_available(bin))
        }
    }
}

/// Whether the configured runtime resolves to Docker (vs. a host binary).
#[must_use]
pub fn uses_docker(options: &RuntimeOptions) -> bool {
    match options.cli_runtime {
        ScannerCliRuntime::Docker => true,
        ScannerCliRuntime::Auto => docker_available(&options.docker_command),
        ScannerCliRuntime::Host | ScannerCliRuntime::Disabled => false,
    }
}

/// Current uid/gid without a libc dependency (`/proc/self/status` on Linux);
/// `None` where unavailable — matching TS `process.getuid?.()` semantics.
fn current_uid_gid() -> (Option<u32>, Option<u32>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return (None, None);
        };
        let parse_field = |prefix: &str| -> Option<u32> {
            status.lines().find_map(|line| {
                line.strip_prefix(prefix)
                    .and_then(|rest| rest.split_whitespace().next()?.parse::<u32>().ok())
            })
        };
        (parse_field("Uid:"), parse_field("Gid:"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}

/// The non-root user CLI scanners run as (`dockerScannerUser`): the current
/// uid:gid when uid > 0, otherwise the `nobody` pair.
fn docker_scanner_user() -> String {
    let (uid, gid) = current_uid_gid();
    if let Some(uid) = uid.filter(|uid| *uid > 0) {
        return format!("{uid}:{}", gid.unwrap_or(uid));
    }
    "65534:65534".to_owned()
}

/// Inputs for [`docker_scanner_run_args`] (TS `dockerScannerRunArgs(input)`).
#[derive(Debug)]
pub struct DockerRunArgs<'a> {
    /// The scanner's own argv (image-internal command).
    pub args: &'a [String],
    /// Where the container id is written for post-run cleanup.
    pub cid_file: Option<&'a str>,
    /// Override the image's entrypoint (e.g. `clamscan`).
    pub entrypoint: Option<&'a str>,
    /// Digest-pinned scanner image reference.
    pub image: &'a str,
    /// Generic runtime knobs.
    pub options: Option<&'a RuntimeOptions>,
    /// Absolute artifact path inside the bind mount.
    pub target: &'a str,
    /// Allow outbound network (server-mode scanners only).
    pub allow_network: bool,
}

/// Build a hardened `docker run` argv that mounts only the target directory
/// read-only (`dockerScannerRunArgs`, token-for-token).
#[must_use]
pub fn docker_scanner_run_args(input: DockerRunArgs<'_>) -> Vec<String> {
    docker_scanner_run_args_with_user(input, &docker_scanner_user())
}

/// Golden-test seam: identical builder with an injected `--user` value.
fn docker_scanner_run_args_with_user(input: DockerRunArgs<'_>, user: &str) -> Vec<String> {
    // Node's `resolve` makes the target absolute without touching the
    // filesystem; `std::path::absolute` behaves the same for our inputs.
    let target = std::path::absolute(input.target).unwrap_or_else(|_| PathBuf::from(input.target));
    let target_dir = target.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
    let memory = input.options.map_or_else(|| "1g".to_owned(), |o| o.docker_memory.clone());
    let cpus = input.options.map_or_else(|| "2".to_owned(), |o| o.docker_cpus.clone());
    let pids_limit = input.options.map_or(512, |o| o.docker_pids_limit);
    let mut args: Vec<String> = Vec::with_capacity(40);
    fn push(args: &mut Vec<String>, pair: (&str, String)) {
        args.push(pair.0.to_owned());
        args.push(pair.1);
    }
    args.push("run".to_owned());
    args.push("--rm".to_owned());
    args.push("--pull".to_owned());
    args.push("missing".to_owned());
    push(&mut args, ("--memory", memory.clone()));
    push(&mut args, ("--memory-swap", memory));
    push(&mut args, ("--cpus", cpus));
    push(&mut args, ("--pids-limit", pids_limit.to_string()));
    push(&mut args, ("--ulimit", format!("nproc={pids_limit}:{pids_limit}")));
    push(&mut args, ("--ulimit", "nofile=1024:1024".to_owned()));
    push(&mut args, ("--cap-drop", "ALL".to_owned()));
    push(&mut args, ("--security-opt", "no-new-privileges".to_owned()));
    args.push("--read-only".to_owned());
    push(&mut args, ("--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,mode=1777".to_owned()));
    push(&mut args, ("--tmpfs", "/var/tmp:rw,noexec,nosuid,size=64m,mode=1777".to_owned()));
    push(&mut args, ("--user", user.to_owned()));
    if !input.allow_network {
        args.push("--network".to_owned());
        args.push("none".to_owned());
    }
    let target_dir = target_dir.to_string_lossy().into_owned();
    args.push("--mount".to_owned());
    args.push(format!("type=bind,source={target_dir},target={target_dir},readonly"));
    args.push("--workdir".to_owned());
    args.push(target_dir);
    if let Some(storage) = input.options.and_then(|o| o.docker_storage_size.as_deref()) {
        args.push("--storage-opt".to_owned());
        args.push(format!("size={storage}"));
    }
    if let Some(cid_file) = input.cid_file {
        args.push("--cidfile".to_owned());
        args.push(cid_file.to_owned());
    }
    if let Some(entrypoint) = input.entrypoint {
        args.push("--entrypoint".to_owned());
        args.push(entrypoint.to_owned());
    }
    args.push(input.image.to_owned());
    args.extend(input.args.iter().cloned());
    args
}

/// Read a container id back from the cidfile (`dockerContainerId`).
async fn docker_container_id(cid_file: &str) -> Option<String> {
    tokio::fs::read_to_string(cid_file)
        .await
        .ok()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
}

/// Best-effort `docker kill` + `docker rm -f` of the container (`cleanupDockerContainer`).
async fn cleanup_docker_container(command: &str, cid_file: &str) {
    let Some(id) = docker_container_id(cid_file).await else { return };
    let _ = std::process::Command::new(command)
        .arg("kill")
        .arg(&id)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::process::Command::new(command)
        .arg("rm")
        .arg("-f")
        .arg(&id)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A stream drained up to a hard byte ceiling (`readStreamBounded`). Past the
/// ceiling the drain stops and `truncated` lets the caller fail the scan
/// instead of buffering attacker-controlled output into worker memory.
async fn read_stream_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    let initial_capacity = usize::try_from(max_bytes.min(16 * 1024)).unwrap_or(16 * 1024);
    let mut output = Vec::with_capacity(initial_capacity);
    let mut total: u64 = 0;
    let mut truncated = false;
    // Keep the read buffer off the async state machine's stack. Two drains run
    // concurrently for every scanner child (stdout + stderr).
    let mut buf = vec![0u8; 16 * 1024].into_boxed_slice();
    loop {
        let read = reader.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            truncated = true;
            break;
        }
        output.extend_from_slice(&buf[..read]);
    }
    Ok((output, truncated))
}

/// Inputs for [`run_scanner_cli`] (TS `runScannerCli(input)`).
#[derive(Clone, Debug)]
pub struct RunScannerCliInput {
    /// The scanner's own argv.
    pub args: Vec<String>,
    /// Exit codes treated as success (default `[0]`).
    pub allowed_exit_codes: Vec<i32>,
    /// Entrypoint override inside the Docker image.
    pub docker_entry_point: Option<String>,
    /// Host binaries tried in order when the runtime resolves to host.
    pub host_bins: Vec<String>,
    /// Digest-pinned scanner image reference.
    pub image: String,
    /// Generic runtime knobs.
    pub options: RuntimeOptions,
    /// Artifact path (made absolute like Node `resolve`).
    pub target: String,
    /// Allow outbound network (server-mode scanners only).
    pub allow_network: bool,
}

impl RunScannerCliInput {
    /// Defaults mirroring the TS call sites.
    #[must_use]
    pub fn new(
        options: RuntimeOptions,
        image: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            args: Vec::new(),
            allowed_exit_codes: vec![0],
            docker_entry_point: None,
            host_bins: Vec::new(),
            image: image.into(),
            options,
            target: target.into(),
            allow_network: false,
        }
    }
}

/// Run a sandboxed CLI scanner (Docker or host binary) over `target` and return
/// its stdout, or `None` when no runtime is available. Enforces a timeout and
/// reaps the Docker container on abort.
///
/// # Errors
/// [`ScanError::OutputTooLarge`] past the stdout ceiling, [`ScanError::TimedOut`]
/// past the timeout, [`ScanError::ExitStatus`] for disallowed exit codes.
pub async fn run_scanner_cli(input: &RunScannerCliInput) -> Result<Option<String>, ScanError> {
    let target = std::path::absolute(&input.target)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| input.target.clone());
    let use_docker = uses_docker(&input.options);
    let command: String = if use_docker {
        input.options.docker_command.clone()
    } else {
        match input.host_bins.iter().find(|bin| host_bin_available(bin)) {
            Some(bin) => (*bin).clone(),
            None => return Ok(None),
        }
    };
    let cid_file: Option<PathBuf> = use_docker.then(|| {
        std::env::temp_dir().join(format!("hootifactory-scan-{}.cid", uuid::Uuid::new_v4()))
    });
    let cid_path: Option<String> =
        cid_file.as_ref().map(|path| path.to_string_lossy().into_owned());
    let args: Vec<String> = if use_docker {
        docker_scanner_run_args(DockerRunArgs {
            args: &input.args,
            cid_file: cid_path.as_deref(),
            entrypoint: input.docker_entry_point.as_deref(),
            image: &input.image,
            options: Some(&input.options),
            target: &target,
            allow_network: input.allow_network,
        })
    } else {
        input.args.clone()
    };

    let timeout = input.options.timeout;
    let max_output_bytes = input.options.max_output_bytes;

    let run =
        {
            let io_err = {
                let command = command.clone();
                move |e: std::io::Error| ScanError::runtime(format!("{command}: {e}"))
            };
            let command = command.clone();
            async move {
                let mut child = tokio::process::Command::new(&command)
                    .args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(&io_err)?;
                let stdout = child.stdout.take().ok_or_else(|| {
                    ScanError::runtime(format!("{command}: stdout was not piped"))
                })?;
                let stderr = child.stderr.take().ok_or_else(|| {
                    ScanError::runtime(format!("{command}: stderr was not piped"))
                })?;
                // Drain both pipes concurrently (a child filling the un-drained
                // stderr pipe would otherwise block until the timeout) and cap how
                // much output is buffered into worker memory.
                let (stdout_read, stderr_read) = tokio::join!(
                    read_stream_bounded(stdout, max_output_bytes),
                    read_stream_bounded(stderr, MAX_STDERR_BYTES),
                );
                let (out, out_truncated) = stdout_read.map_err(&io_err)?;
                let (err_out, _) = stderr_read.map_err(&io_err)?;
                if out_truncated {
                    let _ = child.kill().await;
                    return Err(ScanError::OutputTooLarge { command, limit: max_output_bytes });
                }
                let status = child.wait().await.map_err(&io_err)?;
                let exit_code = status.code().unwrap_or(-1);
                if !input.allowed_exit_codes.contains(&exit_code) {
                    return Err(ScanError::ExitStatus {
                        command,
                        exit_code,
                        stderr: String::from_utf8_lossy(&err_out).chars().take(1000).collect(),
                    });
                }
                Ok(String::from_utf8_lossy(&out).into_owned())
            }
        };

    // The timeout cancels (and kill_on_drop reaps) an over-long run; TS kept
    // the same precedence — an abort surfaces as the timeout error.
    let result = match tokio::time::timeout(timeout, run).await {
        Ok(inner) => inner,
        Err(_elapsed) => Err(ScanError::TimedOut {
            command: command.clone(),
            timeout_ms: timeout.as_millis() as u64,
        }),
    };
    if let Some(path) = cid_file {
        // Reap the container even when we aborted mid-run, then drop the cidfile.
        cleanup_docker_container(&command, &path.to_string_lossy()).await;
        let _ = tokio::fs::remove_file(&path).await;
    }
    result.map(Some)
}

/// Run a CLI scanner over a target and parse its output (`runCliScanner`).
/// Returns `[]` when no runtime is available. When `require_output` is true and
/// the scanner produced no output, errors with `{label} produced no output`;
/// otherwise empty output yields `[]`.
///
/// Availability is the caller's concern: the orchestrator only invokes a
/// scanner after its `available()` returned true, so this helper never re-probes.
///
/// # Errors
/// Propagates [`run_scanner_cli`] failures plus the require-output check.
pub async fn run_cli_scanner<T, P>(
    label: &str,
    input: &RunScannerCliInput,
    parse: P,
    require_output: bool,
) -> Result<Vec<T>, ScanError>
where
    P: FnOnce(&str) -> Result<Vec<T>, ScanError>,
{
    let text = run_scanner_cli(input).await?;
    let Some(text) = text else { return Ok(Vec::new()) };
    if text.is_empty() {
        if require_output {
            return Err(ScanError::runtime(format!("{label} produced no output")));
        }
        return Ok(Vec::new());
    }
    parse(&text)
}

/// Whether a container image reference is pinned to an immutable `@sha256:`
/// digest (`isDigestPinnedImage`) — linear scan, no regex backtracking.
#[must_use]
pub fn is_digest_pinned_image(value: &str) -> bool {
    let bytes = value.as_bytes();
    const SUFFIX_LEN: usize = 8 + 64; // "@sha256:" + 64 hex chars
    if bytes.len() < SUFFIX_LEN {
        return false;
    }
    let suffix = &bytes[bytes.len() - SUFFIX_LEN..];
    // `/@sha256:[a-f0-9]{64}$/i` — case-insensitive over both halves.
    suffix[..8].eq_ignore_ascii_case(b"@sha256:") && suffix[8..].iter().all(u8::is_ascii_hexdigit)
}

/// Assert a scanner's Docker image is digest-pinned when it would actually run
/// under Docker in production (`assertDigestPinnedImage`). Plugins enforce this
/// at config-resolution time, i.e. startup.
///
/// # Errors
/// [`ScanError::Config`] with the exact TS message on violation.
pub fn assert_digest_pinned_image(
    image: &str,
    env_var: &str,
    cli_runtime: ScannerCliRuntime,
    is_production: bool,
) -> Result<(), ScanError> {
    let docker_runtime = matches!(cli_runtime, ScannerCliRuntime::Docker | ScannerCliRuntime::Auto);
    if is_production && docker_runtime && !is_digest_pinned_image(image) {
        return Err(ScanError::config(format!(
            "{env_var} must be pinned with @sha256: when the Docker scanner runtime is enabled in production"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SH: &str = "sh";
    const MISSING_BIN: &str = "__hootifactory_missing_binary__";

    fn args_of(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    // ---- dockerScannerRunArgs golden vectors ----

    #[test]
    fn builds_a_hardened_docker_command_with_read_only_bind_mount() {
        let args = docker_scanner_run_args_with_user(
            DockerRunArgs {
                args: &args_of(&["fs", "--quiet", "--format", "json", "/tmp/hoot-scan/blob"]),
                cid_file: Some("/tmp/hoot-scan/scanner.cid"),
                entrypoint: None,
                image: "aquasec/trivy:latest",
                options: Some(&RuntimeOptions {
                    docker_cpus: "1.5".to_owned(),
                    docker_memory: "512m".to_owned(),
                    docker_pids_limit: 128,
                    docker_storage_size: Some("2g".to_owned()),
                    ..RuntimeOptions::default()
                }),
                target: "/tmp/hoot-scan/blob",
                allow_network: false,
            },
            "65534:65534",
        );
        assert_eq!(
            args,
            args_of(&[
                "run",
                "--rm",
                "--pull",
                "missing",
                "--memory",
                "512m",
                "--memory-swap",
                "512m",
                "--cpus",
                "1.5",
                "--pids-limit",
                "128",
                "--ulimit",
                "nproc=128:128",
                "--ulimit",
                "nofile=1024:1024",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m,mode=1777",
                "--tmpfs",
                "/var/tmp:rw,noexec,nosuid,size=64m,mode=1777",
                "--user",
                "65534:65534",
                "--network",
                "none",
                "--mount",
                "type=bind,source=/tmp/hoot-scan,target=/tmp/hoot-scan,readonly",
                "--workdir",
                "/tmp/hoot-scan",
                "--storage-opt",
                "size=2g",
                "--cidfile",
                "/tmp/hoot-scan/scanner.cid",
                "aquasec/trivy:latest",
                "fs",
                "--quiet",
                "--format",
                "json",
                "/tmp/hoot-scan/blob",
            ])
        );
    }

    #[test]
    fn applies_hardened_defaults_and_optional_entrypoint() {
        let args = docker_scanner_run_args_with_user(
            DockerRunArgs {
                args: &args_of(&["scan"]),
                cid_file: None,
                entrypoint: Some("clamscan"),
                image: "clamav/clamav:latest",
                options: None,
                target: "/data/blob",
                allow_network: false,
            },
            "65534:65534",
        );
        let idx = |needle: &str| args.iter().position(|a| a == needle).expect(needle);
        assert_eq!(
            (args[idx("--memory") + 1].as_str(), args[idx("--cpus") + 1].as_str()),
            ("1g", "2")
        );
        assert_eq!(args[idx("--pids-limit") + 1], "512");
        assert!(args.iter().any(|a| a == "nproc=512:512"));
        assert!(args.contains(&"no-new-privileges".to_owned()));
        assert!(args.contains(&"--read-only".to_owned()));
        assert_eq!(args[idx("--entrypoint") + 1], "clamscan");
        assert!(!args.iter().any(|a| a == "--storage-opt" || a == "--cidfile"));
        assert_eq!(args[args.len() - 2], "clamav/clamav:latest");
        assert_eq!(args[args.len() - 1], "scan");
    }

    #[test]
    fn omits_network_none_when_allow_network_is_set() {
        let args = docker_scanner_run_args_with_user(
            DockerRunArgs {
                args: &args_of(&["fs", "--server", "https://trivy.example.com", "/tmp/blob"]),
                cid_file: None,
                entrypoint: None,
                image: "aquasec/trivy:latest",
                options: None,
                target: "/tmp/blob",
                allow_network: true,
            },
            "65534:65534",
        );
        assert!(!args.iter().any(|a| a == "--network" || a == "none"));
    }

    #[test]
    fn maps_the_current_uid_into_the_docker_user_when_not_root() {
        // /proc/self/status exists on Linux CI; the nobody fallback covers the
        // root/container case. Either way the shape is uid:gid.
        let user = docker_scanner_user();
        let (uid, _) = current_uid_gid();
        if let Some(uid) = uid.filter(|uid| *uid > 0) {
            assert_ne!(user, "65534:65534");
            assert!(user.starts_with(&format!("{uid}:")));
        } else {
            assert_eq!(user, "65534:65534");
        }
    }

    // ---- digest-pinned image guard ----

    #[test]
    fn recognizes_digest_pinned_references_only() {
        assert!(is_digest_pinned_image(&format!("anchore/grype:latest@sha256:{}", "a".repeat(64))));
        // `/i` — uppercase hex digests are accepted too.
        assert!(is_digest_pinned_image(&format!("anchore/grype@sha256:{}", "A".repeat(64))));
        assert!(!is_digest_pinned_image("anchore/grype:latest"));
        assert!(!is_digest_pinned_image(&format!("anchore/grype@sha256:{}", "a".repeat(63))));
        assert!(!is_digest_pinned_image(""));
    }

    #[test]
    fn rejects_unpinned_images_under_production_docker_runtime() {
        for runtime in [ScannerCliRuntime::Docker, ScannerCliRuntime::Auto] {
            let err =
                assert_digest_pinned_image("anchore/grype:latest", "GRYPE_IMAGE", runtime, true)
                    .expect_err("unpinned under production docker");
            assert!(err.to_string().contains("GRYPE_IMAGE must be pinned"), "{err}");
        }
    }

    #[test]
    fn allows_unpinned_images_outside_production_on_host_or_when_pinned() {
        let pinned = format!("anchore/grype:latest@sha256:{}", "a".repeat(64));
        assert!(
            assert_digest_pinned_image(
                "anchore/grype:latest",
                "GRYPE_IMAGE",
                ScannerCliRuntime::Docker,
                false
            )
            .is_ok()
        );
        assert!(
            assert_digest_pinned_image(
                "anchore/grype:latest",
                "GRYPE_IMAGE",
                ScannerCliRuntime::Host,
                true
            )
            .is_ok()
        );
        assert!(
            assert_digest_pinned_image(&pinned, "GRYPE_IMAGE", ScannerCliRuntime::Docker, true)
                .is_ok()
        );
    }

    // ---- host/docker availability probes ----

    #[test]
    fn detects_a_binary_on_path_and_rejects_a_missing_one() {
        assert!(host_bin_available(SH));
        assert!(!host_bin_available(MISSING_BIN));
    }

    #[test]
    fn docker_available_is_false_for_missing_command_and_caches_verdicts() {
        assert!(!docker_available(MISSING_BIN));
        assert!(!docker_available(MISSING_BIN)); // cache-hit path
        // `true info` exits 0, standing in for a reachable Docker daemon;
        // `false info` exits non-zero, standing in for an unreachable one.
        if host_bin_available("true") && host_bin_available("false") {
            assert!(docker_available("true"));
            assert!(docker_available("true")); // cached
            assert!(!docker_available("false"));
            assert!(!docker_available("false")); // cached
        }
    }

    #[test]
    fn scanner_cli_availability_follows_runtime_selection_rules() {
        assert!(!scanner_cli_available(&[SH], &RuntimeOptions::new(ScannerCliRuntime::Disabled)));
        assert!(scanner_cli_available(&[SH], &RuntimeOptions::new(ScannerCliRuntime::Host)));
        assert!(!scanner_cli_available(
            &[MISSING_BIN],
            &RuntimeOptions::new(ScannerCliRuntime::Host)
        ));

        let mut auto_missing = RuntimeOptions::new(ScannerCliRuntime::Auto);
        auto_missing.docker_command = MISSING_BIN.to_owned();
        assert!(scanner_cli_available(&[SH], &auto_missing));
        assert!(!scanner_cli_available(&[MISSING_BIN], &auto_missing));

        let mut docker_missing = RuntimeOptions::new(ScannerCliRuntime::Docker);
        docker_missing.docker_command = MISSING_BIN.to_owned();
        assert!(!scanner_cli_available(&[SH], &docker_missing));
    }

    #[test]
    fn uses_docker_follows_availability_under_auto() {
        assert!(uses_docker(&RuntimeOptions::new(ScannerCliRuntime::Docker)));
        assert!(!uses_docker(&RuntimeOptions::new(ScannerCliRuntime::Host)));
        assert!(!uses_docker(&RuntimeOptions::new(ScannerCliRuntime::Disabled)));

        let mut auto_missing = RuntimeOptions::new(ScannerCliRuntime::Auto);
        auto_missing.docker_command = MISSING_BIN.to_owned();
        assert!(!uses_docker(&auto_missing));
        if host_bin_available("true") {
            let mut auto_true = RuntimeOptions::new(ScannerCliRuntime::Auto);
            auto_true.docker_command = "true".to_owned();
            assert!(uses_docker(&auto_true));
        }
    }

    // ---- bounded drain over in-memory streams ----

    #[tokio::test]
    async fn bounded_drain_joins_chunks_below_the_ceiling() {
        let stream = std::io::Cursor::new(b"hello world".to_vec());
        let (data, truncated) = read_stream_bounded(stream, 1024).await.unwrap();
        assert_eq!(data, b"hello world");
        assert!(!truncated);
    }

    #[tokio::test]
    async fn bounded_drain_flags_truncation_past_the_ceiling() {
        let stream = std::io::Cursor::new(vec![b'x'; 10_000]);
        let (data, truncated) = read_stream_bounded(stream, 4096).await.unwrap();
        assert!(truncated);
        // Nothing past the ceiling is buffered.
        assert!(data.len() <= 4096);
    }

    #[tokio::test]
    async fn bounded_drain_handles_empty_streams() {
        let (data, truncated) = read_stream_bounded(tokio::io::empty(), 16).await.unwrap();
        assert!(data.is_empty());
        assert!(!truncated);
    }

    // ---- runScannerCli (host runtime) ----

    fn host_input(options: RuntimeOptions, args: &[&str]) -> RunScannerCliInput {
        RunScannerCliInput {
            args: args_of(args),
            allowed_exit_codes: vec![0],
            docker_entry_point: None,
            host_bins: vec![SH.to_owned()],
            image: "unused:latest".to_owned(),
            options,
            target: "/tmp/hootifactory-runtime-test".to_owned(),
            allow_network: false,
        }
    }

    #[tokio::test]
    async fn returns_stdout_from_the_resolved_host_binary() {
        let input =
            host_input(RuntimeOptions::new(ScannerCliRuntime::Host), &["-c", "printf '%s' hello"]);
        assert_eq!(run_scanner_cli(&input).await.unwrap(), Some("hello".to_owned()));
    }

    #[tokio::test]
    async fn returns_none_when_no_host_binary_is_available() {
        let mut input = host_input(RuntimeOptions::new(ScannerCliRuntime::Host), &["-c", "true"]);
        input.host_bins = vec![MISSING_BIN.to_owned()];
        assert_eq!(run_scanner_cli(&input).await.unwrap(), None);
    }

    #[tokio::test]
    async fn throws_when_the_exit_code_is_outside_the_allowed_set() {
        let input = host_input(
            RuntimeOptions::new(ScannerCliRuntime::Host),
            &["-c", "echo boom >&2; exit 7"],
        );
        let err = run_scanner_cli(&input).await.expect_err("exit 7 must fail");
        assert!(err.to_string().contains("exited 7"), "{err}");
        assert!(err.to_string().contains("boom"), "stderr excerpt is quoted");
    }

    #[tokio::test]
    async fn tolerates_an_allowed_non_zero_exit_code() {
        let mut input = host_input(
            RuntimeOptions::new(ScannerCliRuntime::Host),
            &["-c", "printf '%s' partial; exit 1"],
        );
        input.allowed_exit_codes = vec![0, 1];
        assert_eq!(run_scanner_cli(&input).await.unwrap(), Some("partial".to_owned()));
    }

    #[tokio::test]
    async fn fails_the_scan_when_stdout_exceeds_the_output_ceiling() {
        let mut options = RuntimeOptions::new(ScannerCliRuntime::Host);
        options.timeout = Duration::from_secs(5);
        options.max_output_bytes = 4096;
        let input = host_input(options, &["-c", "head -c 262144 /dev/zero | tr '\\0' 'x'"]);
        let err = run_scanner_cli(&input).await.expect_err("ceiling must fail the scan");
        assert!(err.to_string().contains("more than 4096 bytes"), "{err}");
    }

    #[tokio::test]
    async fn drains_a_stderr_flood_concurrently_instead_of_deadlocking() {
        let mut options = RuntimeOptions::new(ScannerCliRuntime::Host);
        options.timeout = Duration::from_secs(5);
        // 2 MiB to stderr overflows the pipe buffer; with sequential draining
        // the child would block writing stderr until the timeout fired.
        let input = host_input(
            options,
            &["-c", "head -c 2097152 /dev/zero | tr '\\0' 'e' >&2; printf '%s' ok"],
        );
        assert_eq!(run_scanner_cli(&input).await.unwrap(), Some("ok".to_owned()));
    }

    #[tokio::test]
    async fn times_out_an_over_long_child() {
        let mut options = RuntimeOptions::new(ScannerCliRuntime::Host);
        options.timeout = Duration::from_millis(200);
        let input = host_input(options, &["-c", "sleep 30"]);
        let err = run_scanner_cli(&input).await.expect_err("must time out");
        match err {
            ScanError::TimedOut { command, timeout_ms } => {
                assert_eq!(command, SH);
                assert_eq!(timeout_ms, 200);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[tokio::test]
    async fn under_the_docker_runtime_builds_argv_and_fails_on_stub_exit() {
        // `false` stands in for the docker CLI: it ignores the hardened run
        // args and exits 1 (outside the default allowed set), so the helper
        // errors — exercising argv assembly and the cleanup path.
        let mut options = RuntimeOptions::new(ScannerCliRuntime::Docker);
        options.timeout = Duration::from_secs(5);
        options.docker_command = "false".to_owned();
        let mut input = host_input(options, &["scan"]);
        input.docker_entry_point = Some("scanner".to_owned());
        input.image = "vendor/scanner:latest".to_owned();
        let err = run_scanner_cli(&input).await.expect_err("docker stub exits 1");
        assert!(err.to_string().contains("exited 1"), "{err}");
    }

    // ---- runCliScanner wrapper ----

    #[tokio::test]
    async fn cli_wrapper_parses_output_and_enforces_require_output() {
        let parse = |text: &str| Ok::<Vec<String>, ScanError>(vec![text.to_owned()]);
        let ok =
            host_input(RuntimeOptions::new(ScannerCliRuntime::Host), &["-c", "printf '%s' data"]);
        assert_eq!(run_cli_scanner("fake", &ok, parse, false).await.unwrap(), vec!["data"]);

        let empty = host_input(RuntimeOptions::new(ScannerCliRuntime::Host), &["-c", "printf ''"]);
        assert!(run_cli_scanner("fake", &empty, parse, false).await.unwrap().is_empty());
        let err = run_cli_scanner("grype", &empty, parse, true)
            .await
            .expect_err("require_output must fail on empty output");
        assert!(err.to_string().contains("grype produced no output"), "{err}");
    }

    #[tokio::test]
    async fn cli_wrapper_returns_empty_without_a_runtime() {
        let mut input = host_input(RuntimeOptions::new(ScannerCliRuntime::Host), &["-c", "true"]);
        input.host_bins = vec![MISSING_BIN.to_owned()];
        let out = run_cli_scanner("fake", &input, |_| Ok(vec![String::new()]), true).await.unwrap();
        assert!(out.is_empty());
    }
}
