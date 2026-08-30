//! Native Rust e2e harness for Hootifactory.
//!
//! Frozen harness contract shared by every spec file under `tests/`:
//! `stack()` boots the real binaries (migrate → api → scan-worker →
//! mail-worker) once per process against an isolated database, and the
//! helpers below mirror the TypeScript suite (`tests/e2e/helpers.ts`,
//! `tests/e2e/docker-clients.ts`, `tests/global-setup.ts`).
//!
//! Spec files must start every test with `if skip_e2e() { return; }` and
//! take `let st = stack();` to keep the stack alive for the test duration.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;

static API_PORT: OnceLock<u16> = OnceLock::new();
static WORKER_PORT: OnceLock<u16> = OnceLock::new();

/// Resolve an explicit test port or reserve a currently free loopback port.
/// Each Cargo integration-test binary is a separate process; dynamic defaults
/// prevent their real stacks from racing for the old global 3399/3398 pair.
fn test_port(slot: &OnceLock<u16>, env_key: &str) -> u16 {
    *slot.get_or_init(|| {
        if let Ok(raw) = std::env::var(env_key)
            && let Ok(port) = raw.parse::<u16>()
            && port != 0
        {
            return port;
        }
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .unwrap_or_else(|error| panic!("e2e: failed to reserve loopback port: {error}"))
    })
}

fn api_port() -> u16 {
    test_port(&API_PORT, "E2E_API_PORT")
}

fn worker_port() -> u16 {
    *WORKER_PORT.get_or_init(|| {
        let slot = OnceLock::new();
        let port = test_port(&slot, "E2E_WORKER_PORT");
        assert_ne!(port, api_port(), "E2E_WORKER_PORT must differ from E2E_API_PORT");
        port
    })
}

/// Base URL of the running API stack, e.g. `http://127.0.0.1:3399`.
pub fn api_base() -> String {
    format!("http://127.0.0.1:{}", api_port())
}

/// True unless `HOOTI_E2E=1`; every spec test starts with `if skip_e2e() { return; }`.
pub fn skip_e2e() -> bool {
    std::env::var("HOOTI_E2E").as_deref() != Ok("1")
}

/// Unique, slug-safe identifier: `<prefix><8 lowercase hex chars>`.
pub fn uniq(prefix: &str) -> String {
    let mut s = String::with_capacity(prefix.len() + 8);
    s.push_str(prefix);
    let simple = uuid::Uuid::new_v4().simple().to_string();
    s.push_str(&simple[..8]);
    s
}

// ---------------------------------------------------------------------------
// Docker client images
// ---------------------------------------------------------------------------

/// Client image table, ported key-for-key from `tests/e2e/docker-clients.ts`
/// (both `CLI_IMAGES` and the lazily-built `BUILT_CLIENT_IMAGES` entries).
/// An `E2E_<KEY>_IMAGE` env override wins, mirroring the TS lookups.
pub fn cli_image(key: &str) -> &'static str {
    const TABLE: &[(&str, &str)] = &[
        ("alpine", "alpine:3.20"),
        ("ansible", "geerlingguy/docker-ubuntu2404-ansible:latest"),
        ("apt", "debian:12"),
        ("arch", "archlinux:latest"),
        ("cargo", "rust:1.85-bookworm"),
        ("composer", "composer:2"),
        ("conan", "conanio/gcc11:latest"),
        ("conda", "mambaorg/micromamba:latest"),
        ("cran", "r-base:4.4.1"),
        ("dart", "dart:stable"),
        ("docker", "docker:28-cli"),
        ("dotnet", "mcr.microsoft.com/dotnet/sdk:9.0"),
        ("go", "golang:1.24-bookworm"),
        ("helm", "alpine/helm:3.19.0"),
        ("homebrew", "homebrew/brew:latest"),
        ("luarocks", "nickblah/lua:5.4-luarocks"),
        ("maven", "maven:3.9-eclipse-temurin-21"),
        ("nix", "nixos/nix:2.24.9"),
        ("node", "node:22-bookworm-slim"),
        ("opam", "ocaml/opam:debian-12-ocaml-5.2"),
        ("oras", "ghcr.io/oras-project/oras:v1.3.0"),
        ("puppet", "puppet/puppet-agent:7.20.0"),
        ("rpm", "rockylinux:9"),
        ("ruby", "ruby:3.3-bookworm"),
        ("swift", "swift:6.0"),
        // Lazily-built client images (fixtures/<key>-client.Dockerfile).
        ("python", "hootifactory/e2e-python-client:local"),
        ("curl", "hootifactory/e2e-curl-client:local"),
        ("cocoapods", "hootifactory/e2e-cocoapods-client:local"),
        ("gitlfs", "hootifactory/e2e-gitlfs-client:local"),
        ("chef", "hootifactory/e2e-chef-client:local"),
        ("vagrant", "hootifactory/e2e-vagrant-client:local"),
        ("ivy", "hootifactory/e2e-ivy-client:local"),
    ];
    static OVERRIDES: Lazy<Mutex<HashMap<String, &'static str>>> =
        Lazy::new(|| Mutex::new(HashMap::new()));
    let mut overrides = OVERRIDES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(cached) = overrides.get(key) {
        return cached;
    }
    let env_key = format!("E2E_{}_IMAGE", key.to_ascii_uppercase());
    if let Ok(image) = std::env::var(&env_key) {
        // Leak is bounded: one entry per distinct key per process.
        let leaked: &'static str = Box::leak(image.into_boxed_str());
        overrides.insert(key.to_string(), leaked);
        return leaked;
    }
    match TABLE.iter().find(|(k, _)| *k == key).map(|(_, v)| *v) {
        Some(image) => image,
        None => panic!(
            "cli_image: unknown key {key:?}; available: {}",
            TABLE.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", ")
        ),
    }
}

/// Resolve a lazily-built client image, building it from
/// `tests/e2e/fixtures/<key>-client.Dockerfile` on first use if it is not
/// already present locally (port of TS `builtClientImage`). Subsequent calls
/// (and runs with the image cached, or with an `E2E_<KEY>_IMAGE` override
/// pinning a prebuilt image) are no-ops.
pub fn built_client_image(key: &'static str) -> String {
    let image = cli_image(key);
    static READY: Lazy<Mutex<HashSet<String>>> = Lazy::new(|| Mutex::new(HashSet::new()));
    let already = READY.lock().unwrap_or_else(|p| p.into_inner()).contains(image);
    if already || std::env::var(format!("E2E_{}_IMAGE", key.to_ascii_uppercase())).is_ok() {
        return image.to_string();
    }
    ensure_docker_available();
    let inspect = Command::new(container_runtime())
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match inspect {
        Ok(status) if status.success() => {}
        _ => {
            let dockerfile = workspace_root()
                .join("tests/e2e/fixtures")
                .join(format!("{key}-client.Dockerfile"));
            if !dockerfile.exists() {
                panic!(
                    "missing fixtures Dockerfile for built client image: {}",
                    dockerfile.display()
                );
            }
            let context = dockerfile.parent().unwrap_or_else(|| Path::new("."));
            let out = Command::new(container_runtime())
                .args(["build", "--pull", "-f"])
                .arg(&dockerfile)
                .arg("-t")
                .arg(image)
                .arg(context)
                .output()
                .unwrap_or_else(|e| panic!("docker build spawn failed for {image}: {e}"));
            if !out.status.success() {
                panic!(
                    "failed to build {image}:\n{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
    READY.lock().unwrap_or_else(|p| p.into_inner()).insert(image.to_string());
    image.to_string()
}

/// Fail fast with a clear message when no Docker daemon is reachable.
pub fn ensure_docker_available() {
    match Command::new(container_runtime())
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => {}
        _ => panic!("a Docker-compatible runtime is required for real-client e2e tests"),
    }
}

fn container_runtime() -> String {
    std::env::var("E2E_CONTAINER_RUNTIME").unwrap_or_else(|_| "docker".to_owned())
}

fn using_podman() -> bool {
    Path::new(&container_runtime()).file_name().and_then(|name| name.to_str()) == Some("podman")
}

/// Docker-compatible engine socket used by nested CLI tests. Docker keeps the
/// conventional path; rootless Podman exposes its API below the user runtime
/// directory. `E2E_DOCKER_SOCKET` overrides either discovery path.
pub fn docker_socket_path() -> String {
    if let Ok(path) = std::env::var("E2E_DOCKER_SOCKET")
        && !path.trim().is_empty()
    {
        return path;
    }
    if using_podman()
        && let Ok(output) = Command::new(container_runtime())
            .args(["info", "--format", "{{.Host.RemoteSocket.Path}}"])
            .output()
        && output.status.success()
    {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            return path;
        }
    }
    "/var/run/docker.sock".into()
}

/// Rewrite a loopback base URL so containers can reach host services
/// (identity on linux thanks to `--network host`).
pub fn docker_reachable_url(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if cfg!(target_os = "linux") {
        return trimmed.to_string();
    }
    let (scheme, rest) = trimmed.split_once("://").unwrap_or(("http", trimmed));
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (format!("{u}@"), h),
        None => (String::new(), authority),
    };
    let rewritten = if let Some(end) = hostport.strip_prefix('[').and_then(|_| hostport.find(']')) {
        let host = &hostport[1..end];
        let suffix = &hostport[end..]; // includes the closing bracket
        if host == "::1" || host == "localhost" {
            format!("[host.docker.internal]{suffix}")
        } else {
            hostport.to_string()
        }
    } else {
        match hostport.split_once(':') {
            Some((h, p)) if h == "127.0.0.1" || h == "localhost" => {
                format!("host.docker.internal:{p}")
            }
            Some(_) => hostport.to_string(),
            None if hostport == "127.0.0.1" || hostport == "localhost" => {
                "host.docker.internal".to_string()
            }
            None => hostport.to_string(),
        }
    };
    format!("{scheme}://{userinfo}{rewritten}{path}")
}

// ---------------------------------------------------------------------------
// docker_run
// ---------------------------------------------------------------------------

/// Options for [`docker_run`], mirroring TS `DockerRunOptions`.
///
/// Passing the env pair `("DOCKER_HOST", "unix:///var/run/docker.sock")`
/// triggers the docker-socket mount (`--group-add` socket gid) used by the
/// Docker CLI specs, standing in for the TS `dockerSocket: true` flag.
#[derive(Debug, Clone)]
pub struct DockerRunOpts {
    /// Container workdir; also bind-mounted automatically unless it lives
    /// under the host temp dir. Defaults to the system temp dir.
    pub cwd: Option<String>,
    /// Extra bind mounts as `(source, target)` pairs.
    pub mounts: Vec<(String, String)>,
    /// Container env; `HOME` defaults to `cwd` and can be overridden here.
    pub env: Vec<(String, String)>,
    /// Override the image entrypoint.
    pub entrypoint: Option<String>,
    /// Stdin payload; implies `--interactive`.
    pub input: Option<String>,
    /// `"host"` runs as the invoking uid:gid; `None`/`"root"` keep defaults.
    pub user: Option<&'static str>,
    /// Hard wall-clock cap before SIGKILL (default 300s).
    pub timeout_secs: u64,
    /// Return captured stdout on failure instead of panicking (failure
    /// details are still eprinted to stderr).
    pub allow_fail: bool,
}

impl Default for DockerRunOpts {
    fn default() -> Self {
        Self {
            cwd: None,
            mounts: Vec::new(),
            env: Vec::new(),
            entrypoint: None,
            input: None,
            user: Some("host"),
            timeout_secs: 300,
            allow_fail: false,
        }
    }
}

/// Per-stream capture cap; stdout + stderr combined stay under 64 MiB
/// (TS `maxBuffer: 64 * 1024 * 1024` parity). Output beyond the cap is
/// discarded but still drained so the container never deadlocks.
const MAX_STREAM_CAPTURE: usize = 32 * 1024 * 1024;

fn docker_bind_args(
    cwd: &str,
    host_tmp: &str,
    mounts: &[(String, String)],
) -> Vec<(String, String)> {
    let mut binds = vec![(host_tmp.to_owned(), host_tmp.to_owned())];
    if cwd != host_tmp && !cwd.starts_with(&format!("{host_tmp}/")) {
        binds.push((cwd.to_owned(), cwd.to_owned()));
    }
    for (source, target) in mounts {
        if !binds.iter().any(|(existing, _)| existing == source) {
            binds.push((source.clone(), target.clone()));
        }
    }
    binds
}

fn append_bind_args(args: &mut Vec<String>, binds: &[(String, String)]) {
    for (source, target) in binds {
        args.push("--mount".into());
        args.push(format!("type=bind,source={source},target={target}"));
    }
}

fn append_socket_args(args: &mut Vec<String>, opts: &DockerRunOpts, binds: &[(String, String)]) {
    let Some(socket) = opts.env.iter().find_map(|(key, value)| {
        (key == "DOCKER_HOST").then(|| value.strip_prefix("unix://")).flatten()
    }) else {
        return;
    };
    assert!(Path::new(socket).exists(), "{socket} is required for Docker CLI e2e tests");
    if !binds.iter().any(|(source, _)| source == socket) {
        args.push("--mount".into());
        args.push(format!("type=bind,source={socket},target={socket}"));
    }
    args.push("--env".into());
    args.push(format!("DOCKER_HOST=unix://{socket}"));
    if opts.user == Some("host")
        && let Some(gid) = file_gid(socket)
    {
        args.push("--group-add".into());
        args.push(gid.to_string());
    }
}

fn append_user_args(args: &mut Vec<String>, opts: &DockerRunOpts) {
    if opts.user != Some("host") {
        return;
    }
    if using_podman() {
        args.push("--userns".into());
        args.push("keep-id".into());
    } else if let Some((uid, gid)) = host_uid_gid() {
        args.push("--user".into());
        args.push(format!("{uid}:{gid}"));
    }
}

fn append_environment_args(args: &mut Vec<String>, cwd: String, env: &[(String, String)]) {
    let mut merged = vec![("HOME".into(), cwd)];
    for (key, value) in env {
        match merged.iter_mut().find(|(existing, _)| existing == key) {
            Some(slot) => slot.1 = value.clone(),
            None => merged.push((key.clone(), value.clone())),
        }
    }
    for (key, value) in merged {
        args.push("--env".into());
        args.push(format!("{key}={value}"));
    }
}

fn wait_for_container(child: &mut Child, timeout_secs: u64) -> (std::process::ExitStatus, bool) {
    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (status, false),
            Ok(None) if started.elapsed() >= deadline => {
                let _ = child.kill();
                let status = child
                    .wait()
                    .unwrap_or_else(|e| panic!("docker_run: post-kill wait failed: {e}"));
                return (status, true);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!("docker_run: try_wait failed: {e}"),
        }
    }
}

/// Run `docker run --rm <image> <args…>` and return captured stdout.
///
/// Flags mirror `tests/e2e/docker-clients.ts#dockerRun`: `--pull missing`,
/// `--network host` on linux (else `--add-host=host.docker.internal:host-gateway`),
/// self bind-mounts for the temp dir + cwd + explicit mounts, `--workdir`,
/// `HOME=<cwd>` env default, host uid:gid for `user: "host"`, optional
/// docker-socket mount, `--entrypoint`, stdin payload. On non-zero exit the
/// call panics with the command plus both output streams (SIGKILL timeout
/// noted), unless `allow_fail` is set.
pub fn docker_run(image: &str, args: &[&str], opts: DockerRunOpts) -> String {
    let cwd =
        opts.cwd.clone().unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
    let host_tmp = std::env::temp_dir().to_string_lossy().into_owned();

    let mut dargs: Vec<String> =
        vec!["run".into(), "--rm".into(), "--pull".into(), "missing".into()];
    if opts.input.is_some() {
        dargs.push("--interactive".into());
    }
    if cfg!(target_os = "linux") {
        dargs.push("--network".into());
        dargs.push("host".into());
    } else {
        dargs.push("--add-host".into());
        dargs.push("host.docker.internal:host-gateway".into());
    }

    // Bind mounts: temp dir always, cwd unless it is inside the temp dir,
    // then every explicit mount (deduped by source path).
    let binds = docker_bind_args(&cwd, &host_tmp, &opts.mounts);
    append_bind_args(&mut dargs, &binds);
    append_socket_args(&mut dargs, &opts, &binds);
    append_user_args(&mut dargs, &opts);
    if let Some(entrypoint) = &opts.entrypoint {
        dargs.push("--entrypoint".into());
        dargs.push(entrypoint.clone());
    }
    dargs.push("--workdir".into());
    dargs.push(cwd.clone());

    // HOME defaults to the workdir; explicit opts.env entries win.
    append_environment_args(&mut dargs, cwd, &opts.env);

    dargs.push(image.to_string());
    dargs.extend(args.iter().map(|a| a.to_string()));

    let mut cmd = Command::new(container_runtime());
    cmd.args(&dargs).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(if opts.input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child =
        cmd.spawn().unwrap_or_else(|e| panic!("docker_run: failed to spawn docker: {e}"));

    if let Some(input) = opts.input.clone()
        && let Some(mut stdin) = child.stdin.take()
    {
        // Write off-thread: large payloads must not deadlock against a full
        // pipe buffer while the container has not started reading yet.
        std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
    }

    let stdout_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let stderr_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let so = pump(
        child.stdout.take().unwrap_or_else(|| panic!("docker_run: stdout pipe")),
        Arc::clone(&stdout_buf),
    );
    let se = pump(
        child.stderr.take().unwrap_or_else(|| panic!("docker_run: stderr pipe")),
        Arc::clone(&stderr_buf),
    );

    let (status, timed_out) = wait_for_container(&mut child, opts.timeout_secs);
    let _ = so.join();
    let _ = se.join();
    let stdout = take_buf(&stdout_buf);
    let stderr = take_buf(&stderr_buf);

    if status.success() {
        return String::from_utf8_lossy(&stdout).into_owned();
    }
    let note = if timed_out {
        format!(" (timed out after {}s)", opts.timeout_secs)
    } else {
        String::new()
    };
    let message = format!(
        "docker run {image} {} failed{note}:\n{}\n{}",
        args.join(" "),
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr),
    );
    if opts.allow_fail {
        eprintln!("[e2e] {message}");
        return format!("{}{}", String::from_utf8_lossy(&stdout), String::from_utf8_lossy(&stderr));
    }
    panic!("{message}");
}

/// Drain a pipe into `out`, discarding bytes beyond [`MAX_STREAM_CAPTURE`]
/// while keeping the pipe empty so the child never blocks on write.
fn pump<R: Read + Send + 'static>(
    mut rdr: R,
    out: Arc<Mutex<Vec<u8>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 65_536];
        loop {
            match rdr.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut dst = out.lock().unwrap_or_else(|p| p.into_inner());
                    let room = MAX_STREAM_CAPTURE.saturating_sub(dst.len());
                    let take = n.min(room);
                    dst.extend_from_slice(&chunk[..take]);
                }
            }
        }
    })
}

fn take_buf(sink: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    std::mem::take(&mut *sink.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Current user's `(uid, gid)` via the `id` utility, cached; `None` when
/// unresolvable (mirrors TS `hostUser()` returning null).
#[cfg(unix)]
fn host_uid_gid() -> Option<(u32, u32)> {
    static CACHE: OnceLock<Option<(u32, u32)>> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let uid = id_output("-u")?;
        let gid = id_output("-g")?;
        Some((uid, gid))
    })
}

#[cfg(not(unix))]
fn host_uid_gid() -> Option<(u32, u32)> {
    None
}

#[cfg(unix)]
fn id_output(flag: &str) -> Option<u32> {
    let out = Command::new("id").arg(flag).output().ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

#[cfg(unix)]
fn file_gid(path: &str) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|meta| meta.gid())
}

#[cfg(not(unix))]
fn file_gid(_path: &str) -> Option<u32> {
    None
}

// ---------------------------------------------------------------------------
// Stack lifecycle
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct StackInner {
    children: Mutex<Vec<Child>>,
}

/// Guard keeping the shared e2e stack alive; the spawned processes are killed
/// when the last guard in the process drops (tests may each hold one).
#[derive(Debug)]
pub struct StackGuard {
    inner: Arc<StackInner>,
}

static STACK: OnceLock<Arc<StackInner>> = OnceLock::new();

/// Boot the full e2e stack once per process: ensure the database exists,
/// run `hooti-migrate`, then spawn `hooti-api`, `hooti-scan-worker` and
/// `hooti-mail-worker` with playwright-parity env, and wait for
/// `/healthz` + `/worker/healthz`. Requires the binaries to be built
/// (`cargo build --workspace`).
pub fn stack() -> StackGuard {
    let inner = STACK.get_or_init(|| Arc::new(StackInner { children: Mutex::new(spawn_stack()) }));
    if let Ok(mut children) = inner.children.lock()
        && children.is_empty()
    {
        *children = spawn_stack();
    }
    StackGuard { inner: Arc::clone(inner) }
}

impl Drop for StackGuard {
    fn drop(&mut self) {
        // Only the final guard tears the stack down; sibling tests in the
        // same process may still hold clones. `stack()` restarts the process
        // set after this vector is cleared, so sequential tests work too.
        if Arc::strong_count(&self.inner) <= 2
            && let Ok(mut children) = self.inner.children.lock()
        {
            for child in children.iter_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            children.clear();
        }
    }
}

/// `E2E_DATABASE_URL` or the contract default.
fn database_url() -> String {
    std::env::var("E2E_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:test@127.0.0.1:5432/hooti_e2e".to_string())
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("e2e crate must live at <workspace>/crates/e2e"))
        .to_path_buf()
}

fn target_debug_dir() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                path.join("debug")
            } else {
                workspace_root().join(path).join("debug")
            }
        }
        None => workspace_root().join("target").join("debug"),
    }
}

fn resolve_binary(name: &str) -> PathBuf {
    let path = target_debug_dir().join(name);
    if !path.exists() {
        panic!(
            "e2e stack requires built binaries but {} is missing; run `cargo build --workspace` first",
            path.display()
        );
    }
    path
}

/// Create the e2e database via `psql` against the exact server the URL
/// targets, tolerating already-exists (TS `global-setup.ts` parity).
fn ensure_database(db_url: &str) {
    let parsed = parse_postgres_url(db_url);
    let mut cmd = Command::new("psql");
    cmd.arg("-h").arg(&parsed.host).arg("-p").arg(parsed.port).arg("-d").arg("postgres");
    if !parsed.user.is_empty() {
        cmd.arg("-U").arg(&parsed.user);
    }
    cmd.arg("-c").arg(format!("CREATE DATABASE \"{}\"", parsed.dbname));
    if !parsed.password.is_empty() {
        cmd.env("PGPASSWORD", &parsed.password);
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("already exist") {
                // already exists — fine
            } else {
                eprintln!("[e2e] psql CREATE DATABASE failed (continuing): {stderr}");
            }
        }
        Err(e) => {
            eprintln!("[e2e] failed to run psql (continuing): {e}");
        }
    }
}

struct ParsedPostgresUrl {
    host: String,
    port: String,
    user: String,
    password: String,
    dbname: String,
}

/// Minimal postgres URL parser sufficient for e2e connection strings
/// (`postgres://user:pass@host:port/dbname?params`).
fn parse_postgres_url(url: &str) -> ParsedPostgresUrl {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .unwrap_or_else(|| panic!("unsupported DATABASE_URL (expected postgres://…): {url}"));
    let (authority, path_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", authority),
    };
    let (user, password) = match userinfo.split_once(':') {
        Some((u, p)) => (pct_decode(u), pct_decode(p)),
        None => (pct_decode(userinfo), String::new()),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find(']').unwrap_or_else(|| panic!("malformed ipv6 host in {url}"));
        let port = stripped[end + 1..].strip_prefix(':').unwrap_or("5432").to_string();
        (stripped[..end].to_string(), port)
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (hostport.to_string(), "5432".to_string()),
        }
    };
    let dbname = path_query.split('?').next().unwrap_or("").trim_start_matches('/').to_string();
    ParsedPostgresUrl {
        host,
        port,
        user,
        password,
        dbname: if dbname.is_empty() { "postgres".to_string() } else { pct_decode(&dbname) },
    }
}

fn pct_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Env shared by every spawned binary; explicit values override the
/// inherited process environ (playwright webServer env parity).
fn base_env() -> Vec<(String, String)> {
    let log_level = std::env::var("E2E_LOG_LEVEL").unwrap_or_else(|_| "error".into());
    vec![
        ("DATABASE_URL".to_string(), database_url()),
        ("LOG_LEVEL".to_string(), log_level),
        ("NODE_ENV".to_string(), "test".to_string()),
        ("SCANNER_ENABLED".to_string(), "true".to_string()),
        ("SCANNERS".to_string(), "heuristic-malware,heuristic-deps".to_string()),
        ("SCANNER_CLI_RUNTIME".to_string(), "disabled".to_string()),
    ]
}

fn spawn_child(binary: &Path, env: &[(String, String)]) -> Child {
    Command::new(binary)
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .spawn()
        .unwrap_or_else(|e| panic!("e2e stack: failed to spawn {}: {e}", binary.display()))
}

fn spawn_stack() -> Vec<Child> {
    let db_url = database_url();
    ensure_database(&db_url);

    // Migration runs to completion BEFORE any server starts (global-setup parity).
    let migrate = Command::new(resolve_binary("hooti-migrate"))
        .envs(base_env().iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .output()
        .unwrap_or_else(|e| panic!("e2e stack: failed to run hooti-migrate: {e}"));
    if !migrate.status.success() {
        panic!(
            "e2e stack: hooti-migrate failed:\n{}\n{}",
            String::from_utf8_lossy(&migrate.stdout),
            String::from_utf8_lossy(&migrate.stderr)
        );
    }

    // MinIO defaults per the frozen harness contract.
    let s3_env: Vec<(String, String)> = [
        ("S3_ENDPOINT", "http://127.0.0.1:9000"),
        ("S3_REGION", "us-east-1"),
        ("S3_BUCKET", "hooti"),
        ("S3_ACCESS_KEY_ID", "hooti"),
        ("S3_SECRET_ACCESS_KEY", "hootipass"),
        ("S3_FORCE_PATH_STYLE", "true"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();

    let base = api_base();
    let mut api_env = base_env();
    api_env.extend([
        ("API_PORT".to_string(), api_port().to_string()),
        ("API_HOST".to_string(), "127.0.0.1".to_string()),
        ("APP_PUBLIC_URL".to_string(), base.clone()),
        ("REGISTRY_PUBLIC_URL".to_string(), base.clone()),
        ("API_TRUSTED_ORIGINS".to_string(), base.clone()),
        ("REGISTRY_ALLOW_PRIVATE_UPSTREAMS".to_string(), "true".to_string()),
        ("AUTH_OIDC_ENABLED".to_string(), "false".to_string()),
        ("EMAIL_ENABLED".to_string(), "false".to_string()),
    ]);
    api_env.extend(s3_env.clone());

    let mut worker_env = base_env();
    worker_env.push(("WORKER_PORT".to_string(), worker_port().to_string()));
    worker_env.extend(s3_env);

    // No WORKER_PORT for the mail worker: its optional readiness server would
    // collide with the scan worker's port; EMAIL_ENABLED=false keeps it idle.
    let mut mail_env = base_env();
    mail_env.push(("EMAIL_ENABLED".to_string(), "false".to_string()));

    let mut children = vec![
        spawn_child(&resolve_binary("hooti-api"), &api_env),
        spawn_child(&resolve_binary("hooti-scan-worker"), &worker_env),
        spawn_child(&resolve_binary("hooti-mail-worker"), &mail_env),
    ];
    wait_healthy(&format!("{base}/healthz"), "api", &mut children);
    wait_healthy(
        &format!("http://127.0.0.1:{}/worker/healthz", worker_port()),
        "scan-worker",
        &mut children,
    );
    children
}

/// Poll a health endpoint until it succeeds (bounded), aborting early when
/// every stack child has already exited. Child stdout/stderr stay inherited
/// so failures are visible in the test log.
fn wait_healthy(url: &str, label: &str, children: &mut [Child]) {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap_or_else(|e| panic!("e2e stack: failed to build health client: {e}"));
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(resp) = client.get(url).send()
            && resp.status().is_success()
        {
            return;
        }
        if children.iter_mut().all(|c| matches!(c.try_wait(), Ok(Some(_)))) {
            panic!(
                "e2e stack: all {label} stack children exited before becoming healthy (see test log output)"
            );
        }
        if Instant::now() > deadline {
            panic!("e2e stack: {label} never became healthy at {url}");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

/// Authenticated test-owner context (register + login + owned org).
#[derive(Debug)]
pub struct Owner {
    pub client: reqwest::blocking::Client,
    pub base: String,
    pub username: String,
    pub password: String,
    pub org_id: String,
    pub org_slug: String,
}

fn http_client(cookie_store: bool) -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .cookie_store(cookie_store)
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap_or_else(|e| panic!("e2e: failed to build HTTP client: {e}"))
}

fn post_json(
    client: &reqwest::blocking::Client,
    url: &str,
    body: &serde_json::Value,
) -> reqwest::blocking::Response {
    client.post(url).json(body).send().unwrap_or_else(|e| panic!("e2e: POST {url} failed: {e}"))
}

fn json_of(response: reqwest::blocking::Response, what: &str) -> serde_json::Value {
    response.json().unwrap_or_else(|e| panic!("e2e: {what} returned non-JSON body: {e}"))
}

/// Register a fresh user (session cookie via register, then an explicit
/// login) and create an org they own. Port of TS `setupOwner`.
pub fn setup_owner(st: &StackGuard) -> Owner {
    let _ = st; // keeps the stack alive for the caller's test lifetime
    let base = api_base();
    let client = http_client(true);
    let username = uniq("owner");
    let password = "password1234";

    let register = post_json(
        &client,
        &format!("{base}/api/auth/register"),
        &serde_json::json!({
            "username": username,
            "email": format!("{username}@e2e.test"),
            "password": password,
        }),
    );
    if register.status() != 201 {
        panic!("register failed: {} {}", register.status(), register.text().unwrap_or_default());
    }

    let slug = uniq("org");
    let org_res = post_json(
        &client,
        &format!("{base}/api/v1/orgs"),
        &serde_json::json!({ "slug": slug, "displayName": format!("Org {slug}") }),
    );
    if org_res.status() != 201 {
        panic!("createOrg failed: {} {}", org_res.status(), org_res.text().unwrap_or_default());
    }
    let org = json_of(org_res, "createOrg");
    let org_id = org["data"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("createOrg response missing data.id: {org}"))
        .to_string();

    login_into(&client, &base, &username, password);

    Owner { client, base, username, password: password.to_string(), org_id, org_slug: slug }
}

fn login_into(client: &reqwest::blocking::Client, base: &str, user: &str, pass: &str) {
    let login = post_json(
        client,
        &format!("{base}/api/auth/login"),
        &serde_json::json!({ "username": user, "password": pass }),
    );
    if !login.status().is_success() {
        panic!("login failed: {} {}", login.status(), login.text().unwrap_or_default());
    }
}

/// A fresh, cookie-authenticated client for an existing user.
pub fn login(base: &str, user: &str, pass: &str) -> reqwest::blocking::Client {
    let client = http_client(true);
    login_into(&client, base, user, pass);
    client
}

/// POST and require 201, returning the parsed `data` envelope member
/// (TS `createRepoReturning` parity). For negative-status assertions use
/// `owner.client` directly.
fn expect_created_data(response: reqwest::blocking::Response, what: &str) -> serde_json::Value {
    if response.status() != 201 {
        panic!("{} failed: {} {}", what, response.status(), response.text().unwrap_or_default());
    }
    let body = json_of(response, what);
    match body.get("data") {
        Some(data) => data.clone(),
        None => body,
    }
}

/// Create a repository; returns the persisted row (`id`, `mountPath`, …).
/// Body shape: `{ name, moduleId, kind?, visibility?, description? }`.
pub fn create_repo(o: &Owner, body: serde_json::Value) -> serde_json::Value {
    let url = format!("{}/api/v1/orgs/{}/repositories", o.base, o.org_id);
    expect_created_data(post_json(&o.client, &url, &body), "createRepo")
}

/// Default token grants injected when the caller's body omits `grants`
/// (TS `createToken` parity).
const DEFAULT_TOKEN_GRANTS_JSON: &str = r#"[
    {"permission": "repository.write", "repository": "*"},
    {"permission": "repository.delete", "repository": "*"},
    {"permission": "policy.write", "policy": "*"},
    {"permission": "token.read", "tokenTarget": "self"},
    {"permission": "token.rotate", "tokenTarget": "self"}
]"#;

/// Create an API token; the returned `data` object carries the one-time
/// `secret`. Body shape: `{ name, … , grants? }` (grants defaulted).
pub fn create_token(o: &Owner, body: serde_json::Value) -> serde_json::Value {
    let mut body = body;
    if let Some(obj) = body.as_object_mut() {
        obj.entry("grants".to_string()).or_insert_with(|| {
            serde_json::from_str(DEFAULT_TOKEN_GRANTS_JSON)
                .unwrap_or_else(|e| panic!("static default token grants are invalid JSON: {e}"))
        });
    }
    let url = format!("{}/api/v1/orgs/{}/tokens", o.base, o.org_id);
    expect_created_data(post_json(&o.client, &url, &body), "createToken")
}

// ---------------------------------------------------------------------------
// Direct database grants
// ---------------------------------------------------------------------------

/// Insert a memberships row plus one `permission_grants` row per grant,
/// mirroring TS `grantUserPermissions` (bun -e channel) but talking to
/// Postgres directly via sqlx.
///
/// Grant objects use the TS camelCase keys: `permission` (required),
/// `repository?`, `package?`, `artifact?`, `policy?`, `tokenTarget?`,
/// `tokenId?`; `source` is recorded as `'local'`.
pub fn grant_user_permissions(
    db_url: &str,
    user_email: &str,
    org_id: &str,
    grants: &[serde_json::Value],
) {
    let org_uuid = uuid::Uuid::parse_str(org_id)
        .unwrap_or_else(|e| panic!("grant_user_permissions: org_id is not a uuid: {e}"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("grant_user_permissions: tokio runtime failed: {e}"));
    runtime.block_on(async move {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect(db_url)
            .await
            .unwrap_or_else(|e| panic!("grant_user_permissions: db connect failed: {e}"));
        let user_uuid: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(user_email)
            .fetch_optional(&pool)
            .await
            .unwrap_or_else(|e| panic!("grant_user_permissions: user lookup failed: {e}"))
            .unwrap_or_else(|| panic!("grant_user_permissions: no user with email {user_email}"));
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(org_uuid)
        .bind(user_uuid)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("grant_user_permissions: membership insert failed: {e}"));
        for grant in grants {
            let permission = grant["permission"].as_str().unwrap_or_else(|| {
                panic!("grant_user_permissions: grant missing `permission`: {grant}")
            });
            let repository = grant["repository"].as_str();
            let package = grant["package"].as_str();
            let artifact = grant["artifact"].as_str();
            let policy = grant["policy"].as_str();
            let token_target = grant["tokenTarget"].as_str();
            let target_token_id: Option<uuid::Uuid> = grant["tokenId"].as_str().map(|raw| {
                uuid::Uuid::parse_str(raw).unwrap_or_else(|e| {
                    panic!("grant_user_permissions: tokenId is not a uuid: {e}")
                })
            });
            sqlx::query(
                "INSERT INTO permission_grants \
                 (org_id, user_id, permission, repository_pattern, package_pattern, \
                  artifact_pattern, policy, token_target, target_token_id, source) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'local') \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_uuid)
            .bind(user_uuid)
            .bind(permission)
            .bind(repository)
            .bind(package)
            .bind(artifact)
            .bind(policy)
            .bind(token_target)
            .bind(target_token_id)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("grant_user_permissions: grant insert failed: {e}"));
        }
        pool.close().await;
    });
}
