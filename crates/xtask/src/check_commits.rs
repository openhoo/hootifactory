//! Conventional Commits gate.
//!
//! Faithful Rust port of `scripts/check-commits.ts`. Validates that commit
//! headers follow the Conventional Commits spec
//! (<https://www.conventionalcommits.org>), checking two things so the rule
//! holds however a PR is merged:
//!   1. every non-merge commit introduced by the PR, and
//!   2. the PR title — which becomes the commit subject on a squash merge.
//!
//! Inputs (all optional; sensible local fallbacks):
//!   `BASE_SHA` / `HEAD_SHA`      commit range to validate (set by CI from the PR)
//!   `PR_TITLE`                   PR title to validate (passed via env, never via shell)
//!   `--from <ref>` `--to <ref>`  explicit range override
//!   `--message "<text>"`         validate a single header and exit
//!   `--no-commits` / `--no-title`  skip one of the two checks
//!
//! With no range available it falls back to origin/\<default\>..HEAD, then to the
//! single HEAD commit. Merge, revert and autosquash commits are ignored to match
//! commitlint's default behaviour.
//!
//! Unlike the TS script (which pinned `cwd` to the repo root relative to the
//! script file), git commands run in the current working directory — invoke
//! `xtask check-commits` from the repository root.

use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;

use regex::Regex;

/// Commit types accepted by the gate. Order matters: it is echoed verbatim in
/// help output, error messages and the GitHub step summary.
pub const ALLOWED_TYPES: [&str; 11] =
    ["feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert"];

pub const HEADER_MAX_LENGTH: usize = 100;

const HEADER_PATTERN: &str =
    r"^(?P<type>[a-z]+)(?:\((?P<scope>[^()\r\n]+)\))?(?P<breaking>!)?: (?P<subject>.+)$";

/// Commits that aren't authored by a human and shouldn't be linted — mirrors
/// commitlint's defaultIgnores so generated merge/revert/fixup subjects pass.
const IGNORE_PATTERNS: [&str; 9] = [
    r"^Merge branch ",
    r"^Merge pull request ",
    r"^Merge remote-tracking branch ",
    r"^Merge tag ",
    r"^Merge .+ into ",
    r"^Automatic merge",
    r"^Auto-merged .+ into ",
    r"^(R|r)evert ",
    r"^(amend|fixup|squash)!",
];

#[derive(Debug)]
struct Failure {
    source: String,
    header: String,
    reasons: Vec<String>,
}

/// Compiled regex state threaded through the checks.
#[derive(Debug)]
struct Linter {
    header_re: Regex,
    ignores: Vec<Regex>,
}

impl Linter {
    fn new() -> Result<Self, regex::Error> {
        let header_re = Regex::new(HEADER_PATTERN)?;
        let mut ignores = Vec::with_capacity(IGNORE_PATTERNS.len());
        for pattern in IGNORE_PATTERNS {
            ignores.push(Regex::new(pattern)?);
        }
        Ok(Self { header_re, ignores })
    }

    fn is_ignored(&self, header: &str) -> bool {
        self.ignores.iter().any(|pattern| pattern.is_match(header))
    }

    /// Validates one header and returns every reason it is invalid.
    fn validate_header(&self, raw_header: &str) -> Vec<String> {
        let header = raw_header.trim();
        if header.is_empty() {
            return vec!["header is empty".to_string()];
        }
        let mut reasons = Vec::new();

        // JS `.length` counts UTF-16 code units; mirror that so the reported
        // number matches the TS gate exactly even on non-ASCII headers.
        let len_utf16: usize = header.chars().map(char::len_utf16).sum();
        if len_utf16 > HEADER_MAX_LENGTH {
            reasons.push(format!("header is {len_utf16} chars (max {HEADER_MAX_LENGTH})"));
        }

        let Some(captures) = self.header_re.captures(header) else {
            reasons.push(
                "does not match \"<type>[optional scope][!]: <subject>\" \
                 (e.g. \"feat(registry): add npm support\")"
                    .to_string(),
            );
            return reasons;
        };

        let commit_type = captures.name("type").map(|m| m.as_str()).unwrap_or("");
        let subject = captures.name("subject").map(|m| m.as_str()).unwrap_or("");
        if !ALLOWED_TYPES.contains(&commit_type) {
            reasons.push(format!(
                "type \"{commit_type}\" is not one of: {}",
                ALLOWED_TYPES.join(", ")
            ));
        }
        if subject.trim().is_empty() {
            reasons.push("subject is empty".to_string());
        }
        if subject.trim_end().ends_with('.') {
            reasons.push("subject must not end with a period".to_string());
        }

        reasons
    }

    /// Validates one header unless it's an auto-generated message we ignore
    /// (merge, revert, fixup/squash). Returns whether the header was actually
    /// validated, so every entry point — commit range, PR title, and the
    /// `--message` hook — treats ignored messages identically.
    fn collect(&self, source: &str, header: &str, sink: &mut Vec<Failure>) -> bool {
        if self.is_ignored(header) {
            return false;
        }
        let reasons = self.validate_header(header);
        if !reasons.is_empty() {
            sink.push(Failure { source: source.to_string(), header: header.to_string(), reasons });
        }
        true
    }
}

/// Entry point for `xtask check-commits [args]`; returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    let mut failures: Vec<Failure> = Vec::new();
    let mut checked: usize = 0;

    let linter = match Linter::new() {
        Ok(linter) => linter,
        Err(err) => {
            eprintln!("check-commits: failed to compile internal pattern: {err}");
            return 1;
        }
    };

    let outcome = if let Some(message) = get_arg_value(args, "--message") {
        if linter.collect("--message", &message, &mut failures) {
            checked += 1;
        }
        Ok(())
    } else {
        let mut outcome = Ok(());
        if !has_flag(args, "--no-commits") {
            outcome = check_commit_range(&linter, args, &mut failures, &mut checked);
        }
        if outcome.is_ok() && !has_flag(args, "--no-title") {
            checked += check_pr_title(&linter, &mut failures);
        }
        outcome
    };

    if let Err(message) = outcome {
        eprintln!("{message}");
        return 1;
    }

    report(&failures, checked);
    if let Err(err) = write_step_summary(failures.is_empty(), &failures, checked) {
        eprintln!("check-commits: failed to append GitHub step summary: {err}");
        return 1;
    }

    if failures.is_empty() { 0 } else { 1 }
}

fn check_commit_range(
    linter: &Linter,
    args: &[String],
    failures: &mut Vec<Failure>,
    checked: &mut usize,
) -> Result<(), String> {
    let Some(range) = resolve_range(args) else {
        println!("• No commit range resolved; skipping per-commit validation.");
        return Ok(());
    };

    // try_git (not git) so an unresolvable range — e.g. a base SHA missing from
    // a shallow/force-pushed checkout — reports cleanly instead of failing hard.
    let Some(rev_list) = try_git(&["rev-list", "--no-merges", "--reverse", &range]) else {
        eprintln!("• Could not resolve commit range {range}; skipping per-commit validation.");
        return Ok(());
    };

    let shas: Vec<&str> =
        rev_list.split('\n').map(str::trim).filter(|sha| !sha.is_empty()).collect();
    if shas.is_empty() {
        println!("• No non-merge commits in {range}.");
        return Ok(());
    }

    println!("• Validating {} commit(s) in {range}", shas.len());
    for sha in shas {
        let message = git(&["log", "-1", "--format=%B", sha])?;
        // Hex SHAs are ASCII, so a byte-slice at 8 is always a char boundary;
        // fall back to the full SHA purely to avoid unchecked slicing.
        let short_sha = sha.get(..8).unwrap_or(sha);
        if linter.collect(short_sha, first_line(&message), failures) {
            *checked += 1;
        }
    }
    Ok(())
}

fn check_pr_title(linter: &Linter, failures: &mut Vec<Failure>) -> usize {
    let Some(title) = std::env::var("PR_TITLE")
        .ok()
        .map(|title| title.trim().to_string())
        .filter(|title| !title.is_empty())
    else {
        return 0;
    };
    println!("• Validating PR title (squash-merge subject)");
    usize::from(linter.collect("PR title", &title, failures))
}

fn resolve_range(args: &[String]) -> Option<String> {
    let from = match get_arg_value(args, "--from") {
        Some(value) => Some(value),
        None => env_trimmed("BASE_SHA"),
    };
    // An explicitly-empty HEAD_SHA falls back to HEAD rather than producing an
    // empty ref (`|| "HEAD"` semantics, not nullish coalescing).
    let to = get_arg_value(args, "--to")
        .or_else(|| std::env::var("HEAD_SHA").ok())
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let to = if to.is_empty() { "HEAD" } else { &to };

    if let Some(from) = from.filter(|from| !from.is_empty()) {
        return Some(format!("{from}..{to}"));
    }

    // Local fallback: diff against the default branch if we can find it.
    if let Some(base) = default_branch_ref() {
        let merge_base = try_git(&["merge-base", &base, to]).map(|s| s.trim().to_string());
        let head_sha = try_git(&["rev-parse", to]).map(|s| s.trim().to_string());
        // Skip when the merge-base is HEAD itself (e.g. sitting on the default
        // branch): that's an empty range. Fall through to the single tip commit.
        if let Some(merge_base) = merge_base.filter(|base| !base.is_empty())
            && Some(&merge_base) != head_sha.as_ref()
        {
            return Some(format!("{merge_base}..{to}"));
        }
    }

    // Last resort: validate just the tip commit. A root commit has no parent,
    // so `<head>~1` is unresolvable — validate the commit itself instead.
    let head = try_git(&["rev-parse", to])
        .map(|s| s.trim().to_string())
        .filter(|head| !head.is_empty())?;
    let has_parent = try_git(&["rev-parse", "--verify", "--quiet", &format!("{head}^")]).is_some();
    Some(if has_parent { format!("{head}~1..{head}") } else { head })
}

fn default_branch_ref() -> Option<String> {
    // Only remote-tracking refs: a bare local `main` while checked out on
    // `main` produces an empty range. Without a remote we fall through to the
    // tip commit.
    let mut candidates: Vec<String> = Vec::new();
    if let Some(env_base) = env_trimmed("GITHUB_BASE_REF").filter(|base| !base.is_empty()) {
        candidates.push(format!("origin/{env_base}"));
    }
    candidates.push("origin/main".to_string());
    candidates.push("origin/master".to_string());

    candidates
        .into_iter()
        .find(|reference| try_git(&["rev-parse", "--verify", "--quiet", reference]).is_some())
}

fn report(failures: &[Failure], checked: usize) {
    if failures.is_empty() {
        println!("\n✔ Conventional Commits: {checked} header(s) checked, all valid.");
        return;
    }

    eprintln!("\n✖ Conventional Commits: {} of {checked} header(s) invalid.\n", failures.len());
    for failure in failures {
        eprintln!("  {}: {}", failure.source, failure.header);
        for reason in &failure.reasons {
            eprintln!("    └─ {reason}");
        }
    }
    eprintln!(
        "\nExpected: <type>[optional scope][!]: <subject>\nTypes:    {}",
        ALLOWED_TYPES.join(", ")
    );
}

fn write_step_summary(passed: bool, failures: &[Failure], checked: usize) -> std::io::Result<()> {
    let Ok(summary_path) = std::env::var("GITHUB_STEP_SUMMARY") else {
        return Ok(());
    };
    if summary_path.is_empty() {
        return Ok(());
    }

    let mut lines = vec![
        format!("## {} Conventional Commits", if passed { "✅" } else { "❌" }),
        String::new(),
    ];
    if passed {
        lines.push(format!("All {checked} commit/title header(s) follow Conventional Commits."));
    } else {
        lines.push(format!("{} of {checked} header(s) are invalid:", failures.len()));
        lines.push(String::new());
        lines.push("| Source | Header | Problem |".to_string());
        lines.push("| --- | --- | --- |".to_string());
        for failure in failures {
            lines.push(format!(
                "| `{}` | {} | {} |",
                failure.source,
                md_cell(&failure.header),
                md_cell(&failure.reasons.join("; "))
            ));
        }
        lines.push(String::new());
        lines.push(format!(
            "Expected `<type>[optional scope][!]: <subject>` — types: {}.",
            ALLOWED_TYPES.join(", ")
        ));
    }

    let mut file = OpenOptions::new().create(true).append(true).open(&summary_path)?;
    file.write_all(lines.join("\n").as_bytes())?;
    file.write_all(b"\n")
}

// --- helpers -------------------------------------------------------------

fn first_line(message: &str) -> &str {
    message.split('\n').next().unwrap_or("")
}

/// Escape a value for a GitHub-Flavored-Markdown table cell. Backslash first
/// (so the escapes we add aren't themselves re-escaped), then the pipe column
/// separator.
fn md_cell(value: &str) -> String {
    value.replace('\\', "\\\\").replace('|', "\\|")
}

fn env_trimmed(key: &str) -> Option<String> {
    std::env::var(key).ok().map(|value| value.trim().to_string())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

/// Resolves `--name=value` anywhere first, then `--name value`, matching the
/// TS helper's scan order (including its quirk that the `=` form wins even if
/// a positional pair appears earlier).
fn get_arg_value(args: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    if let Some(equated) = args.iter().find(|arg| arg.starts_with(&prefix)) {
        return Some(equated[prefix.len()..].to_string());
    }
    let index = args.iter().position(|arg| arg == name)?;
    args.get(index + 1).cloned()
}

fn git(git_args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(git_args)
        .output()
        .map_err(|err| format!("git {} failed: {err}", git_args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!(
                "exit {}",
                output
                    .status
                    .code()
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            )
        } else {
            stderr
        };
        return Err(format!("git {} failed: {detail}", git_args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn try_git(git_args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(git_args).output().ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn linter() -> Linter {
        Linter::new().expect("internal patterns compile")
    }

    fn reasons(header: &str) -> Vec<String> {
        linter().validate_header(header)
    }

    #[test]
    fn accepts_every_allowed_type() {
        for commit_type in ALLOWED_TYPES {
            assert!(
                reasons(&format!("{commit_type}: do the thing")).is_empty(),
                "{commit_type}: should be accepted"
            );
        }
    }

    #[test]
    fn accepts_scope_and_breaking_variants() {
        for header in [
            "feat(registry): add npm support",
            "feat!: drop v1 protocol",
            "fix(api)!: handle malformed digests",
            "chore(release): 1.2.3",
            "feat(scope-with.dots): ok",
            "feat: trailing spaces are trimmed   ",
        ] {
            assert!(reasons(header).is_empty(), "{header}: should be accepted");
        }
    }

    #[test]
    fn rejects_empty_header() {
        assert_eq!(reasons(""), vec!["header is empty"]);
        assert_eq!(reasons("   "), vec!["header is empty"]);
    }

    #[test]
    fn rejects_headers_not_matching_the_pattern() {
        let expected = "does not match \"<type>[optional scope][!]: <subject>\" \
                        (e.g. \"feat(registry): add npm support\")";
        for header in [
            "Feat: uppercase type",
            "feat:no space after colon",
            "feat",
            "feat(scope with ) paren): x",
            "feat((nested): x",
            ": no type",
            "feat: multi\nline subject",
        ] {
            assert_eq!(reasons(header), vec![expected], "{header}");
        }
    }

    #[test]
    fn rejects_unknown_type_with_listing_message() {
        assert_eq!(
            reasons("wip: halfway there"),
            vec![
                "type \"wip\" is not one of: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert"
            ]
        );
        // `feature:` DOES match the header pattern (type is [a-z]+), so it
        // reaches the allow-list check rather than the format check.
        assert_eq!(
            reasons("feature: too broad"),
            vec![
                "type \"feature\" is not one of: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert"
            ]
        );
    }
    #[test]
    fn rejects_headers_over_the_length_limit() {
        let subject_95 = "a".repeat(95);
        assert_eq!(reasons(&format!("feat: {subject_95}")), vec!["header is 101 chars (max 100)"]);
        // Exactly at the limit passes.
        assert!(reasons(&format!("feat: {}", "a".repeat(94))).is_empty());
    }

    #[test]
    fn rejects_trailing_period_in_subject() {
        assert_eq!(reasons("feat: added."), vec!["subject must not end with a period"]);
        // A period not at the end is fine.
        assert!(reasons("feat: v1.2 release").is_empty());
    }

    #[test]
    fn accumulates_reasons_in_ts_order() {
        // Length first, then type, then subject rules — mirroring validateHeader.
        let long_bad = format!("wip: {}", "a".repeat(96));
        assert_eq!(
            reasons(&long_bad),
            vec![
                "header is 101 chars (max 100)",
                "type \"wip\" is not one of: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert"
            ]
        );
        assert_eq!(
            reasons("wip: ends with period."),
            vec![
                "type \"wip\" is not one of: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert",
                "subject must not end with a period"
            ]
        );
    }

    #[test]
    fn length_counts_utf16_code_units_like_javascript() {
        let emoji = "\u{1F680}"; // astral char = 2 UTF-16 units, 1 char
        let header = format!("feat: {emoji}{}", "a".repeat(97));
        // 6 + 1 + 97 = 104 chars but 105 UTF-16 code units — JS `.length`
        // reports 105, so the Rust port must too.
        assert_eq!(header.chars().count(), 104);
        assert_eq!(reasons(&header), vec!["header is 105 chars (max 100)"]);
    }

    #[test]
    fn ignore_patterns_match_generated_subjects() {
        let linter = linter();
        for header in [
            "Merge branch 'feat/x' into main",
            "Merge pull request #12 from org/repo",
            "Merge remote-tracking branch 'origin/main'",
            "Merge tag v1.2.3",
            "Merge something into somewhere",
            "Automatic merge from ci",
            "Auto-merged branch 'x' into 'main'",
            "Revert \"feat: add thing\"",
            "revert feat: undo it lowercase",
            "amend! feat: adjust",
            "fixup! feat: adjust",
            "squash! feat: adjust",
        ] {
            assert!(linter.is_ignored(header), "{header}: should be ignored");
        }
        for header in ["Merged branch manually", "features: x", "feat: real work"] {
            assert!(!linter.is_ignored(header), "{header}: should be validated");
        }
    }

    #[test]
    fn collect_skips_ignored_and_reports_failures() {
        let linter = linter();
        let mut sink = Vec::new();
        assert!(!linter.collect("sha1", "Merge branch x", &mut sink));
        assert!(linter.collect("sha2", "bad header", &mut sink));
        assert!(linter.collect("sha3", "feat: fine", &mut sink));
        assert_eq!(sink.len(), 1);
        assert_eq!(sink[0].source, "sha2");
        assert_eq!(sink[0].header, "bad header");
        assert_eq!(sink[0].reasons.len(), 1);
    }

    #[test]
    fn md_cell_escapes_backslash_before_pipe() {
        assert_eq!(md_cell("a|b"), "a\\|b");
        assert_eq!(md_cell("a\\b"), "a\\\\b");
        // Backslash escaping happens first, so its own escapes are never
        // re-escaped by the pipe pass and vice versa.
        assert_eq!(md_cell("a|\\b"), "a\\|\\\\b");
    }

    #[test]
    fn first_line_splits_on_newline() {
        assert_eq!(first_line("subject\n\nbody\n"), "subject");
        assert_eq!(first_line(""), "");
        assert_eq!(first_line("only"), "only");
    }

    #[test]
    fn get_arg_value_supports_both_forms() {
        let positional: Vec<String> =
            ["--message", "hello"].iter().map(|s| s.to_string()).collect();
        assert_eq!(get_arg_value(&positional, "--message").as_deref(), Some("hello"));

        let equated: Vec<String> = ["--message=goodbye"].iter().map(|s| s.to_string()).collect();
        assert_eq!(get_arg_value(&equated, "--message").as_deref(), Some("goodbye"));

        // TS quirk preserved: the `=` form wins regardless of position.
        let both: Vec<String> =
            ["--message", "first", "--message=second"].iter().map(|s| s.to_string()).collect();
        assert_eq!(get_arg_value(&both, "--message").as_deref(), Some("second"));

        let dangling: Vec<String> = ["--message"].iter().map(|s| s.to_string()).collect();
        assert_eq!(get_arg_value(&dangling, "--message"), None);
        assert_eq!(get_arg_value(&[], "--message"), None);
    }
}
