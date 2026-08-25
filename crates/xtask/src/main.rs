//! xtask — Hootifactory development tooling.
//!
//! Dispatches on `argv[1]`:
//! - `check-commits`: Conventional Commits gate (port of `scripts/check-commits.ts`)
//! - `boundaries`: workspace dependency-edge checker (`docs/ARCHITECTURE-RUST.md` §2)
//! - `seed`: placeholder until seeding moves into the api binary

mod boundaries;
mod check_commits;

const USAGE: &str = "xtask — Hootifactory development tasks

USAGE:
    xtask <COMMAND>

COMMANDS:
    check-commits    Conventional Commits gate
                     [--from <ref>] [--to <ref>] [--message \"<text>\"]
                     [--no-commits] [--no-title]
    boundaries       Enforce workspace dependency edges (docs/ARCHITECTURE-RUST.md §2)
    seed             Database seeding (placeholder; implemented in a later phase)

Run from the repository root. Exit codes: 0 success, 1 check failure, 2 usage error.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("check-commits") => check_commits::run(&args[1..]),
        Some("boundaries") => boundaries::run(),
        Some("seed") => {
            println!("seed moves to api binary later phase");
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}
