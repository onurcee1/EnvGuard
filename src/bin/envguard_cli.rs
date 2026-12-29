use std::env;
use std::path::PathBuf;
use std::process;

use envguard::scanner::{self, RiskLevel};
use envguard::secrets;
use envguard::vault;

fn print_help() {
    println!(
        r#"EnvGuard CLI v{} — Offline .env auditor, leak detector & AES-256-GCM vault

USAGE:
  envguard-cli scan [path] [--depth N]
  envguard-cli fix-gitignore [path]
  envguard-cli example <env-file>
  envguard-cli backup <path> --out <vault.envguard> [--password <pw>]
  envguard-cli restore <vault.envguard> --to <dir> [--password <pw>] [--overwrite]

NOTES:
  Prefer ENVGUARD_PASSWORD environment variable instead of --password so secrets
  stay out of shell history. Exit code 2 on `scan` means CRITICAL/HIGH git exposure.
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn resolve_password(args: &[String]) -> Result<String, String> {
    if let Some(pw) = flag_value(args, "--password") {
        return Ok(pw);
    }
    if let Ok(pw) = env::var("ENVGUARD_PASSWORD") {
        if !pw.is_empty() {
            return Ok(pw);
        }
    }
    Err("Password required via ENVGUARD_PASSWORD env var or --password <pw>.".to_string())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return;
    };

    match cmd {
        "-h" | "--help" | "help" => print_help(),
        "-V" | "--version" => println!("envguard-cli {}", env!("CARGO_PKG_VERSION")),
        "scan" => {
            let root = args
                .get(1)
                .filter(|s| !s.starts_with('-'))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let depth = flag_value(&args, "--depth")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(6);
            let reports = scanner::scan_directory(&root, depth);
            if reports.is_empty() {
                println!("No .env files found under {}", root.display());
                return;
            }
            let mut risky = 0usize;
            for r in &reports {
                if matches!(r.risk, RiskLevel::Critical | RiskLevel::High) {
                    risky += 1;
                }
                println!(
                    "[{:<8}] [{:<9}] {}  ({} keys, {} secrets)",
                    r.risk.label(),
                    r.git_state.label(),
                    r.path.display(),
                    r.entries.len(),
                    r.secret_count
                );
                for e in &r.entries {
                    if let Some(kind) = e.secret_kind {
                        println!(
                            "    ! {} = {} [{}]",
                            e.key,
                            secrets::mask_value(&e.value),
                            kind.label()
                        );
                    }
                }
            }
            println!(
                "\nScanned {} .env file(s) — {} risky.",
                reports.len(),
                risky
            );
            if risky > 0 {
                process::exit(2);
            }
        }
        "fix-gitignore" => {
            let root = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let reports = scanner::scan_directory(&root, 6);
            let mut fixed = 0usize;
            for r in &reports {
                if matches!(
                    r.git_state,
                    scanner::GitState::Unignored | scanner::GitState::Tracked
                ) {
                    match scanner::fix_gitignore(r) {
                        Ok(gi) => {
                            println!("Updated {}", gi.display());
                            fixed += 1;
                        }
                        Err(e) => eprintln!("Failed {}: {e}", r.path.display()),
                    }
                }
            }
            println!("Fixed {fixed} project(s).");
        }
        "example" => {
            let Some(file) = args.get(1) else {
                eprintln!("Usage: envguard-cli example <env-file>");
                process::exit(1);
            };
            match scanner::generate_env_example(&PathBuf::from(file)) {
                Ok(dest) => println!("Generated {}", dest.display()),
                Err(e) => {
                    eprintln!("Error: {e}");
                    process::exit(1);
                }
            }
        }
        "backup" => {
            let root = args
                .get(1)
                .filter(|s| !s.starts_with('-'))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let Some(out) = flag_value(&args, "--out") else {
                eprintln!("Missing --out <vault.envguard>");
                process::exit(1);
            };
            let pw = match resolve_password(&args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            let reports: Vec<_> = scanner::scan_directory(&root, 6)
                .into_iter()
                .filter(|r| !r.is_template)
                .collect();
            match vault::backup_to_vault(&reports, Some(&root), &pw, &PathBuf::from(out)) {
                Ok(s) => println!(
                    "Encrypted {} .env file(s) → {} ({} bytes)",
                    s.item_count,
                    s.path.display(),
                    s.byte_size
                ),
                Err(e) => {
                    eprintln!("Backup failed: {e}");
                    process::exit(1);
                }
            }
        }
        "restore" => {
            let Some(vfile) = args.get(1) else {
                eprintln!("Usage: envguard-cli restore <vault.envguard> --to <dir> [--overwrite]");
                process::exit(1);
            };
            let Some(to) = flag_value(&args, "--to") else {
                eprintln!("Missing --to <dir>");
                process::exit(1);
            };
            let overwrite = args.iter().any(|a| a == "--overwrite");
            let pw = match resolve_password(&args) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            match vault::restore_vault(&PathBuf::from(vfile), &pw, &PathBuf::from(to), overwrite) {
                Ok((r, s)) => println!("Restored {r} file(s), skipped {s} existing."),
                Err(e) => {
                    eprintln!("Restore failed: {e}");
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_help();
            process::exit(1);
        }
    }
}
