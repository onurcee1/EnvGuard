use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::secrets::{self, SecretKind};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    ".cargo",
    ".gradle",
    "bin",
    "obj",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Critical,
    High,
    Medium,
    Low,
    Safe,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Critical => "CRITICAL",
            RiskLevel::High => "HIGH",
            RiskLevel::Medium => "MEDIUM",
            RiskLevel::Low => "LOW",
            RiskLevel::Safe => "SAFE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitState {
    Tracked,
    Unignored,
    Ignored,
    NotARepo,
}

impl GitState {
    pub fn label(self) -> &'static str {
        match self {
            GitState::Tracked => "TRACKED!",
            GitState::Unignored => "UNIGNORED",
            GitState::Ignored => "IGNORED",
            GitState::NotARepo => "LOCAL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    pub secret_kind: Option<SecretKind>,
    pub line_no: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvFileReport {
    pub path: PathBuf,
    pub file_name: String,
    pub project_name: String,
    pub repo_root: Option<PathBuf>,
    pub is_template: bool,
    pub git_state: GitState,
    pub risk: RiskLevel,
    pub entries: Vec<EnvEntry>,
    pub secret_count: usize,
    pub missing_in_example: Vec<String>,
    pub missing_in_env: Vec<String>,
    pub has_example: bool,
    pub sha256: String,
    pub size_bytes: u64,
}

pub fn is_template_env_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | "env.example"
    ) || lower.ends_with(".example")
        || lower.ends_with(".sample")
        || lower.ends_with(".template")
}

pub fn is_env_file_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == ".env" || lower.starts_with(".env.")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn parse_env_content(content: &str) -> Vec<EnvEntry> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let stripped = trimmed
            .strip_prefix("export ")
            .map(str::trim)
            .unwrap_or(trimmed);
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            continue;
        }
        let val = v.trim();
        let secret_kind = secrets::classify_env_pair(key, val);
        out.push(EnvEntry {
            key: key.to_string(),
            value: val.to_string(),
            secret_kind,
            line_no: idx + 1,
        });
    }
    out
}

fn find_repo_root(start_dir: &Path) -> Option<PathBuf> {
    let mut cur = start_dir;
    loop {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// Checks whether a `.gitignore` file's rules ignore `env_path` relative to `gitignore_dir`.
pub fn is_ignored_by_gitignore_text(gitignore_text: &str, rel_path: &str) -> bool {
    let rel_norm = rel_path.replace('\\', "/");
    let file_name = rel_norm.rsplit('/').next().unwrap_or(&rel_norm);
    let mut ignored = false;

    for raw_line in gitignore_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negate, pat_raw) = if let Some(rest) = line.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, line)
        };
        let pat = pat_raw.trim_start_matches('/').trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        let matched = match_gitignore_pattern(pat, &rel_norm, file_name);
        if matched {
            ignored = !negate;
        }
    }

    ignored
}

fn match_gitignore_pattern(pat: &str, rel_path: &str, file_name: &str) -> bool {
    if pat == rel_path || pat == file_name {
        return true;
    }
    if let Some(rest) = pat.strip_prefix("**/") {
        return match_gitignore_pattern(rest, rel_path, file_name);
    }
    if pat == ".env.*" && file_name.starts_with(".env.") {
        return true;
    }
    if pat == ".env*" && file_name.starts_with(".env") {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix('*') {
        if !suffix.contains('*') && !suffix.contains('/') {
            return file_name.ends_with(suffix) || rel_path.ends_with(suffix);
        }
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        if !prefix.contains('*') && !prefix.contains('/') {
            return file_name.starts_with(prefix) || rel_path.starts_with(prefix);
        }
    }
    false
}

fn check_git_tracked(repo_root: &Path, env_path: &Path) -> bool {
    let rel = env_path.strip_prefix(repo_root).unwrap_or(env_path);
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .arg("ls-files")
        .arg("--error-unmatch")
        .arg("--")
        .arg(rel);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

fn check_git_state(env_path: &Path, repo_root: Option<&Path>) -> GitState {
    let Some(root) = repo_root else {
        return GitState::NotARepo;
    };
    if check_git_tracked(root, env_path) {
        return GitState::Tracked;
    }

    // Check repo-root .gitignore and sibling .gitignore
    let mut dirs_to_check = vec![root.to_path_buf()];
    if let Some(parent) = env_path.parent() {
        if parent != root {
            dirs_to_check.push(parent.to_path_buf());
        }
    }

    for dir in dirs_to_check {
        let gi = dir.join(".gitignore");
        if let Ok(text) = fs::read_to_string(&gi) {
            if let Ok(rel) = env_path.strip_prefix(&dir) {
                if is_ignored_by_gitignore_text(&text, &rel.to_string_lossy()) {
                    return GitState::Ignored;
                }
            }
        }
    }

    GitState::Unignored
}

fn compute_drift(env_path: &Path, entries: &[EnvEntry]) -> (bool, Vec<String>, Vec<String>) {
    let Some(parent) = env_path.parent() else {
        return (false, Vec::new(), Vec::new());
    };
    let candidates = [".env.example", ".env.sample", ".env.template"];
    let Some(example_path) = candidates
        .iter()
        .map(|c| parent.join(c))
        .find(|p| p.is_file())
    else {
        return (false, Vec::new(), Vec::new());
    };
    let Ok(example_raw) = fs::read_to_string(example_path) else {
        return (false, Vec::new(), Vec::new());
    };
    let example_entries = parse_env_content(&example_raw);
    let env_keys: BTreeSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
    let ex_keys: BTreeSet<&str> = example_entries.iter().map(|e| e.key.as_str()).collect();

    let missing_in_example = env_keys
        .difference(&ex_keys)
        .map(|k| (*k).to_string())
        .collect();
    let missing_in_env = ex_keys
        .difference(&env_keys)
        .map(|k| (*k).to_string())
        .collect();
    (true, missing_in_example, missing_in_env)
}

pub fn scan_directory(root: &Path, max_depth: usize) -> Vec<EnvFileReport> {
    let mut reports = Vec::new();
    walk_dir(root, 0, max_depth, &mut reports);
    reports.sort_by(|a, b| {
        a.risk
            .cmp(&b.risk)
            .then_with(|| a.is_template.cmp(&b.is_template))
            .then_with(|| {
                a.project_name
                    .to_lowercase()
                    .cmp(&b.project_name.to_lowercase())
            })
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    reports
}

fn walk_dir(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<EnvFileReport>) {
    if depth > max_depth {
        return;
    }
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if meta.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk_dir(&path, depth + 1, max_depth, out);
        } else if meta.is_file() && is_env_file_name(&name) {
            if let Some(report) = inspect_env_file(&path, meta.len()) {
                out.push(report);
            }
        }
    }
}

pub fn inspect_env_file(path: &Path, size_bytes: u64) -> Option<EnvFileReport> {
    // Skip absurdly large non-env files (> 2 MB)
    if size_bytes > 2 * 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let content = String::from_utf8_lossy(&bytes);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".env")
        .to_string();
    let project_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("root")
        .to_string();
    let repo_root = path.parent().and_then(find_repo_root);
    let is_template = is_template_env_name(&file_name);
    let entries = parse_env_content(&content);
    let secret_count = entries.iter().filter(|e| e.secret_kind.is_some()).count();
    let git_state = check_git_state(path, repo_root.as_deref());

    let risk = if is_template {
        if secret_count > 0 {
            RiskLevel::High
        } else {
            RiskLevel::Safe
        }
    } else {
        match git_state {
            GitState::Tracked => RiskLevel::Critical,
            GitState::Unignored if secret_count > 0 => RiskLevel::Critical,
            GitState::Unignored => RiskLevel::High,
            GitState::Ignored if secret_count > 0 => RiskLevel::Medium,
            GitState::Ignored => RiskLevel::Low,
            GitState::NotARepo if secret_count > 0 => RiskLevel::Medium,
            GitState::NotARepo => RiskLevel::Safe,
        }
    };

    let (has_example, missing_in_example, missing_in_env) = if is_template {
        (true, Vec::new(), Vec::new())
    } else {
        compute_drift(path, &entries)
    };

    Some(EnvFileReport {
        path: path.to_path_buf(),
        file_name,
        project_name,
        repo_root,
        is_template,
        git_state,
        risk,
        entries,
        secret_count,
        missing_in_example,
        missing_in_env,
        has_example,
        sha256: sha256_hex(&bytes),
        size_bytes,
    })
}

/// Safely adds `.env` and `.env.*` (with `!.env.example`) to the repo root `.gitignore`.
pub fn fix_gitignore(report: &EnvFileReport) -> Result<PathBuf, String> {
    let target_dir = report
        .repo_root
        .as_deref()
        .or_else(|| report.path.parent())
        .ok_or_else(|| "Cannot determine project directory.".to_string())?;
    let gi_path = target_dir.join(".gitignore");
    let existing = fs::read_to_string(&gi_path).unwrap_or_default();

    let mut additions = Vec::new();
    let rules = [".env", ".env.*", "!.env.example"];
    for r in rules {
        let already = existing.lines().any(|l| l.trim() == r);
        if !already {
            additions.push(r);
        }
    }

    if additions.is_empty() {
        return Ok(gi_path);
    }

    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    if !next.is_empty() {
        next.push('\n');
    }
    next.push_str("# Added by EnvGuard\n");
    for rule in additions {
        next.push_str(rule);
        next.push('\n');
    }

    fs::write(&gi_path, next).map_err(|e| e.to_string())?;
    Ok(gi_path)
}

/// Generates a sanitized `.env.example` sibling file without leaking real secrets.
pub fn generate_env_example(env_path: &Path) -> Result<PathBuf, String> {
    let parent = env_path
        .parent()
        .ok_or_else(|| "No parent directory.".to_string())?;
    let raw = fs::read_to_string(env_path).map_err(|e| e.to_string())?;
    let mut out_lines = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }
        let has_export = trimmed.starts_with("export ");
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim)
            .unwrap_or(trimmed);
        let Some((k, v)) = body.split_once('=') else {
            out_lines.push(line.to_string());
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let prefix = if has_export { "export " } else { "" };
        if let Some(kind) = secrets::classify_env_pair(key, val) {
            out_lines.push(format!("{prefix}{key}={}", kind.example_placeholder()));
        } else {
            out_lines.push(format!("{prefix}{key}={val}"));
        }
    }

    let dest = parent.join(".env.example");
    let content = format!("{}\n", out_lines.join("\n"));
    fs::write(&dest, content).map_err(|e| e.to_string())?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_lines_and_classifies_secrets() {
        let raw = r#"
# comment
PORT=3000
export OPENAI_API_KEY="sk-proj-abcdefghijklmnopqrstuvwxyz123456"
EMPTY=
"#;
        let entries = parse_env_content(raw);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].key, "PORT");
        assert_eq!(entries[0].secret_kind, None);
        assert_eq!(entries[1].key, "OPENAI_API_KEY");
        assert_eq!(entries[1].secret_kind, Some(SecretKind::ApiKey));
    }

    #[test]
    fn matches_gitignore_rules_and_negation() {
        let gi = ".env\n.env.*\n!.env.example\n";
        assert!(is_ignored_by_gitignore_text(gi, ".env"));
        assert!(is_ignored_by_gitignore_text(gi, "apps/api/.env.local"));
        assert!(!is_ignored_by_gitignore_text(gi, ".env.example"));
        assert!(!is_ignored_by_gitignore_text("node_modules/\n", ".env"));
    }

    #[test]
    fn identifies_env_and_template_names() {
        assert!(is_env_file_name(".env"));
        assert!(is_env_file_name(".env.production"));
        assert!(!is_env_file_name("README.md"));
        assert!(is_template_env_name(".env.example"));
        assert!(is_template_env_name(".env.sample"));
        assert!(!is_template_env_name(".env.local"));
    }

    #[test]
    fn scans_and_sanitizes_temp_project() {
        let tmp = std::env::temp_dir().join(format!("envguard_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::write(
            tmp.join(".env"),
            "PORT=8080\nOPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n",
        )
        .unwrap();

        let reports = scan_directory(&tmp, 3);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].risk, RiskLevel::Critical);
        assert_eq!(reports[0].git_state, GitState::Unignored);

        fix_gitignore(&reports[0]).unwrap();
        let after = scan_directory(&tmp, 3);
        assert_eq!(after[0].git_state, GitState::Ignored);
        assert_eq!(after[0].risk, RiskLevel::Medium);

        let ex_path = generate_env_example(&reports[0].path).unwrap();
        let ex_raw = fs::read_to_string(ex_path).unwrap();
        assert!(ex_raw.contains("PORT=8080"));
        assert!(ex_raw.contains("<YOUR_API_KEY>"));
        assert!(!ex_raw.contains("sk-proj-"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
