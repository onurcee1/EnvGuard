use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SecretKind {
    PrivateKey,
    ApiKey,
    Jwt,
    DbUrl,
    TelegramToken,
    Iban,
    Email,
    SensitiveKey,
}

impl SecretKind {
    pub fn label(self) -> &'static str {
        match self {
            SecretKind::PrivateKey => "PRIVATE KEY",
            SecretKind::ApiKey => "API KEY",
            SecretKind::Jwt => "JWT",
            SecretKind::DbUrl => "DB URL",
            SecretKind::TelegramToken => "BOT TOKEN",
            SecretKind::Iban => "IBAN",
            SecretKind::Email => "EMAIL",
            SecretKind::SensitiveKey => "SECRET",
        }
    }

    pub fn example_placeholder(self) -> &'static str {
        match self {
            SecretKind::PrivateKey => "<YOUR_PRIVATE_KEY>",
            SecretKind::ApiKey => "<YOUR_API_KEY>",
            SecretKind::Jwt => "<YOUR_JWT_TOKEN>",
            SecretKind::DbUrl => "<YOUR_DATABASE_URL>",
            SecretKind::TelegramToken => "<YOUR_BOT_TOKEN>",
            SecretKind::Iban => "<YOUR_IBAN>",
            SecretKind::Email => "<YOUR_EMAIL>",
            SecretKind::SensitiveKey => "<CHANGE_ME>",
        }
    }
}

struct Rule {
    kind: SecretKind,
    regex: Regex,
}

fn value_rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            Rule {
                kind: SecretKind::PrivateKey,
                regex: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
            },
            Rule {
                kind: SecretKind::DbUrl,
                regex: Regex::new(
                    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)://[^\s:/]+:[^\s/@]+@[^\s]+",
                )
                .unwrap(),
            },
            Rule {
                kind: SecretKind::Jwt,
                regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .unwrap(),
            },
            Rule {
                kind: SecretKind::ApiKey,
                regex: Regex::new(
                    r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,}|(?:rk|sk|pk)_live_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{25,}|gsk_[A-Za-z0-9]{25,})\b",
                )
                .unwrap(),
            },
            Rule {
                kind: SecretKind::TelegramToken,
                regex: Regex::new(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b").unwrap(),
            },
            Rule {
                kind: SecretKind::Iban,
                regex: Regex::new(r"\bTR\d{2}(?:\s?\d{4}){5}\s?\d{2}\b").unwrap(),
            },
            Rule {
                kind: SecretKind::Email,
                regex: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
            },
        ]
    })
}

pub fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with('<') && lower.ends_with('>') {
        return true;
    }
    const MARKERS: &[&str] = &[
        "your_",
        "your-",
        "changeme",
        "change_me",
        "replace_me",
        "placeholder",
        "example",
        "xxx",
        "todo",
        "dummy",
        "secret_here",
        "api_key_here",
        "put_your",
        "insert_",
        "null",
        "none",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    trimmed
        .chars()
        .all(|c| c == '*' || c == '•' || c == 'x' || c == 'X')
}

pub fn is_sensitive_key_name(key: &str) -> bool {
    let upper = key.trim().to_uppercase();
    const WORDS: &[&str] = &[
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CLIENT_SECRET",
        "AUTH_KEY",
        "WEBHOOK",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "DATABASE_URL",
        "DB_PASS",
        "REDIS_URL",
        "MONGO_URI",
        "MONGODB_URI",
        "SMTP_PASS",
    ];
    WORDS.iter().any(|w| upper.contains(w))
}

pub fn classify_env_pair(key: &str, raw_value: &str) -> Option<SecretKind> {
    let value = raw_value.trim().trim_matches('"').trim_matches('\'');
    if is_placeholder_value(value) {
        return None;
    }
    for rule in value_rules() {
        if rule.regex.is_match(value) {
            return Some(rule.kind);
        }
    }
    if is_sensitive_key_name(key) && value.len() >= 4 {
        return Some(SecretKind::SensitiveKey);
    }
    None
}

pub fn mask_value(raw_value: &str) -> String {
    let trimmed = raw_value.trim();
    let unquoted = trimmed.trim_matches('"').trim_matches('\'');
    let char_count = unquoted.chars().count();
    if char_count == 0 {
        return "(empty)".to_string();
    }
    if char_count <= 4 {
        return format!("{} ({char_count} chars)", "••••");
    }
    let head: String = unquoted.chars().take(4).collect();
    format!("{head}•••••••• ({char_count} chars)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_api_keys_db_urls_and_skips_placeholders() {
        assert_eq!(
            classify_env_pair("OPENAI_API_KEY", "sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
            Some(SecretKind::ApiKey)
        );
        assert_eq!(
            classify_env_pair("DATABASE_URL", "postgres://user:pass@localhost:5432/app"),
            Some(SecretKind::DbUrl)
        );
        assert_eq!(classify_env_pair("OPENAI_API_KEY", "<YOUR_API_KEY>"), None);
        assert_eq!(
            classify_env_pair("JWT_SECRET", "super-long-production-secret-123"),
            Some(SecretKind::SensitiveKey)
        );
        assert_eq!(classify_env_pair("PORT", "3000"), None);
    }

    #[test]
    fn masks_secret_values_without_leaking_tail() {
        let masked = mask_value("sk-proj-1234567890abcdef");
        assert!(masked.starts_with("sk-p"));
        assert!(!masked.contains("abcdef"));
        assert!(masked.contains("24 chars"));
    }
}
