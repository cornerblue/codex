use regex::Regex;
use std::sync::LazyLock;

/// OpenAI-family API keys.
///
/// Modern keys are not pure alphanumerics after `sk-`. Production keys commonly
/// look like `sk-proj-...`, `sk-svcacct-...`, or Anthropic-style `sk-ant-...`.
/// The previous pattern (`sk-[A-Za-z0-9]{20,}`) stopped at the first hyphen and
/// left those keys completely unredacted in memory/rollout text.
static OPENAI_KEY_REGEX: LazyLock<Regex> =
    LazyLock::new(|| compile_regex(r"(?i)\bsk-[A-Za-z0-9_-]{20,}\b"));
static AWS_ACCESS_KEY_ID_REGEX: LazyLock<Regex> =
    LazyLock::new(|| compile_regex(r"\bAKIA[0-9A-Z]{16}\b"));
static BEARER_TOKEN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| compile_regex(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}\b"));
/// GitHub personal access / OAuth / server tokens that coding agents frequently
/// encounter in tool output and logs.
static GITHUB_TOKEN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| compile_regex(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"));
static GITHUB_PAT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| compile_regex(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"));
/// Env/config assignments, including composite names like `OPENAI_API_KEY`.
///
/// `\bapi_key\b` does **not** match inside `OPENAI_API_KEY` because `_` is a
/// word character, so the old pattern missed the most common leak form.
static SECRET_ASSIGNMENT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    compile_regex(
        r#"(?i)\b([A-Za-z][A-Za-z0-9_]*(?:api[_-]?key|token|secret|password))\b(\s*[:=]\s*)(["']?)[^\s"']{8,}"#,
    )
});

/// Remove secret and keys from a String. This is done on best effort basis following some
/// well-known REGEX.
pub fn redact_secrets(input: String) -> String {
    let redacted = OPENAI_KEY_REGEX.replace_all(&input, "[REDACTED_SECRET]");
    let redacted = AWS_ACCESS_KEY_ID_REGEX.replace_all(&redacted, "[REDACTED_SECRET]");
    let redacted = BEARER_TOKEN_REGEX.replace_all(&redacted, "Bearer [REDACTED_SECRET]");
    let redacted = GITHUB_TOKEN_REGEX.replace_all(&redacted, "[REDACTED_SECRET]");
    let redacted = GITHUB_PAT_REGEX.replace_all(&redacted, "[REDACTED_SECRET]");
    let redacted = SECRET_ASSIGNMENT_REGEX.replace_all(&redacted, "$1$2$3[REDACTED_SECRET]");

    redacted.to_string()
}

fn compile_regex(pattern: &str) -> Regex {
    match Regex::new(pattern) {
        Ok(regex) => regex,
        // Panic is ok thanks to `load_regex` test.
        Err(err) => panic!("invalid regex pattern `{pattern}`: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn load_regex() {
        // The goal of this test is just to compile all the regex to prevent the panic
        let _ = redact_secrets("secret".to_string());
    }

    #[test]
    fn redacts_legacy_openai_sk_keys() {
        let input =
            "using key sk-abcdefghijklmnopqrstuvwxyz012345 on the client".to_string();
        let out = redact_secrets(input);
        assert!(out.contains("[REDACTED_SECRET]"));
        assert!(!out.contains("sk-abcdefghijklmnopqrstuvwxyz012345"));
    }

    #[test]
    fn redacts_modern_openai_sk_proj_keys() {
        // Real production keys use hyphens inside the body after sk-.
        let key = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ";
        let out = redact_secrets(format!("model used {key} for the request"));
        assert_eq!(
            out,
            "model used [REDACTED_SECRET] for the request".to_string()
        );
    }

    #[test]
    fn redacts_openai_api_key_env_assignment() {
        // OPENAI_API_KEY must match; `\bapi_key\b` alone does not (underscore is a word char).
        let out = redact_secrets(
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
        );
        assert!(
            out.contains("[REDACTED_SECRET]"),
            "expected redaction, got: {out}"
        );
        assert!(!out.contains("sk-proj-"));
    }

    #[test]
    fn redacts_github_pat_and_classic_tokens() {
        let ghp = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let pat = "github_pat_11AAAAAAAAabcdefghijklmnopqrstuvwxyz012345";
        let out = redact_secrets(format!("tokens {ghp} and {pat}"));
        assert!(!out.contains(ghp));
        assert!(!out.contains(pat));
        assert!(out.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn still_redacts_aws_and_bearer() {
        let out = redact_secrets(
            "AKIAIOSFODNN7EXAMPLE and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aa.bbccdd"
                .to_string(),
        );
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(out.contains("Bearer [REDACTED_SECRET]"));
    }
}
