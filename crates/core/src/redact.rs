//! Secret removal. It runs before anything is written, inside `UntrustedText`.
//!
//! Evasion / limits: pattern matching cannot recognise every secret. A short password passed as a
//! bare positional argument looks like any other word and is kept.

use regex::{Captures, Regex};
use std::sync::LazyLock;

const MASK: &str = "[REDACTED]";

struct Pattern {
    re: Option<Regex>,
    replace: &'static str,
}

fn pattern(re: &str, replace: &'static str) -> Pattern {
    // `Regex::new` fails only for an invalid literal; `all_patterns_compile` covers that.
    Pattern { re: Regex::new(re).ok(), replace }
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    vec![
        // PEM private keys, including ones flattened onto a single line or cut off.
        pattern(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", MASK),
        // scheme://user:password@host
        pattern(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@:]*:[^\s/@]+@", "${1}[REDACTED]@"),
        // Authorization headers.
        pattern(r"(?i)\b(bearer|basic|negotiate)\s+[A-Za-z0-9._~+/=\-]{8,}", "${1} [REDACTED]"),
        // Well-known token shapes.
        pattern(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_\-]{16,}|sk-[A-Za-z0-9_\-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|xox[abeoprs]-[A-Za-z0-9\-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_\-]{30,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*)?)",
            MASK,
        ),
        // key=value, key: value, "key":"value"; also connection strings (Pwd=...;).
        pattern(
            r#"(?i)([a-z0-9_.\-]*(?:password|passwd|passphrase|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|account[_\-]?key|private[_\-]?key|shared[_\-]?access[_\-]?signature|credential|cookie|csrf)[a-z0-9_\-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&,"']+)"#,
            "${1}[REDACTED]",
        ),
        // --password VALUE, -Token VALUE, /pwd VALUE
        pattern(
            r#"(?i)((?:^|\s)["']?(?:--?|/)[a-z0-9_\-]*(?:password|passwd|passphrase|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|credential|cookie|csrf)[a-z0-9_\-]*["']?\s+)("[^"]*"|'[^']*'|[^\s"'\-/][^\s"']*)"#,
            "${1}[REDACTED]",
        ),
        // SAS and presigned URL signatures.
        pattern(r"(?i)([?&](?:sig|signature|x-amz-signature|x-amz-credential|code|key)=)[^\s&]+", "${1}[REDACTED]"),
    ]
});

static LONG_TOKEN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_=\-]{32,}").ok());

/// Removes secrets by shape: named fields and well-known token formats.
pub fn redact_named(input: &str) -> String {
    let mut out = input.to_owned();
    for p in PATTERNS.iter() {
        if let Some(re) = &p.re {
            out = re.replace_all(&out, p.replace).into_owned();
        }
    }
    out
}

/// `redact_named` plus removal of long random-looking strings. Used for command lines.
/// It prefers losing a harmless ID over keeping a key.
pub fn redact(input: &str) -> String {
    let named = redact_named(input);
    match LONG_TOKEN.as_ref() {
        Some(re) => re
            .replace_all(&named, |c: &Captures<'_>| {
                let token = c.get(0).map_or("", |m| m.as_str());
                if looks_random(token) { format!("[REDACTED:{} chars]", token.len()) } else { token.to_owned() }
            })
            .into_owned(),
        None => named,
    }
}

fn looks_random(token: &str) -> bool {
    let has = |f: fn(&char) -> bool| token.chars().any(|c| f(&c));
    if token.chars().all(|c| c.is_ascii_hexdigit()) {
        return has(char::is_ascii_digit);
    }
    has(char::is_ascii_digit) && has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase) && entropy(token) > 3.2 // base64 of UTF-16 text is only about 3.5
}

fn entropy(token: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in token.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = token.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_patterns_compile() {
        assert!(PATTERNS.iter().all(|p| p.re.is_some()));
        assert!(LONG_TOKEN.is_some());
    }

    #[test]
    fn removes_secrets() {
        // All values are made up. Each case is (input, text that must not survive).
        let cases = [
            ("app --password hunter2 --port 80", "hunter2"),
            ("app --password=hunter2", "hunter2"),
            ("app --api-key \"abc def\"", "abc def"),
            ("mysql://root:hunter2@localhost/db", "hunter2"),
            ("Server=.;User Id=sa;Password=Pa55 ;x=1", "Pa55"),
            ("Server=.;Uid=sa;Pwd=Pa55;", "Pa55"),
            (r#"{"access_token":"zzz111"}"#, "zzz111"),
            ("curl -H \"Authorization: Bearer abcdefgh12345\"", "abcdefgh12345"),
            ("set GITHUB_TOKEN=ghp_aaaaaaaaaaaaaaaaaaaaaaaa", "ghp_aaaa"),
            ("run ghp_aaaaaaaaaaaaaaaaaaaaaaaa", "ghp_aaaa"),
            ("x eyJhbGciOiJI.eyJzdWIiOiIx.c2ln", "eyJzdWIi"),
            ("https://h/b?sv=1&sig=abc%2Fdef", "abc%2Fdef"),
            ("node --csrf-token 1234-abcd", "1234-abcd"),
            ("-----BEGIN PRIVATE KEY----- MIIabc", "MIIabc"),
            ("k 0123456789abcdef0123456789abcdef", "0123456789abcdef"),
            ("p SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAA5", "SQBFAFgA"),
        ];
        for (input, secret) in cases {
            let out = redact(input);
            assert!(!out.contains(secret), "leaked {secret:?} in {out:?}");
            assert!(out.contains("[REDACTED"), "no marker in {out:?}");
        }
    }

    #[test]
    fn keeps_ordinary_commands() {
        for s in [
            r#""C:\Program Files\nodejs\node.exe" server.js --port 3000"#,
            r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p -s Schedule",
            "git log --author=me --pretty=oneline",
            "app --user-data-dir=C:\\Users\\me\\AppData\\Local\\Thing\\UserData",
        ] {
            assert_eq!(redact(s), s);
        }
    }
}
