//! Takes your name out of an export before you give it to someone else.
//!
//! Only collected text is changed, which is always inside code spans. Program names, paths, addresses
//! and the names of your files stay, because the reader needs them.

use regex::{Captures, Regex};
use std::sync::LazyLock;

/// A folder below `Users`, in any spelling of the path. This also covers other people's accounts.
static PROFILE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)([\\/]users[\\/]+)([^\\/:*?"<>|`]+)"#).ok());
static SID: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)S-1-(?:5-21|12-1)(?:-\d+)+").ok());
static MAIL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+").ok());
/// Folders that belong to nobody.
const SHARED: &[&str] = &["public", "default", "default user", "all users"];

/// The names to hide, and how to hide them.
#[derive(Clone, Debug, Default)]
pub struct Mask {
    /// Name and what to write instead, longest first.
    names: Vec<(String, &'static str)>,
}

impl Mask {
    /// The names of the user who runs this program and of the PC.
    pub fn of_this_user() -> Self {
        let var = |n: &str| std::env::var(n).ok();
        let mut user: Vec<String> = var("USERNAME").into_iter().collect();
        // The profile folder keeps its first name when an account is renamed.
        user.extend(var("USERPROFILE").and_then(|p| Some(p.trim_end_matches('\\').rsplit('\\').next()?.to_owned())));
        Self::new(&user, &var("COMPUTERNAME").into_iter().collect::<Vec<_>>())
    }

    pub fn new(user: &[String], pc: &[String]) -> Self {
        let with = |list: &[String], by| list.iter().map(|n| (n.trim().to_lowercase(), by)).collect::<Vec<_>>();
        let mut names = with(user, "<user>");
        names.extend(with(pc, "<pc>"));
        // Two letters would match by chance everywhere. Paths are covered by the pattern above.
        names.retain(|(n, _)| n.chars().count() >= 3);
        names.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        names.dedup();
        Self { names }
    }

    /// Masks the code spans of a Markdown text.
    pub fn apply(&self, markdown: &str) -> String {
        let parts: Vec<String> = markdown
            .split('`')
            .enumerate()
            .map(|(i, part)| if i % 2 == 1 { self.mask(part) } else { part.to_owned() })
            .collect();
        parts.join("`")
    }

    fn mask(&self, text: &str) -> String {
        let mut t = text.to_owned();
        if let Some(re) = PROFILE.as_ref() {
            t = re
                .replace_all(&t, |c: &Captures<'_>| {
                    let (whole, start, name) = (c.get(0), c.get(1), c.get(2));
                    let name = name.map_or("", |m| m.as_str());
                    if SHARED.contains(&name.to_lowercase().as_str()) {
                        whole.map_or("", |m| m.as_str()).to_owned()
                    } else {
                        format!("{}<user>", start.map_or("", |m| m.as_str()))
                    }
                })
                .into_owned();
        }
        for (re, by) in [(&SID, "<account id>"), (&MAIL, "<email>")] {
            if let Some(re) = re.as_ref() {
                t = re.replace_all(&t, by).into_owned();
            }
        }
        for (name, by) in &self.names {
            t = replace_word(&t, name, by);
        }
        t
    }
}

/// Replaces whole words, without regard to case.
fn replace_word(text: &str, name: &str, by: &str) -> String {
    let lower = text.to_lowercase();
    // Rare letters change their length in lowercase. Then positions don't match, so go by exact case.
    let hay = if lower.len() == text.len() { lower.as_str() } else { text };
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (at, found) in hay.match_indices(name) {
        let end = at + found.len();
        let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
        let (Some(before), Some(kept)) = (hay.get(..at), text.get(done..at)) else { continue };
        if edge(before.chars().next_back()) && edge(hay.get(end..).and_then(|s| s.chars().next())) {
            out.push_str(kept);
            out.push_str(by);
            done = end;
        }
    }
    out.push_str(text.get(done..).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_compile() {
        assert!(PROFILE.is_some() && SID.is_some() && MAIL.is_some());
    }

    #[test]
    fn names_are_taken_out_of_collected_text_only() {
        let m = Mask::new(&["Jane".into(), "x".into()], &["JANE-PC".into()]);
        let of = |s: &str| m.apply(&format!("Jane `{s}` Jane")).replace("Jane `", "").replace("` Jane", "");
        assert_eq!(of(r"C:\Users\jane\AppData\a.exe"), r"C:\Users\<user>\AppData\a.exe");
        assert_eq!(of(r"c:/users/Jane Doe/x"), "c:/users/<user>/x");
        assert_eq!(of(r"C:\Users\Other\x and C:\Users\Public\y"), r"C:\Users\<user>\x and C:\Users\Public\y");
        assert_eq!(of(r"C:\Users\jan"), r"C:\Users\<user>", "also when the text was cut off");
        assert_eq!(of(r"JANE-PC\jane"), r"<pc>\<user>");
        assert_eq!(of("task_S-1-5-21-1-2-3-1001"), "task_<account id>");
        assert_eq!(of("jane.d+a@mail.example.org"), "<email>");
        assert_eq!(of("janeway.exe x.exe"), "janeway.exe x.exe", "only whole words");
        assert!(m.apply("Jane `a` b").starts_with("Jane"), "own words stay");
    }

    #[test]
    fn letters_that_change_length_do_no_harm() {
        let m = Mask::new(&["jane".into()], &[]);
        assert_eq!(m.apply("`\u{130}\u{130} jane \u{e9}`"), "`\u{130}\u{130} <user> \u{e9}`");
    }
}
