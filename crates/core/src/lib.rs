//! Pure logic for WinSentinel: data model, redaction, rules, scoring and rendering.
//! No OS calls happen here, so every rule can be tested with fixtures.
#![forbid(unsafe_code)]

pub mod allow;
pub mod clock;
pub mod cmdline;
pub mod etw;
pub mod history;
pub mod inventory;
pub mod mask;
pub mod model;
pub mod net;
pub mod paths;
pub mod raw;
pub mod redact;
pub mod render;
mod render_diff;
mod render_export;
mod render_history;
pub mod rules;
pub mod score;
pub mod taskcache;
pub mod text;
