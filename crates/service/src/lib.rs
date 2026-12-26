//! Runs WinSentinel as a Windows service, and installs and removes that service.
//!
//! This is the only part of WinSentinel that changes the PC, and only when you run
//! `service install` or `service uninstall` as administrator and confirm the plan. It touches three
//! things: its own service entry, its files in Program Files, and its history in ProgramData.

mod access;
mod elevate;
mod host;
mod install;
mod scm;

pub use access::check;
pub use elevate::run_as_admin;
pub use host::{Level, run, write_event};
pub use install::{Install, Places, Uninstall};
pub use scm::{Installed, query};

/// The history of the service, if there is one that this user can trust and read.
pub fn history() -> anyhow::Result<Option<std::path::PathBuf>> {
    let data = Places::known()?.data;
    if !data.exists() {
        return Ok(None);
    }
    // Every user can create folders next to it, so a planted one must not pass for the real one.
    check(&data)?;
    Ok(Some(data))
}

/// The name of the service, of its folders and of its entries in the event log.
pub const NAME: &str = "WinSentinel";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
