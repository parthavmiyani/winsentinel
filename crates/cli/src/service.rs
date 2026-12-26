//! `service`: install, remove, look at and run the Windows service.

use crate::{load_allowlist, watch};
use anyhow::{Context as _, Result};
use clap::Subcommand;
use std::io::Write as _;
use winsentinel_core::allow::AllowList;
use winsentinel_service::{Install, Level, Places, Uninstall, check, query, write_event};

const INTERVAL: u32 = 30;
/// Programs you trust. Only administrators can write to this folder.
const ALLOWLIST: &str = "allowlist.json";

#[derive(Subcommand)]
pub enum Action {
    /// Show what would change, ask, then install the service or update it. Needs administrator rights
    Install {
        /// Don't ask
        #[arg(long)]
        yes: bool,
    },
    /// Show what would change, ask, then remove the service. Needs administrator rights
    Uninstall {
        /// Don't ask
        #[arg(long)]
        yes: bool,
        /// Also delete everything the service recorded
        #[arg(long)]
        delete_history: bool,
    },
    /// Show whether the service runs, and check its rights and folders
    Status,
    /// What Windows starts. Doesn't work by hand
    #[command(hide = true)]
    Run {
        #[arg(long)]
        account: String,
    },
}

pub fn run(action: Action) -> Result<()> {
    match action {
        Action::Install { yes } => {
            let own = std::env::current_exe().context("cannot find this program")?;
            let plan = Install::plan(&own)?;
            if confirm("Installing the service will:", &plan.steps(), yes)? {
                plan.apply(&mut |line| println!("{line}."))?;
                println!(
                    "Done. See the state with `service status`, and the result with `report`, `diff` or `export`."
                );
            }
            Ok(())
        }
        Action::Uninstall { yes, delete_history } => {
            let plan = Uninstall::plan(delete_history)?;
            if confirm("Removing the service will:", &plan.steps(), yes)? {
                plan.apply(&mut |line| println!("{line}."))?;
                println!("Done.");
            }
            Ok(())
        }
        Action::Status => status(),
        Action::Run { account } => winsentinel_service::run(Box::new(move || serve(&account))),
    }
}

/// Shows the plan and asks. Without administrator rights it only shows it.
fn confirm(title: &str, steps: &[String], yes: bool) -> Result<bool> {
    println!("{title}\n");
    for s in steps {
        let mark = if s.starts_with(' ') { "  " } else { "- " };
        println!("{mark}{s}");
    }
    println!();
    if !winsentinel_collectors::is_elevated() {
        println!("Nothing was changed. To do this, start it again as administrator.");
        return Ok(false);
    }
    if yes {
        return Ok(true);
    }
    print!("Type yes to go on: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let ok = answer.trim().eq_ignore_ascii_case("yes");
    if !ok {
        println!("Nothing was changed.");
    }
    Ok(ok)
}

fn status() -> Result<()> {
    let places = Places::known()?;
    let Some(s) = query()? else {
        println!("The service is not installed.");
        return Ok(());
    };
    let state = if s.running { format!("running, process {}", s.pid) } else { "NOT RUNNING".into() };
    println!("State:    {state}");
    println!("Start:    {}", if s.automatic { "with Windows" } else { "NOT automatic" });
    println!("Command:  {}", s.command.escape_debug().to_string().replace("\\\\", "\\").replace("\\\"", "\""));
    println!("Account:  {}", s.account.escape_debug());
    println!(
        "Rights:   {}",
        if s.privileges.is_empty() { "ALL (not reduced)".into() } else { s.privileges.join(", ") }
    );
    for (what, folder) in [("Program", &places.program), ("History", &places.data)] {
        match check(folder) {
            Ok(()) => println!("{what}:  {}, only administrators can change it", folder.display()),
            Err(e) => println!("{what}:  PROBLEM: {e:#}"),
        }
    }
    Ok(())
}

/// The work of the service.
fn serve(account: &str) -> Result<()> {
    let places = Places::known()?;
    // The rights could have been weakened since the installation.
    for folder in [&places.program, &places.data] {
        check(folder)?;
    }
    winsentinel_collectors::read_settings_of(account).context("the account in the service command is not valid")?;
    let list = places.data.join(ALLOWLIST);
    let allow = if list.exists() {
        load_allowlist(Some(&list)).unwrap_or_else(|e| {
            write_event(Level::Warning, &format!("The allowlist is not used: {e:#}"));
            AllowList::default()
        })
    } else {
        AllowList::default()
    };
    write_event(Level::Info, "The service started.");
    let options = watch::Options { interval: INTERVAL, allow, full_domains: false, service: true };
    let r = watch::run(&places.data, options);
    if r.is_ok() {
        write_event(Level::Info, "The service stopped as requested.");
    }
    r
}
