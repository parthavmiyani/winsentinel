//! Reads facts from Windows. Everything here is read-only: no handle is opened with write or
//! control rights, and nothing is sent over the network. The exceptions concern WinSentinel only: it
//! can create its own data folder, change its own priority and rights, and open its own event
//! sessions, which exist only in memory.

mod access;
mod account;
mod apps;
mod browser;
mod etw;
mod events;
mod file;
mod net;
mod perf;
mod persist;
mod posture;
mod process;
mod reg;
mod sampler;
mod secevents;
mod startup;
pub mod stop;
mod util;

pub use account::read_settings_of;
pub use etw::event_sessions_open;
pub use process::{is_elevated, own_sid};
pub use sampler::{Hourly, Sampler, Tick, clocks};
pub use util::{
    CollectError, account_name, create_dir_with, create_private_dir, known_folder, lower_own_priority, system_paths,
    windows_dir,
};

use std::collections::BTreeSet;
use std::time::Instant;
use windows::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows::Win32::System::SystemServices::{
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY, PROCESS_MITIGATION_CHILD_PROCESS_POLICY_0,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0,
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0,
};
use windows::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    SetProcessMitigationPolicy,
};
use winsentinel_core::model::{Coverage, Performance};
use winsentinel_core::net::Seen;
use winsentinel_core::paths::SystemPaths;
use winsentinel_core::raw::{RawApps, RawPosture, RawProcess, RawStartup, Updates};
use winsentinel_core::rules::performance;
use winsentinel_core::text::UntrustedText;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlGetVersion(info: *mut OSVERSIONINFOW) -> i32;
}

/// Everything that one scan read from Windows.
pub struct Collected {
    pub processes: Vec<RawProcess>,
    pub startup: Vec<RawStartup>,
    pub posture: RawPosture,
    pub apps: RawApps,
    pub network: Seen,
    pub performance: Performance,
    pub coverage: Vec<Coverage>,
    pub paths: SystemPaths,
    pub elevated: bool,
    pub os_build: String,
}

/// Limits later DLL loads to System32, so a DLL planted next to the program is not picked up.
/// Call this first. DLLs that Windows loads before `main` are not covered.
pub fn harden() -> Result<(), CollectError> {
    // SAFETY: takes only a flag; it affects this process alone.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }?;
    // DLLs from the network or written by a sandboxed program are never wanted here, nor are the
    // old ways of loading a DLL into every program.
    let images = PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: 0b111 };
    let points = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: 1 };
    restrict(ProcessImageLoadPolicy, &PROCESS_MITIGATION_IMAGE_LOAD_POLICY { Anonymous: images })?;
    restrict(
        ProcessExtensionPointDisablePolicy,
        &PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY { Anonymous: points },
    )
}

/// Gives up the right to start other programs, for good. WinSentinel never needs it while watching.
pub fn never_start_programs() -> Result<(), CollectError> {
    let policy = PROCESS_MITIGATION_CHILD_PROCESS_POLICY_0 { Flags: 1 };
    restrict(ProcessChildProcessPolicy, &PROCESS_MITIGATION_CHILD_PROCESS_POLICY { Anonymous: policy })
}

fn restrict<T>(kind: PROCESS_MITIGATION_POLICY, policy: &T) -> Result<(), CollectError> {
    // SAFETY: `policy` is the structure that belongs to `kind`, as every caller above shows, and its
    // size is passed along. This can only take rights away from this process.
    unsafe { SetProcessMitigationPolicy(kind, std::ptr::from_ref(policy).cast(), size_of::<T>()) }?;
    Ok(())
}

fn os_build() -> String {
    let mut v = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    // SAFETY: `v` is writable and has its size set, as the function requires.
    unsafe { RtlGetVersion(&mut v) };
    format!("{}.{}.{}", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber)
}

fn name_gpu_users(perf: &mut Performance, procs: &[RawProcess]) {
    for g in &mut perf.gpu_top {
        if let Some(p) = procs.iter().find(|p| p.pid == g.pid) {
            g.name = UntrustedText::path(&p.name);
        }
    }
}

/// What is set up on this PC, apart from what runs. The parts don't depend on each other, so they
/// are read at the same time.
struct Setup {
    startup: Vec<RawStartup>,
    posture: RawPosture,
    apps: RawApps,
    coverage: Vec<Coverage>,
}

fn setup(elevated: bool, updates: Option<Updates>) -> Setup {
    util::init_com();
    account::refresh();
    let mut setup = std::thread::scope(|s| {
        let posture = s.spawn(move || {
            let mut c = Vec::new();
            (posture::collect(elevated, updates, &mut c), c)
        });
        let apps = s.spawn(|| {
            let mut c = Vec::new();
            (apps::collect(&mut c), c)
        });
        let (startup, mut coverage) = startup::collect(elevated);
        let failed = |name| vec![Coverage::skipped(name, "This check stopped unexpectedly.", None)];
        let (posture, c) = posture.join().unwrap_or_else(|_| (RawPosture::default(), failed("security settings")));
        coverage.extend(c);
        let (apps, c) = apps.join().unwrap_or_else(|_| (RawApps::default(), failed("installed programs")));
        coverage.extend(c);
        Setup { startup, posture, apps, coverage }
    });
    setup.coverage.extend(account::coverage());
    setup
}

/// Runs all collectors. Blocks for at least `seconds`.
pub fn collect(seconds: u32) -> Result<Collected, CollectError> {
    let elevated = process::is_elevated();
    let before = process::snapshot()?;
    let start = Instant::now();
    let measured = perf::measure(seconds);
    let after = process::snapshot()?;
    let elapsed = start.elapsed().as_secs_f64();
    let (mut perf, mut coverage) = (measured.perf, measured.coverage);

    let mut procs = process::build(&before, &after, elapsed, perf.logical_cpus);
    let total = procs.list.len();
    let detail = format!(
        "{total} processes. {} started or ended during the sample; shorter ones between scans are not seen.",
        procs.short_lived
    );
    coverage.push(if procs.denied == 0 {
        Coverage::ok("processes", detail)
    } else {
        Coverage::partial(
            "processes",
            format!(
                "{detail} User, rights or command line could not be read for {} of them; {} have no program file.",
                procs.denied, procs.no_path
            ),
            Some("Run as administrator. A few protected processes stay closed even then."),
        )
    });

    let network = match net::endpoints() {
        Ok(list) => {
            coverage.push(Coverage::partial(
                "connections",
                format!("{} open connections and ports at one moment.", list.len()),
                Some("Use `winsentinel watch` to see short connections and regular contacts."),
            ));
            Seen { endpoints: Some(list), ..Default::default() }
        }
        Err(e) => {
            coverage.push(Coverage::skipped("connections", e.to_string(), None));
            Seen::default()
        }
    };

    events::collect(&mut perf, &mut coverage);
    let Setup { mut startup, posture, apps, coverage: more } = setup(elevated, None);
    coverage.extend(more);

    let files: BTreeSet<String> = procs
        .list
        .iter()
        .filter(|p| p.on_disk != Some(false))
        .filter_map(|p| p.path.clone())
        .chain(startup.iter().filter(|s| s.target_exists == Some(true)).filter_map(|s| s.target.clone()))
        .collect();
    let files: Vec<String> = files.into_iter().collect();
    let seen = file::examine_all(&files);
    for p in &mut procs.list {
        p.file = p.path.as_ref().and_then(|x| seen.facts.get(x)).cloned();
    }
    for s in &mut startup {
        s.file = s.target.as_ref().and_then(|x| seen.facts.get(x)).cloned();
    }
    let detail = format!(
        "{} files checked. Certificate revocation is not checked, because that needs the network.",
        files.len()
    );
    coverage.push(if seen.unreadable + seen.too_large == 0 {
        Coverage::ok("signatures and hashes", detail)
    } else {
        Coverage::partial(
            "signatures and hashes",
            format!("{detail} {} could not be opened and {} were too large to hash.", seen.unreadable, seen.too_large),
            Some("Run as administrator."),
        )
    });

    perf.top_apps = performance::top_apps(&procs.list, 8);
    perf.workloads = performance::workloads(&procs.list);
    name_gpu_users(&mut perf, &procs.list);
    Ok(Collected {
        processes: procs.list,
        startup,
        posture,
        apps,
        network,
        performance: perf,
        coverage,
        paths: util::system_paths(),
        elevated,
        os_build: os_build(),
    })
}
