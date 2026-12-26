//! Raw facts from collectors. These types deliberately do NOT implement `Serialize`: they may hold
//! secrets and attacker-chosen text, and must be converted through `UntrustedText` first.

use std::sync::Arc;

/// Result of checking the digital signature of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SigState {
    Valid,
    Unsigned,
    /// The file does not match its signature: it was changed after signing.
    HashMismatch,
    /// Signed, but the chain is not trusted, or is expired or revoked.
    Untrusted,
    /// Could not be checked. This is not the same as unsigned.
    #[default]
    NotChecked,
}

impl SigState {
    /// The word used in reports and in the database.
    pub fn label(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Unsigned => "unsigned",
            Self::HashMismatch => "hash_mismatch",
            Self::Untrusted => "untrusted",
            Self::NotChecked => "not_checked",
        }
    }
}

/// What is known about a program file.
#[derive(Clone, Debug, Default)]
pub struct FileFacts {
    pub sha256: Option<String>,
    pub sig: SigState,
    pub signer: Option<String>,
    /// The chain ends in a Microsoft root key. The signer *name* alone can be forged. Third-party
    /// drivers and Store apps also chain here, so this does not mean "made by Microsoft".
    pub microsoft_root: bool,
    pub original_filename: Option<String>,
    /// The WinRing0 driver lies in the same folder. Miners bundle it to tune the CPU.
    pub beside_winring0: bool,
    /// Whether programs without administrator rights can replace the file. Read from its real
    /// permissions; `None` if those can't be read.
    pub replaceable: Option<bool>,
}

/// The integrity level of a process: how much Windows lets it do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Integrity {
    Untrusted,
    Low,
    Medium,
    High,
    System,
}

impl Integrity {
    /// The level behind the number that Windows uses.
    pub fn from_rid(rid: u32) -> Self {
        match rid {
            0..=0x0FFF => Self::Untrusted,
            0x1000..=0x1FFF => Self::Low,
            0x2000..=0x2FFF => Self::Medium,
            0x3000..=0x3FFF => Self::High,
            _ => Self::System,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::System => "system",
        }
    }
}

/// The program that really started another one and named a different parent for it.
#[derive(Clone, Debug)]
pub struct Starter {
    pub name: String,
    pub path: Option<String>,
    pub file: Option<Arc<FileFacts>>,
    /// The claimed parent runs the same program, so nothing is hidden.
    pub same_program: bool,
}

/// One process, as read from Windows.
#[derive(Clone, Debug, Default)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    /// The process that really started this one, if events showed it. `ppid` can be forged.
    pub creator: Option<u32>,
    /// That process, if it isn't the parent and was still known when this one appeared.
    pub starter: Option<Arc<Starter>>,
    /// FILETIME ticks; 0 when unknown.
    pub created: i64,
    pub name: String,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    pub user: Option<String>,
    pub integrity: Option<Integrity>,
    pub file: Option<Arc<FileFacts>>,
    /// Windows refused to show its account or rights: it runs as another user or with more rights.
    pub denied: bool,
    /// `Some(false)` when the image file is gone from disk.
    pub on_disk: Option<bool>,
    /// Share of the whole CPU, 0-100.
    pub cpu_percent: f64,
    pub working_set: u64,
    pub private_bytes: u64,
    pub read_per_sec: u64,
    pub write_per_sec: u64,
    pub hard_faults_per_sec: f64,
    pub handles: u32,
    pub threads: u32,
}

/// The place from which something starts by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupKind {
    RunKey,
    RunOnceKey,
    PolicyRun,
    StartupFolder,
    Service,
    /// The DLL that a shared `svchost` loads for a service.
    ServiceDll,
    Driver,
    ScheduledTask,
    /// Registered in Windows, but left out by the Task Scheduler.
    HiddenTask,
    /// A command or script that WMI runs when something happens.
    WmiSubscription,
    /// Started in place of, or together with, another program.
    ImageHijack,
    Winlogon,
    /// A DLL that Windows loads into other programs.
    AppInit,
    LsaPackage,
    /// Runs once per user, at the first logon after a change.
    ActiveSetup,
    /// Runs before Windows has started.
    BootExecute,
    /// A class that you, not the PC, have registered.
    ComClass,
    /// The same, but it replaces a class of the PC.
    ComHijack,
    BitsJob,
    BrowserExtension,
}

impl StartupKind {
    pub const ALL: [Self; 20] = [
        Self::RunKey,
        Self::RunOnceKey,
        Self::PolicyRun,
        Self::StartupFolder,
        Self::Service,
        Self::ServiceDll,
        Self::Driver,
        Self::ScheduledTask,
        Self::HiddenTask,
        Self::WmiSubscription,
        Self::ImageHijack,
        Self::Winlogon,
        Self::AppInit,
        Self::LsaPackage,
        Self::ActiveSetup,
        Self::BootExecute,
        Self::ComClass,
        Self::ComHijack,
        Self::BitsJob,
        Self::BrowserExtension,
    ];

    /// The word used in reports and in the database.
    pub fn label(self) -> &'static str {
        match self {
            Self::RunKey => "run_key",
            Self::RunOnceKey => "runonce_key",
            Self::PolicyRun => "policy_run",
            Self::StartupFolder => "startup_folder",
            Self::Service => "service",
            Self::ServiceDll => "service_dll",
            Self::Driver => "driver",
            Self::ScheduledTask => "scheduled_task",
            Self::HiddenTask => "hidden_task",
            Self::WmiSubscription => "wmi_subscription",
            Self::ImageHijack => "image_hijack",
            Self::Winlogon => "winlogon",
            Self::AppInit => "app_init",
            Self::LsaPackage => "lsa_package",
            Self::ActiveSetup => "active_setup",
            Self::BootExecute => "boot_execute",
            Self::ComClass => "com_class",
            Self::ComHijack => "com_hijack",
            Self::BitsJob => "bits_job",
            Self::BrowserExtension => "browser_extension",
        }
    }

    /// The MITRE ATT&CK technique that uses this place.
    pub fn mitre(self) -> &'static str {
        match self {
            Self::Service | Self::ServiceDll | Self::Driver => "T1543.003",
            Self::ScheduledTask | Self::HiddenTask => "T1053.005",
            Self::WmiSubscription => "T1546.003",
            Self::ImageHijack => "T1546.012",
            Self::Winlogon => "T1547.004",
            Self::AppInit => "T1546.010",
            Self::LsaPackage => "T1547.005",
            Self::ActiveSetup => "T1547.014",
            Self::BootExecute => "T1542",
            Self::ComClass | Self::ComHijack => "T1546.015",
            Self::BitsJob => "T1197",
            Self::BrowserExtension => "T1176",
            _ => "T1547.001",
        }
    }
}

/// One thing that starts by itself, as read from Windows.
#[derive(Clone, Debug)]
pub struct RawStartup {
    pub kind: StartupKind,
    /// Registry key, folder or task path.
    pub location: String,
    pub name: String,
    pub command: String,
    /// Program that the command starts, once resolved.
    pub target: Option<String>,
    pub target_exists: Option<bool>,
    pub file: Option<Arc<FileFacts>>,
    /// `None` when Windows records no enabled/disabled state.
    pub enabled: Option<bool>,
    pub runs_as: Option<String>,
    /// When it runs, or what it may do.
    pub detail: Option<String>,
}

/// Microsoft Defender as it is now.
#[derive(Clone, Debug, Default)]
pub struct Defender {
    pub running: bool,
    pub real_time: bool,
    pub behaviour: Option<bool>,
    pub tamper: Option<bool>,
    pub signature_age_days: Option<u32>,
    /// Blocks unwanted programs. 1 is on, 2 only reports.
    pub pua: Option<u8>,
}

/// Something that Microsoft Defender was told not to scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exclusion {
    /// `path`, `process` or `extension`.
    pub kind: &'static str,
    pub value: String,
}

/// A folder that this PC shares on the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub path: String,
}

/// A root certificate that was added on this PC, not one that Windows brings along.
#[derive(Clone, Debug)]
pub struct Root {
    pub thumbprint: String,
    pub name: String,
    /// Its private key is on this PC, so programs here can make certificates that Windows trusts.
    pub private_key: bool,
    /// Added for this user only.
    pub user_only: bool,
}

/// What Windows Update knows about missing updates.
#[derive(Clone, Debug, Default)]
pub struct Updates {
    /// Title and Microsoft's severity rating, which can be empty.
    pub missing: Vec<(String, String)>,
    /// When Windows itself last looked.
    pub checked_days_ago: Option<u32>,
}

/// Kinds of security events that are read, with their event IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecKind {
    /// Defender found something (1116).
    Detection,
    /// Real-time protection was switched off (5001).
    ProtectionOff,
    /// A log was cleared (1102, 104).
    LogCleared,
    /// A service or driver was installed (7045).
    NewService,
    /// A failed logon (4625).
    FailedLogon,
    /// PowerShell code that Windows itself found suspicious (4104).
    Script,
}

/// One security event.
#[derive(Clone, Debug)]
pub struct SecEvent {
    pub kind: SecKind,
    /// UTC, checked by the collector.
    pub time: String,
    /// Threat, log, service or account name; for scripts, their text.
    pub what: String,
    /// File, command or address.
    pub detail: String,
    /// Defender: the threat is severe or high. Others: false.
    pub severe: bool,
    /// Defender: something was done about it.
    pub handled: bool,
}

/// Security settings and events. `None` always means "could not be read".
#[derive(Clone, Debug, Default)]
pub struct RawPosture {
    pub defender: Option<Defender>,
    /// Other antivirus programs that are on.
    pub other_antivirus: Vec<String>,
    pub exclusions: Option<Vec<Exclusion>>,
    /// The exclusions were put together from Defender's log, because only administrators may read them.
    pub exclusions_from_log: bool,
    /// Network type and whether the firewall is on for it.
    pub firewall: Vec<(&'static str, bool)>,
    pub uac: Option<bool>,
    /// Windows asks before a program gets administrator rights.
    pub uac_asks: Option<bool>,
    pub secure_boot: Option<bool>,
    pub memory_integrity: Option<bool>,
    pub lsa_protection: Option<bool>,
    /// Windows keeps the logon password readable in memory.
    pub plain_passwords: Option<bool>,
    /// Drive, whether it holds Windows, and whether it is encrypted.
    pub encryption: Vec<(String, bool, bool)>,
    pub remote_desktop: Option<bool>,
    /// Remote Desktop checks the user before it shows a logon screen.
    pub remote_desktop_nla: Option<bool>,
    pub smb1: Option<bool>,
    pub shares: Option<Vec<Share>>,
    pub admins: Option<Vec<String>>,
    pub updates: Option<Updates>,
    /// Address and name.
    pub hosts: Option<Vec<(String, String)>>,
    /// Where it is set, and its value.
    pub proxies: Option<Vec<(String, String)>>,
    /// Adapter and the DNS servers that were set by hand or by a program.
    pub dns: Option<Vec<(String, String)>>,
    pub roots: Option<Vec<Root>>,
    pub events: Vec<SecEvent>,
}

/// An installed program, as read from Windows.
#[derive(Clone, Debug, Default)]
pub struct RawApp {
    /// Package name or uninstall key. Stable across versions.
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `store` or `desktop`.
    pub source: &'static str,
    /// Part of Windows, or a component that other apps need.
    pub system: bool,
    pub folder: Option<String>,
    pub size_bytes: Option<u64>,
}

/// All installed programs, and when they were last used.
#[derive(Clone, Debug, Default)]
pub struct RawApps {
    pub list: Vec<RawApp>,
    /// Normalized program path, and when you last opened it yourself. `None` if not readable.
    pub opened: Option<std::collections::HashMap<String, i64>>,
}
