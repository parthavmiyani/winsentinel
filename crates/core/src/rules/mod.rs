//! Detection rules. `RULES` holds the text shown to the user; docs/DETECTIONS.md records how an
//! attacker would evade each one, and a test keeps the two in step.

pub mod bloat;
pub mod monitor;
pub mod network;
pub mod performance;
pub mod process;
pub mod security;
pub mod startup;

use crate::allow::AllowList;
use crate::cmdline;
use crate::model::Evidence;
use crate::paths::{self, Location, SystemPaths};
use crate::raw::{FileFacts, SigState};
use crate::score::Signal;

/// The text of a rule. Its logic is in the module of its area.
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub innocent: &'static str,
    pub next: &'static str,
}

/// Short form for the table below: ID, title, harmless explanation, next step.
const fn r(id: &'static str, title: &'static str, innocent: &'static str, next: &'static str) -> Rule {
    Rule { id, title, innocent, next }
}

const CHECK_FILE: &str = "Check who installed the file and when. If you don't recognise it, run a Defender custom scan on it before opening it.";
const CHECK_PARENT: &str = "Look at the parent process and the full command. If you didn't start it, disconnect from the network and run a full Defender scan.";

const CHECK_NET: &str = "Check that you know the program and the destination. If not, disconnect from the network and run a Defender custom scan on the file.";

/// The rule for programs that only stand out when all areas are taken together.
pub(crate) const MULTI: &str = "MULTI-AREA";

/// All rules that work with signals. Performance rules bring their own text.
pub static RULES: &[Rule] = &[
    r(
        "PROC-MASQ-PATH",
        "Windows system name running from the wrong folder",
        "Some installers and sandboxes carry their own copy of a Windows program.",
        CHECK_FILE,
    ),
    r(
        "PROC-MASQ-NAME",
        "Name imitates a Windows system program",
        "An unrelated program may simply have a similar name.",
        CHECK_FILE,
    ),
    r(
        "PROC-MASQ-TEXT",
        "File name or folder is built to mislead",
        "Rarely innocent. A badly named download can have two extensions.",
        CHECK_FILE,
    ),
    r(
        MULTI,
        "Weak signs in several areas add up for one program",
        "Small developer tools often have no signature, start with Windows and use the network. Then it is harmless.",
        CHECK_FILE,
    ),
    r("PROC-RENAMED", "Renamed Windows tool", "A few products ship a renamed copy of a Windows tool.", CHECK_PARENT),
    r(
        "PROC-PARENT-SYS",
        "System process has an unexpected parent",
        "The parent may have been restarted by an update.",
        CHECK_PARENT,
    ),
    r(
        "PROC-PARENT-FAKE",
        "Process hides who started it",
        "Some launchers, sandboxes and debuggers choose another parent on purpose.",
        CHECK_PARENT,
    ),
    r(
        "PROC-PARENT-DOC",
        "Document or browser program started a command shell",
        "Add-ins, developer macros and browser helper apps do this.",
        CHECK_PARENT,
    ),
    r(
        "PROC-PRIV-PATH",
        "Privileged process runs from a folder you can write to",
        "Developers often run their own tools as administrator, and some updaters do this too.",
        "Any program running as you could replace this file and gain admin rights. Move the program to Program Files or run it without admin rights.",
    ),
    r(
        "PROC-NOIMAGE",
        "Program file is missing from disk while running",
        "The program was probably updated or uninstalled while running.",
        "Restart the program. If it comes back with its file still missing, investigate it.",
    ),
    r(
        "PROC-CPU",
        "Unverified program is using a lot of CPU",
        "Your own builds, tests and local servers look exactly like this.",
        "Check that you know the program. Scan again in a few minutes to see whether the load lasts.",
    ),
    r(
        "PROC-FAKE-SYS",
        "Fake Windows system program",
        "None that is common. Real Windows files are always signed.",
        CHECK_PARENT,
    ),
    r(
        "PROC-MINER-KIT",
        "Driver used by miners next to an unsigned program",
        "Fan-control, RGB and hardware-monitoring tools bundle the same driver.",
        CHECK_FILE,
    ),
    r("SIG-UNSIGNED", "Unsigned program", "Most developer tools and your own builds are unsigned.", CHECK_FILE),
    r(
        "SIG-MISMATCH",
        "File was changed after it was signed",
        "Rarely, a patcher or a damaged disk causes this.",
        "Reinstall the program from its official source and run a Defender scan.",
    ),
    r(
        "SIG-UNTRUSTED",
        "Signature is not trusted",
        "Self-signed developer tools and old software with an expired certificate cause this.",
        CHECK_FILE,
    ),
    r(
        "LOC-WRITABLE",
        "Program runs from an unusual, easily written folder",
        "Installers, updaters and developer tools run from here for a short time.",
        CHECK_FILE,
    ),
    r(
        "CMD-PS-ENC",
        "Encoded PowerShell command",
        "IDEs, AI agents and management tools encode commands to avoid quoting problems.",
        "Read the decoded text in the evidence. If it isn't from a tool you use, look at the parent process.",
    ),
    r("CMD-PS-HIDDEN", "PowerShell started quietly", "Many installers and developer tools do this.", CHECK_PARENT),
    r(
        "CMD-PS-CRADLE",
        "PowerShell downloads and runs code",
        "Official one-line installers for developer tools work this way.",
        CHECK_PARENT,
    ),
    r(
        "CMD-PS-UNPACK",
        "PowerShell unpacks and runs hidden data",
        "Some deployment tools pack their scripts this way.",
        CHECK_PARENT,
    ),
    r(
        "CMD-TAMPER",
        "Command tampers with Windows protection",
        "Some developers exclude build folders from Defender on purpose.",
        "Check Defender's exclusions and protection status now in Windows Security.",
    ),
    r(
        "CMD-LOLBIN",
        "Windows tool used in a way attackers like",
        "Installers and old admin scripts sometimes use these tools.",
        CHECK_PARENT,
    ),
    r(
        "CMD-MINER",
        "Cryptocurrency miner options",
        "You may be running a miner yourself.",
        "If you don't mine, disconnect from the network and run a full Defender scan.",
    ),
    r(
        "START-SCRIPT",
        "Script host starts automatically",
        "Some vendors and developers start small scripts at logon.",
        "Open the script and check what it does.",
    ),
    r(
        "START-MISSING",
        "Startup entry points to a missing file that could be planted",
        "Usually left behind by an uninstalled program.",
        "Remove the leftover entry, because any program running as you could put a file there and have it start.",
    ),
    r(
        "START-UNQUOTED",
        "Service path has spaces but no quotes",
        "Common vendor mistake. By default only administrators can exploit it.",
        "Report it to the vendor, or quote the path in a later fix script.",
    ),
    r(
        "START-PRIV-PATH",
        "Privileged startup item in a folder you can write to",
        "Some developer tools and updaters install services in the user profile.",
        "Any program running as you could replace this file and gain system rights. Reinstall the product for all users.",
    ),
    r(
        "START-DRIVER-STORE",
        "Any program can replace files in the Windows driver folder",
        "A driver tool or a clean-up command may have loosened the permissions by mistake.",
        "Do not delete anything there. Restore the permissions so that only Windows can write, and find out which driver tool was used around that time.",
    ),
    r(
        "START-WMI",
        "WMI starts a command when something happens",
        "Some management tools and hardware makers use this.",
        "Malware likes this place because few people look there. Find out which program made it before you remove it.",
    ),
    r(
        "START-HIJACK",
        "Another program is started in place of the original",
        "Developer tools replace Task Manager or Notepad this way.",
        "If you did not set this up yourself, treat it as an attack: run a Microsoft Defender Offline scan.",
    ),
    r(
        "START-WINLOGON",
        "The Windows logon starts an extra or different program",
        "Kiosk PCs and some remote control tools change this.",
        "If you did not set this up yourself, run a Microsoft Defender Offline scan.",
    ),
    r(
        "START-INJECT",
        "A DLL is loaded into other programs",
        "Old security, accessibility and graphics tools use this.",
        CHECK_FILE,
    ),
    r(
        "START-LSA",
        "Extra component in the Windows logon process",
        "Fingerprint readers, smart cards and password filters add one.",
        "It can see passwords. Check which product installed it.",
    ),
    r(
        "START-BOOT",
        "A command runs before Windows has started",
        "Disk tools and some antivirus programs use this once.",
        "Check which program added it. Normally only the disk check is listed.",
    ),
    r(
        "START-HIDDEN",
        "A scheduled task is hidden from the Task Scheduler",
        "A task that a Windows upgrade or an uninstalled program left behind, or a damaged one.",
        "Malware hides tasks this way. Run a Microsoft Defender Offline scan.",
    ),
    r(
        "START-COM",
        "A Windows component is replaced for your account only",
        "Per-user installs of OneDrive, Teams and similar programs do this.",
        CHECK_FILE,
    ),
    r("START-BITS", "A background download starts a program when it ends", "Some updaters do this.", CHECK_FILE),
    r(
        "START-EXTENSION",
        "Browser extension from outside the store",
        "Download managers, password managers and your own test extensions do this.",
        "Remove it in the browser if you do not use it. It can read what you see and type on websites.",
    ),
    r(
        "START-DRIVER",
        "Driver that attackers use to get full control",
        "Fan-control, RGB and overclocking tools bring the same drivers.",
        "If you do not use such a tool, find out which program installed it.",
    ),
    r("START-NEW", "New startup entry", "You or an update installed something.", "Check that you know what added it."),
    r(
        "START-REPLACED",
        "A startup file was replaced by one from another maker",
        "The product was sold or changed its certificate.",
        CHECK_FILE,
    ),
    r(
        "SEC-DEFENDER",
        "Virus protection is off",
        "It is off for a short time during an update or when you switched it off.",
        "Switch it on in Windows Security. If it goes off again, run a Microsoft Defender Offline scan.",
    ),
    r(
        "SEC-TAMPER",
        "Tamper protection is off",
        "Some tools ask you to switch it off.",
        "Switch it on in Windows Security, under virus and threat protection settings.",
    ),
    r(
        "SEC-SIGNATURES",
        "Virus definitions are old",
        "The PC was off or offline.",
        "Open Windows Security and look for protection updates.",
    ),
    r(
        "SEC-EXCLUSION",
        "Something is excluded from virus checks",
        "Developers exclude build folders to save time, and some installers add their own folder.",
        "If you did not add it, remove it in Windows Security and scan that place with Defender.",
    ),
    r("SEC-FIREWALL", "Firewall is off", "Another firewall may have taken over.", "Switch it on in Windows Security."),
    r(
        "SEC-UAC",
        "Programs get administrator rights without asking",
        "Some old programs or tuning guides ask for this.",
        "Set User Account Control back to its default.",
    ),
    r(
        "SEC-BOOT",
        "Secure Boot is off",
        "It is often switched off to install another system, or was never switched on.",
        "Switch it on in the UEFI settings. If the drive is encrypted, have the recovery key ready first.",
    ),
    r(
        "SEC-MEMORY",
        "Memory integrity is off",
        "An old driver may not support it.",
        "Switch it on in Windows Security, under device security.",
    ),
    r(
        "SEC-LSA",
        "Protection of logon data is off",
        "Old smart card or VPN software may not support it.",
        "Switch it on in Windows Security, under device security.",
    ),
    r(
        "SEC-PASSWORDS",
        "Windows keeps your password readable in memory",
        "Rarely innocent. It is a leftover for very old servers.",
        "Set UseLogonCredential back to 0, change your password and run a full Defender scan.",
    ),
    r(
        "SEC-ENCRYPTION",
        "Windows drive is not encrypted",
        "On a desktop PC at home the risk is smaller.",
        "Switch on BitLocker or device encryption, and store the recovery key somewhere else.",
    ),
    r(
        "SEC-RDP",
        "Remote Desktop is on",
        "You may use it yourself.",
        "Switch it off if you do not use it. Never open it to the internet.",
    ),
    r(
        "SEC-SMB1",
        "Outdated file sharing is on",
        "Very old network drives and printers need it.",
        "Remove SMB 1.0/CIFS File Sharing Support from the Windows features.",
    ),
    r(
        "SEC-SHARE",
        "Folder is shared on the network",
        "You may have shared it on purpose.",
        "Stop sharing it if you do not need it, and check who may write to it.",
    ),
    r(
        "SEC-UPDATES",
        "Windows updates are missing",
        "They may be waiting for a restart.",
        "Open Windows Update and install them.",
    ),
    r(
        "SEC-ROOT",
        "Extra root certificates",
        "Developer tools, driver installers, VPNs and antivirus programs add their own.",
        "Remove the ones whose program you no longer use, with certlm.msc or certmgr.msc.",
    ),
    r(
        "SEC-HOSTS",
        "Hosts file redirects names",
        "Ad blockers, developer tools and some installers add entries.",
        "Open C:\\Windows\\System32\\drivers\\etc\\hosts and check that you know each entry.",
    ),
    r(
        "SEC-PROXY",
        "Web traffic goes through a proxy",
        "Company networks, VPNs and debugging tools set one.",
        "If you do not know it, switch it off in the proxy settings and look for the program that set it.",
    ),
    r(
        "SEC-DNS",
        "Unusual DNS server",
        "VPNs, companies and internet providers have their own.",
        "If you do not know it, set the adapter back to automatic.",
    ),
    r(
        "SEC-CHANGED",
        "A security setting was changed",
        "You or a program you installed did it.",
        "If it was not you, set it back and look at what was started just before.",
    ),
    r(
        "EVT-DEFENDER",
        "Defender found malware",
        "Security tools, cracks and even source code with malware patterns are flagged too.",
        "Open Windows Security, protection history, and check that it was removed. If it was not, run a Microsoft Defender Offline scan.",
    ),
    r(
        "EVT-OFF",
        "Virus protection was switched off for a time",
        "You or an installer did it.",
        "If it was not you, run a Microsoft Defender Offline scan.",
    ),
    r(
        "EVT-CLEARED",
        "An event log was cleared",
        "Cleaning tools do this too.",
        "If you did not do it, treat it as an attempt to hide something and run a full Defender scan.",
    ),
    r(
        "EVT-SERVICE",
        "Unusual service or driver was installed",
        "Hardware and developer tools sometimes install from your profile.",
        CHECK_FILE,
    ),
    r(
        "EVT-LOGON",
        "Many failed logons",
        "A saved old password on another device or in a task does this.",
        "Check where they come from. Make sure that Remote Desktop and shares cannot be reached from the internet.",
    ),
    r(
        "EVT-SCRIPT",
        "Suspicious PowerShell code was run",
        "Installers, developer tools and AI agents run code like this.",
        "Read the code in the evidence. If you do not know it, run a full Defender scan.",
    ),
    r(
        "BLOAT-APPS",
        "Programs you may not need are running",
        "You may be using them.",
        "Uninstall what you do not use, in Settings, Apps. The report lists the cost of each.",
    ),
    r(
        "BLOAT-STARTUP",
        "Unused programs start with Windows",
        "A program can be useful without being opened, for example a mouse driver.",
        "Switch them off in Task Manager, Startup apps. You can still open them by hand.",
    ),
    r(
        "BLOAT-UPDATERS",
        "Many separate updaters",
        "Each browser and maker brings its own. They keep programs safe.",
        "Uninstall programs you no longer use. Do not switch off the updaters of programs that you keep.",
    ),
    r(
        "APP-CRACK",
        "Cracked or repacked software",
        "The name alone does not prove that it is harmful.",
        "Uninstall it and run a Microsoft Defender Offline scan. Do not give such installers administrator rights.",
    ),
    r(
        "NET-MINER",
        "Program talks to a cryptocurrency mining pool",
        "You may be mining yourself, or only have opened the pool's website.",
        "If you don't mine, disconnect from the network and run a full Defender scan.",
    ),
    r(
        "NET-BEACON",
        "Program contacts the same address at regular intervals",
        "Updaters, chat apps, sync tools and your own scripts and servers do this too.",
        CHECK_NET,
    ),
    r(
        "NET-TOOL",
        "Windows tool connects to the internet",
        "Installers, admin scripts and certificate checks sometimes do this.",
        CHECK_PARENT,
    ),
    r(
        "NET-DIRECT-IP",
        "Program connects to an address without looking up a name",
        "Games, VPNs, video calls and peer-to-peer programs do this.",
        CHECK_NET,
    ),
    r(
        "NET-LISTEN",
        "Unverified program accepts connections from the network",
        "Local development servers and databases often listen on all networks by default.",
        "If only this PC needs it, set it to listen on 127.0.0.1. If you don't know the program, check who installed it.",
    ),
    r(
        "NET-UPLOAD",
        "Unusually large upload",
        "Backups, cloud sync, video calls and pushing code or images do this.",
        CHECK_NET,
    ),
    r("NET-RARE", "Destination never seen before", "New versions and new features use new servers.", CHECK_NET),
    r(
        "NET-DNS-TUNNEL",
        "Many long, unique names looked up below one domain",
        "Security products and content networks encode data in names as well.",
        CHECK_NET,
    ),
    r(
        "LOG-EVENTS",
        "Event collection was interrupted",
        "Another tool may have closed the event session, or Windows ran out of resources.",
        "If you didn't do it yourself, look at what was started just before and run a Defender scan.",
    ),
    r(
        "LOG-GAP",
        "Monitoring was interrupted",
        "A crash, a forced sign-out or a clock correction causes this too.",
        "If you didn't stop it yourself, look at what was started just before the gap and run a Defender scan.",
    ),
    r(
        "LOG-CHAIN",
        "The monitoring log was changed",
        "You may have edited, moved or deleted log files yourself.",
        "If you didn't touch the files, treat this as tampering: run a Microsoft Defender Offline scan.",
    ),
];

/// The rule with this ID.
pub fn catalog(id: &str) -> &'static Rule {
    static UNKNOWN: Rule = r("UNKNOWN", "Unclassified signal", "Unknown.", "Review the evidence.");
    RULES.iter().find(|r| r.id == id).unwrap_or(&UNKNOWN)
}

/// What every rule needs to know: the folders of Windows, the trusted programs and the time.
pub struct Context<'a> {
    pub sys: &'a SystemPaths,
    pub allow: &'a AllowList,
    pub now: &'a str,
}

/// Whether programs without administrator rights can replace this file: from its real permissions,
/// or guessed from the folder if those are unknown.
pub(crate) fn replaceable(path: &str, file: Option<&FileFacts>, ctx: &Context<'_>) -> bool {
    file.and_then(|f| f.replaceable).unwrap_or_else(|| paths::classify(path, ctx.sys).user_writable())
}

/// Signature and location signals: "what is this file", not "what does it do".
/// Returns the signals and how many the allowlist silenced.
pub(crate) fn identity_signals(path: &str, file: Option<&FileFacts>, ctx: &Context<'_>) -> (Vec<Signal>, u32) {
    let mut out = Vec::new();
    let loc = paths::classify(path, ctx.sys);
    let sig = file.map_or(SigState::NotChecked, |f| f.sig);
    match sig {
        // Never silenced by the allowlist: a changed file is not the file you allowed.
        SigState::HashMismatch => {
            let s = Signal::new("SIG-MISMATCH", 75, "The file no longer matches its digital signature.");
            return (vec![s.mitre("T1554")], 0);
        }
        SigState::Unsigned if loc != Location::WindowsApps => {
            out.push(Signal::new("SIG-UNSIGNED", 12, "The program has no digital signature."));
        }
        SigState::Untrusted => {
            let s =
                Signal::new("SIG-UNTRUSTED", 25, "The program is signed, but Windows does not trust the certificate.");
            out.push(s.mitre("T1553.002"));
        }
        _ => {}
    }
    let weight = match (loc, sig == SigState::Valid) {
        (Location::Temp | Location::Downloads, false) => 22,
        (Location::Public | Location::Network, false) => 28,
        (Location::Public, true) => 15,
        (Location::Temp | Location::Downloads | Location::Network, true) => 6,
        (Location::AppData | Location::ProgramData, false) => 8,
        // Such as `C:\Tools`: harmless by itself, but not a protected place either.
        (Location::ProgramFiles | Location::Windows | Location::Other, false)
            if file.and_then(|f| f.replaceable) == Some(true) =>
        {
            8
        }
        _ => 0,
    };
    if weight > 0 {
        out.push(Signal::new("LOC-WRITABLE", weight, format!("It runs from this kind of folder: {}.", loc.label())));
    }
    if !out.is_empty() && file.is_some_and(|f| ctx.allow.matches(path, f)) {
        let n = u32::try_from(out.len()).unwrap_or(u32::MAX);
        return (Vec::new(), n);
    }
    (out, 0)
}

/// The program's real identity: its original file name if that is a known Windows tool (which
/// exposes a renamed copy), otherwise its current name.
pub(crate) fn effective_stem(name: &str, file: Option<&FileFacts>) -> String {
    file.and_then(|f| f.original_filename.as_deref())
        .map(|o| paths::stem(o.to_lowercase().trim_end_matches(".mui")))
        .filter(|s| cmdline::LOLBINS.contains(&s.as_str()))
        .unwrap_or_else(|| paths::stem(name))
}

/// What the command line says, as signals. Decoded scripts become evidence.
pub(crate) fn command_signals(program: &str, cmd: &str, ctx: &Context<'_>) -> Vec<Signal> {
    cmdline::analyze(program, cmd, ctx.sys)
        .into_iter()
        .map(|h| {
            let s = Signal::new(h.rule, h.weight, h.reason).mitre(h.mitre);
            match &h.decoded {
                Some(d) => s.with(Evidence::text("decoded_command", d)),
                None => s,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_documents_its_evasion() {
        let doc = include_str!("../../../../docs/DETECTIONS.md");
        for id in RULES.iter().map(|r| r.id).chain(performance::IDS.iter().copied()) {
            assert!(doc.contains(&format!("| {id} |")), "{id} is missing from DETECTIONS.md");
        }
    }
}
