//! Things that start by themselves: Run keys, Startup folders, services, drivers and scheduled
//! tasks. The places that attackers like more than programs do are in `persist.rs`.

use crate::events::unescape;
use crate::reg::{Open, RegValue, find, open, subkeys, values};
use crate::util::{exists, expand_env, from_wide, wide, windows_dir};
use std::collections::{HashMap, HashSet};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ};
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TaskScheduler};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup, IShellLinkW, ShellLink};
use windows::core::{BSTR, Interface, PCWSTR};
use winsentinel_core::model::Coverage;
use winsentinel_core::raw::{RawStartup, StartupKind};

/// Finds the program that a command line starts. The boolean says whether the file exists.
pub(crate) fn resolve(command: &str) -> (Option<String>, Option<bool>) {
    let windows = windows_dir().unwrap_or_else(|| r"C:\Windows".into());
    let mut c = expand_env(command.trim());
    let quoted = c.strip_prefix('"').map(|rest| rest.split('"').next().unwrap_or(rest).to_owned());
    let is_quoted = quoted.is_some();
    c = quoted.unwrap_or(c);
    if let Some(rest) = c.strip_prefix(r"\??\") {
        c = rest.to_owned();
    }
    let lower = c.to_lowercase();
    if lower.starts_with(r"\systemroot\") {
        c = format!("{windows}{}", c.get(11..).unwrap_or(""));
    } else if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        c = format!(r"{windows}\{c}");
    }
    if is_quoted {
        return locate(&c, &windows);
    }
    // Unquoted: try each space in turn, exactly as Windows does.
    let ends = c.match_indices(' ').map(|(i, _)| i).chain([c.len()]);
    for end in ends {
        if let Some(candidate) = c.get(..end).filter(|s| !s.is_empty())
            && let (Some(path), Some(true)) = locate(candidate, &windows)
        {
            return (Some(path), Some(true));
        }
    }
    // Nothing exists. Guess where the program name ends.
    let end = c.to_lowercase().find(".exe").map_or_else(|| c.find(' ').unwrap_or(c.len()), |i| i + 4);
    locate(c.get(..end).unwrap_or(&c), &windows)
}

fn locate(program: &str, windows: &str) -> (Option<String>, Option<bool>) {
    if program.is_empty() {
        return (None, None);
    }
    let with_exe = |p: &str| [p.to_owned(), format!("{p}.exe")];
    let is_file = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.is_file());
    if program.contains('\\') || program.contains('/') || program.contains(':') {
        return match with_exe(program).into_iter().find(|p| is_file(p)) {
            Some(p) => (Some(p), Some(true)),
            None => (Some(program.to_owned()), exists(program).filter(|e| !e)),
        };
    }
    let dirs =
        [format!(r"{windows}\System32"), windows.to_owned(), format!(r"{windows}\System32\WindowsPowerShell\v1.0")];
    let path = crate::account::search_path();
    let found = dirs
        .into_iter()
        .chain(std::env::split_paths(&path).map(|p| p.to_string_lossy().into_owned()))
        .filter(|d| !d.is_empty())
        .flat_map(|d| with_exe(&format!(r"{}\{program}", d.trim_end_matches('\\'))))
        .find(|p| is_file(p));
    let ok = found.as_ref().map(|_| true);
    (found, ok)
}

/// Finds a DLL or driver that is named with or without a folder and extension.
pub(crate) fn resolve_dll(name: &str) -> (Option<String>, Option<bool>) {
    let name = expand_env(name.trim().trim_matches('"'));
    if name.is_empty() {
        return (None, None);
    }
    let full = if name.contains('\\') || name.contains('/') {
        name
    } else {
        let dll = if name.contains('.') { name } else { format!("{name}.dll") };
        format!(r"{}\System32\{dll}", windows_dir().unwrap_or_else(|| r"C:\Windows".into()))
    };
    // Paths such as `\SystemRoot\...` need the same clean-up as commands; quoted, spaces are no issue.
    resolve(&format!("\"{full}\""))
}

pub(crate) fn item(kind: StartupKind, location: String, name: String, command: String) -> RawStartup {
    let (target, target_exists) = resolve(&command);
    RawStartup { target, target_exists, ..bare(kind, location, name, command) }
}

/// An item whose command names no program.
pub(crate) fn bare(kind: StartupKind, location: String, name: String, command: String) -> RawStartup {
    RawStartup {
        kind,
        location,
        name,
        command,
        target: None,
        target_exists: None,
        file: None,
        enabled: None,
        runs_as: None,
        detail: None,
    }
}

pub(crate) fn dll_item(kind: StartupKind, location: String, name: String, dll: String) -> RawStartup {
    let (target, target_exists) = resolve_dll(&dll);
    RawStartup { target, target_exists, ..bare(kind, location, name, dll) }
}

/// Task Manager stores its on/off choice here. An odd first byte means disabled.
fn approved(root: HKEY, which: &str) -> HashMap<String, bool> {
    let path = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{which}");
    match open(root, &path) {
        Open::Key(k) => {
            values(&k).into_iter().filter_map(|v| v.data.first().map(|b| (v.name.to_lowercase(), b & 1 == 0))).collect()
        }
        _ => HashMap::new(),
    }
}

fn run_keys(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    use StartupKind::{PolicyRun, RunKey, RunOnceKey};
    const CV: &str = r"Software\Microsoft\Windows\CurrentVersion";
    const CV32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion";
    let mut denied = 0;
    let before = out.len();
    for (root, root_name) in [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")] {
        for (base, sub, kind, state) in [
            (CV, "Run", RunKey, Some("Run")),
            (CV, "RunOnce", RunOnceKey, None),
            (CV, r"Policies\Explorer\Run", PolicyRun, None),
            (CV32, "Run", RunKey, Some("Run32")),
            (CV32, "RunOnce", RunOnceKey, None),
        ] {
            let path = format!(r"{base}\{sub}");
            let key = match open(root, &path) {
                Open::Key(k) => k,
                Open::Missing => continue,
                Open::Denied => {
                    denied += 1;
                    continue;
                }
            };
            let states = state.map(|s| approved(root, s)).unwrap_or_default();
            for v in values(&key) {
                let Some(command) = v.text().filter(|c| !c.trim().is_empty()) else { continue };
                let enabled = states.get(&v.name.to_lowercase()).copied();
                out.push(RawStartup { enabled, ..item(kind, format!(r"{root_name}\{path}"), v.name, command) });
            }
        }
    }
    let n = out.len() - before;
    coverage.push(if denied == 0 {
        Coverage::partial(
            "Run keys",
            format!("{n} entries for this PC and for you. Other users' entries are not read."),
            None,
        )
    } else {
        Coverage::partial(
            "Run keys",
            format!("{n} entries; {denied} keys could not be opened."),
            Some("Run as administrator."),
        )
    });
}

/// Target and arguments of a shortcut. The shortcut is only read, never "resolved", because
/// resolving can search the disk, contact servers and rewrite the file.
fn shortcut(path: &str) -> Option<(String, String)> {
    let w = wide(path);
    let mut target = [0u16; 1024];
    let mut args = [0u16; 4096];
    // SAFETY: all callers prepare COM first; `w` is NUL-terminated; the output
    // slices are valid; a null find-data pointer is allowed.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        link.cast::<IPersistFile>().ok()?.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
        link.GetPath(&mut target, std::ptr::null_mut(), 0).ok()?;
        link.GetArguments(&mut args).ok()?;
    }
    Some((from_wide(&target), from_wide(&args)))
}

/// The program behind a shortcut.
pub(crate) fn shortcut_target(path: &str) -> Option<String> {
    shortcut(path).map(|(target, _)| target).filter(|t| !t.is_empty())
}

fn folders(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    let mut problems = 0;
    let before = out.len();
    for (id, root) in [(FOLDERID_Startup, HKEY_CURRENT_USER), (FOLDERID_CommonStartup, HKEY_LOCAL_MACHINE)] {
        if root == HKEY_CURRENT_USER && !crate::account::signed_in() {
            continue; // Reported once for all checks.
        }
        let Some(dir) = crate::account::folder(&id) else {
            problems += 1;
            continue;
        };
        let states = approved(root, "StartupFolder");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            problems += 1;
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = entry.path().to_string_lossy().into_owned();
            let command = if name.to_lowercase().ends_with(".lnk") {
                match shortcut(&path) {
                    Some((target, args)) if !target.is_empty() => format!("\"{target}\" {args}").trim_end().to_owned(),
                    _ => {
                        problems += 1;
                        format!("\"{path}\"")
                    }
                }
            } else {
                format!("\"{path}\"")
            };
            let enabled = states.get(&name.to_lowercase()).copied();
            out.push(RawStartup { enabled, ..item(StartupKind::StartupFolder, dir.clone(), name, command) });
        }
    }
    let n = out.len() - before;
    coverage.push(if problems == 0 {
        Coverage::ok("Startup folders", format!("{n} entries."))
    } else {
        Coverage::partial(
            "Startup folders",
            format!("{n} entries; {problems} folders or shortcuts could not be read."),
            None,
        )
    });
}

/// How a service or driver starts, from its `Start` value.
fn start_label(start: u32) -> Option<&'static str> {
    Some(match start {
        0 | 1 => "at boot",
        2 => "automatic",
        3 => "on demand",
        _ => return None, // Disabled.
    })
}

fn services(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    const BASE: &str = r"SYSTEM\CurrentControlSet\Services";
    const DRIVER: u32 = 0x0B; // Kernel, file system or recogniser.
    const WIN32_SERVICE: u32 = 0x30;
    /// A copy that Windows makes for each logon, with a new name every time.
    const USER_INSTANCE: u32 = 0x80;
    let Open::Key(root) = open(HKEY_LOCAL_MACHINE, BASE) else {
        coverage.push(Coverage::skipped(
            "services and drivers",
            "The service list could not be opened.",
            Some("Run as administrator."),
        ));
        return;
    };
    let (mut services, mut drivers, mut denied) = (0, 0, 0);
    for name in subkeys(&root) {
        let key = match open(root.raw(), &name) {
            Open::Key(k) => k,
            Open::Missing => continue,
            Open::Denied => {
                denied += 1;
                continue;
            }
        };
        let vals = values(&key);
        let number = |n: &str| find(&vals, n).and_then(RegValue::dword);
        let text = |n: &str| find(&vals, n).and_then(RegValue::text).filter(|t| !t.trim().is_empty());
        let (Some(start), Some(kind)) = (number("Start").and_then(start_label), number("Type")) else { continue };
        let location = format!(r"HKLM\{BASE}\{name}");
        let detail = Some(format!("starts {start}"));
        if kind & DRIVER != 0 {
            // Without a path, Windows looks for the driver in its own folder.
            let command = text("ImagePath").unwrap_or_else(|| format!(r"System32\drivers\{name}.sys"));
            drivers += 1;
            out.push(RawStartup { detail, ..dll_item(StartupKind::Driver, location, name, command) });
            continue;
        }
        if kind & WIN32_SERVICE == 0 || kind & USER_INSTANCE != 0 {
            continue;
        }
        let Some(command) = text("ImagePath") else { continue };
        let runs_as = text("ObjectName");
        services += 1;
        let hosted = command.to_lowercase().contains("svchost.exe");
        let base = item(StartupKind::Service, location.clone(), name.clone(), command);
        out.push(RawStartup { runs_as: runs_as.clone(), detail: detail.clone(), ..base });
        if !hosted {
            continue;
        }
        let dll = match open(key.raw(), "Parameters") {
            Open::Key(k) => find(&values(&k), "ServiceDll").and_then(RegValue::text),
            _ => None,
        };
        if let Some(dll) = dll.or_else(|| text("ServiceDll")).filter(|d| !d.trim().is_empty()) {
            let base = dll_item(StartupKind::ServiceDll, format!(r"{location}\Parameters"), name, dll);
            out.push(RawStartup { runs_as, detail, ..base });
        }
    }
    let detail = format!("{services} services and {drivers} drivers that can start.");
    coverage.push(if denied == 0 {
        Coverage::ok("services and drivers", detail)
    } else {
        Coverage::partial(
            "services and drivers",
            format!("{detail} {denied} could not be opened."),
            Some("Run as administrator."),
        )
    });
}

/// Text of the first `<tag>` element. Task XML is normalised by the Task Scheduler.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let rest = xml.get(start..)?;
    rest.get(..rest.find(&format!("</{tag}>"))?)
}

/// When a task runs, in one word per kind of trigger.
fn task_triggers(xml: &str) -> String {
    const KINDS: [(&str, &str); 9] = [
        ("<BootTrigger", "boot"),
        ("<LogonTrigger", "logon"),
        ("<SessionStateChangeTrigger", "unlock"),
        ("<IdleTrigger", "idle"),
        ("<EventTrigger", "event"),
        ("<RegistrationTrigger", "creation"),
        ("<CalendarTrigger", "schedule"),
        ("<TimeTrigger", "time"),
        ("<WnfStateChangeTrigger", "system state"),
    ];
    let triggers = element(xml, "Triggers").unwrap_or("");
    let found: Vec<&str> = KINDS.iter().filter(|(tag, _)| triggers.contains(tag)).map(|(_, name)| *name).collect();
    if found.is_empty() { "runs only when asked".into() } else { format!("runs at: {}", found.join(", ")) }
}

enum Action {
    Command(String),
    /// A COM class that runs inside the Task Scheduler's host process.
    Class(String),
}

fn task_actions(xml: &str) -> Vec<Action> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(exec) = element(rest, "Exec") {
        if let Some(cmd) = element(exec, "Command") {
            let cmd = unescape(cmd);
            let cmd = cmd.trim().trim_matches('"');
            let args = element(exec, "Arguments").map(unescape).unwrap_or_default();
            out.push(Action::Command(format!("\"{cmd}\" {}", args.trim()).trim_end().to_owned()));
        }
        let Some((_, after)) = rest.split_once("</Exec>") else { break };
        rest = after;
    }
    let mut rest = xml;
    while let Some(handler) = element(rest, "ComHandler") {
        if let Some(id) = element(handler, "ClassId") {
            out.push(Action::Class(unescape(id).trim().to_owned()));
        }
        let Some((_, after)) = rest.split_once("</ComHandler>") else { break };
        rest = after;
    }
    out
}

/// The account a task runs as, with "(highest)" when it asks for administrator rights.
fn task_account(xml: &str) -> Option<String> {
    let principals = element(xml, "Principals")?;
    // `<Principal id="...">` has attributes, so look inside the parent element.
    let who = element(principals, "UserId").or_else(|| element(principals, "GroupId")).map(unescape)?;
    let highest = element(principals, "RunLevel") == Some("HighestAvailable");
    Some(if highest { format!("{who} (highest)") } else { who })
}

/// Number of tasks, how many could not be read, and all task paths in lower case.
fn tasks(out: &mut Vec<RawStartup>) -> windows::core::Result<(usize, usize, HashSet<String>)> {
    // SAFETY: COM is initialised on this thread by `collect`. All calls below only read, and the
    // smart pointers release the objects.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let none = VARIANT::default();
        service.Connect(&none, &none, &none, &none)?;
        let mut stack: Vec<ITaskFolder> = vec![service.GetFolder(&BSTR::from("\\"))?];
        let (mut total, mut problems) = (0, 0);
        let mut paths = HashSet::new();
        while let Some(folder) = stack.pop() {
            if let Ok(subs) = folder.GetFolders(0) {
                for i in 1..=subs.Count().unwrap_or(0) {
                    match subs.get_Item(&VARIANT::from(i)) {
                        Ok(f) => stack.push(f),
                        Err(_) => problems += 1,
                    }
                }
            }
            let Ok(list) = folder.GetTasks(TASK_ENUM_HIDDEN.0) else {
                problems += 1;
                continue;
            };
            for i in 1..=list.Count().unwrap_or(0) {
                total += 1;
                let Ok(task) = list.get_Item(&VARIANT::from(i)) else {
                    problems += 1;
                    continue;
                };
                let Ok(path) = task.Path().map(|p| p.to_string()) else {
                    problems += 1;
                    continue;
                };
                paths.insert(path.to_lowercase());
                let Ok(xml) = task.Xml().map(|x| x.to_string()) else {
                    problems += 1;
                    continue;
                };
                let enabled = task.Enabled().ok().map(|b| b.as_bool());
                let runs_as = task_account(&xml);
                let detail = task_triggers(&xml);
                for action in task_actions(&xml) {
                    let name = path.rsplit('\\').next().unwrap_or(&path).to_owned();
                    let base = match action {
                        Action::Command(c) => item(StartupKind::ScheduledTask, path.clone(), name, c),
                        Action::Class(id) => {
                            let place = || (StartupKind::ScheduledTask, path.clone(), name.clone());
                            let (kind, folder, title) = place();
                            crate::persist::class_item(kind, folder, title, &id).unwrap_or_else(|| {
                                let (kind, folder, title) = place();
                                bare(kind, folder, title, format!("COM class {id}"))
                            })
                        }
                    };
                    out.push(RawStartup { enabled, runs_as: runs_as.clone(), detail: Some(detail.clone()), ..base });
                }
            }
        }
        Ok((total, problems, paths))
    }
}

/// `elevated` only affects the coverage note: without admin, Windows hides some tasks silently.
pub fn collect(elevated: bool) -> (Vec<RawStartup>, Vec<Coverage>) {
    let (mut out, mut coverage) = (Vec::new(), Vec::new());
    crate::util::init_com();
    run_keys(&mut out, &mut coverage);
    folders(&mut out, &mut coverage);
    services(&mut out, &mut coverage);
    let before = out.len();
    coverage.push(match tasks(&mut out) {
        Ok((total, problems, paths)) => {
            let n = out.len() - before;
            let mut detail = format!("{n} actions of {total} visible tasks; {problems} could not be read.");
            if elevated {
                // Only administrators see every task here, so only then does a difference mean something.
                detail.push_str(&format!(" {}", crate::persist::hidden_tasks(&paths, &mut out)));
            }
            if elevated && problems == 0 {
                Coverage::ok("scheduled tasks", detail)
            } else if elevated {
                Coverage::partial("scheduled tasks", detail, None)
            } else {
                Coverage::partial(
                    "scheduled tasks",
                    format!("{detail} Windows hides some tasks from standard users."),
                    Some("Run as administrator."),
                )
            }
        }
        Err(e) => Coverage::skipped("scheduled tasks", format!("Windows error {:#010x}", e.code().0), None),
    });
    crate::persist::collect(elevated, &mut out, &mut coverage);
    crate::browser::collect(&mut out, &mut coverage);
    (out, coverage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_commands() {
        let win = windows_dir().unwrap();
        let cmd = format!(r"{win}\System32\cmd.exe").to_lowercase();
        for c in [
            r#""%SystemRoot%\System32\cmd.exe" /c x"#,
            r"%SystemRoot%\System32\cmd.exe /c x",
            r"\SystemRoot\System32\cmd.exe",
            r"system32\cmd.exe -k",
            r"\??\C:\Windows\System32\cmd.exe",
            "cmd /c x",
        ] {
            let (path, ok) = resolve(c);
            assert_eq!((path.map(|p| p.to_lowercase()), ok), (Some(cmd.clone()), Some(true)), "{c}");
        }
        let (path, ok) = resolve(r"C:\no such folder\my app.exe -x");
        assert_eq!((path.as_deref(), ok), (Some(r"C:\no such folder\my app.exe"), Some(false)));
        assert_eq!(resolve("no-such-program-here"), (None, None));
        for d in
            ["kerberos", "kerberos.dll", r"%SystemRoot%\System32\kerberos.dll", r"\SystemRoot\System32\kerberos.dll"]
        {
            let (path, ok) = resolve_dll(d);
            assert!(
                path.is_some_and(|p| p.to_lowercase().ends_with(r"system32\kerberos.dll")) && ok == Some(true),
                "{d}"
            );
        }
    }

    #[test]
    fn reads_task_xml() {
        let xml = r#"<Task><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
            <Principals><Principal id="A"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
            <Actions><Exec><Command>"C:\a b\x.exe"</Command><Arguments>/q &amp; y</Arguments></Exec>
            <Exec><Command>z.exe</Command></Exec></Actions></Task>"#;
        let commands = |xml: &str| -> Vec<String> {
            task_actions(xml)
                .into_iter()
                .map(|a| match a {
                    Action::Command(c) => c,
                    Action::Class(c) => format!("class {c}"),
                })
                .collect()
        };
        assert_eq!(commands(xml), [r#""C:\a b\x.exe" /q & y"#, r#""z.exe""#]);
        assert_eq!(task_account(xml).as_deref(), Some("S-1-5-18 (highest)"));
        assert_eq!(task_triggers(xml), "runs at: logon");
        assert_eq!(task_triggers("<Task><Triggers></Triggers></Task>"), "runs only when asked");
        let com = "<Actions><ComHandler><ClassId>{A-1}</ClassId><Data>x</Data></ComHandler></Actions>";
        assert_eq!(commands(com), ["class {A-1}"]);
    }

    #[test]
    fn reads_this_pc() {
        let (items, coverage) = collect(false);
        for kind in [StartupKind::Service, StartupKind::ServiceDll, StartupKind::Driver, StartupKind::Winlogon] {
            assert!(items.iter().any(|i| i.kind == kind), "{kind:?}");
        }
        assert_eq!(coverage.len(), 9, "{coverage:?}");
        assert!(coverage.iter().all(|c| c.status != winsentinel_core::model::CoverageStatus::Skipped), "{coverage:?}");
    }
}
