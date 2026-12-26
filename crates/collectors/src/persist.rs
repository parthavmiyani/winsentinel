//! Startup places that programs rarely use and attackers like: WMI, debugger hijacks, Winlogon,
//! DLLs loaded into other programs, logon packages, per-user COM classes and BITS jobs.

use crate::reg::{Open, RegValue, find, open, subkeys, value, values};
use crate::startup::{bare, dll_item, item};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use windows::Win32::Networking::BackgroundIntelligentTransferService::{
    BG_JOB_ENUM_ALL_USERS, BackgroundCopyManager, IBackgroundCopyJob, IBackgroundCopyJob2, IBackgroundCopyManager,
};
use windows::Win32::System::Com::{CLSCTX_LOCAL_SERVER, CoCreateInstance, CoTaskMemFree};
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::core::{Interface, PWSTR};
use winsentinel_core::model::Coverage;
use winsentinel_core::raw::{RawStartup, StartupKind};
use winsentinel_core::taskcache::{self, Action};

const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const NT32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion";
const ADMIN: Option<&str> = Some("Run as administrator.");

/// Reads all places listed above.
pub fn collect(elevated: bool, out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    registry_places(out, coverage);
    com_classes(out, coverage);
    let before = out.len();
    coverage.push(match subscriptions(out) {
        Ok(ignored) => Coverage::ok(
            "WMI subscriptions",
            format!("{} run a command or script; {ignored} only write to the event log.", out.len() - before),
        ),
        Err(e) => Coverage::skipped("WMI subscriptions", format!("WMI error: {e}"), ADMIN),
    });
    let before = out.len();
    coverage.push(match bits(elevated, out) {
        Ok(()) => {
            let detail = format!("{} jobs.", out.len() - before);
            if elevated {
                Coverage::ok("background downloads (BITS)", detail)
            } else {
                Coverage::partial("background downloads (BITS)", format!("{detail} Only your own are visible."), ADMIN)
            }
        }
        Err(e) => {
            Coverage::skipped("background downloads (BITS)", format!("Windows error {:#010x}", e.code().0), ADMIN)
        }
    });
}

/// Counts keys that could not be opened, so nothing is left out silently.
struct Reads(usize);

impl Reads {
    fn values(&mut self, root: HKEY, path: &str) -> Vec<RegValue> {
        match open(root, path) {
            Open::Key(k) => values(&k),
            Open::Missing => Vec::new(),
            Open::Denied => {
                self.0 += 1;
                Vec::new()
            }
        }
    }

    fn subkeys(&mut self, root: HKEY, path: &str) -> Vec<String> {
        match open(root, path) {
            Open::Key(k) => subkeys(&k),
            Open::Missing => Vec::new(),
            Open::Denied => {
                self.0 += 1;
                Vec::new()
            }
        }
    }
}

fn text(vals: &[RegValue], name: &str) -> Option<String> {
    find(vals, name).and_then(RegValue::text).filter(|t| !t.trim().is_empty())
}

fn registry_places(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    let mut r = Reads(0);
    let before = out.len();
    let roots = [(HKEY_LOCAL_MACHINE, "HKLM"), (HKEY_CURRENT_USER, "HKCU")];

    // Winlogon starts these at every logon. The user's own key overrides `Shell`.
    for (root, name) in roots {
        let path = format!(r"{NT}\Winlogon");
        let vals = r.values(root, &path);
        for v in ["Shell", "Userinit", "Taskman", "AppSetup", "VmApplet"] {
            if let Some(command) = text(&vals, v) {
                out.push(item(StartupKind::Winlogon, format!(r"{name}\{path}"), v.into(), command));
            }
        }
    }

    // A debugger is started instead of the program that the key is named after.
    for base in [NT, NT32] {
        let path = format!(r"{base}\Image File Execution Options");
        for program in r.subkeys(HKEY_LOCAL_MACHINE, &path) {
            let key = format!(r"{path}\{program}");
            let vals = r.values(HKEY_LOCAL_MACHINE, &key);
            for v in ["Debugger", "VerifierDlls"] {
                if let Some(command) = text(&vals, v) {
                    let location = format!(r"HKLM\{key}\{v}");
                    out.push(if v == "Debugger" {
                        item(StartupKind::ImageHijack, location, program.clone(), command)
                    } else {
                        dll_item(StartupKind::ImageHijack, location, program.clone(), command)
                    });
                }
            }
        }
        let path = format!(r"{base}\SilentProcessExit");
        for program in r.subkeys(HKEY_LOCAL_MACHINE, &path) {
            let key = format!(r"{path}\{program}");
            if let Some(command) = text(&r.values(HKEY_LOCAL_MACHINE, &key), "MonitorProcess") {
                out.push(item(StartupKind::ImageHijack, format!(r"HKLM\{key}"), program, command));
            }
        }

        let path = format!(r"{base}\Windows");
        let vals = r.values(HKEY_LOCAL_MACHINE, &path);
        // Windows ignores the list unless this switch is on.
        let on = find(&vals, "LoadAppInit_DLLs").and_then(RegValue::dword) == Some(1);
        for dll in text(&vals, "AppInit_DLLs").iter().flat_map(|t| t.split([',', ' '])).filter(|d| !d.is_empty()) {
            let base = dll_item(StartupKind::AppInit, format!(r"HKLM\{path}"), "AppInit_DLLs".into(), dll.into());
            out.push(RawStartup { enabled: Some(on), ..base });
        }
    }
    const SESSION: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
    for v in r.values(HKEY_LOCAL_MACHINE, &format!(r"{SESSION}\AppCertDlls")) {
        if let Some(dll) = v.text().filter(|t| !t.trim().is_empty()) {
            out.push(dll_item(StartupKind::AppInit, format!(r"HKLM\{SESSION}\AppCertDlls"), v.name, dll));
        }
    }
    for command in find(&r.values(HKEY_LOCAL_MACHINE, SESSION), "BootExecute").map(RegValue::list).unwrap_or_default() {
        out.push(bare(StartupKind::BootExecute, format!(r"HKLM\{SESSION}"), "BootExecute".into(), command));
    }

    // DLLs that the logon process loads. They see passwords.
    const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
    for (path, value_name) in [
        (LSA.to_owned(), "Security Packages"),
        (LSA.to_owned(), "Authentication Packages"),
        (LSA.to_owned(), "Notification Packages"),
        (format!(r"{LSA}\OSConfig"), "Security Packages"),
        (r"SYSTEM\CurrentControlSet\Control\SecurityProviders".to_owned(), "SecurityProviders"),
    ] {
        let list = find(&r.values(HKEY_LOCAL_MACHINE, &path), value_name).map(RegValue::list).unwrap_or_default();
        for dll in list.iter().flat_map(|t| t.split(',')).map(str::trim).filter(|d| !d.is_empty()) {
            out.push(dll_item(StartupKind::LsaPackage, format!(r"HKLM\{path}\{value_name}"), dll.into(), dll.into()));
        }
    }

    for base in [
        r"SOFTWARE\Microsoft\Active Setup\Installed Components",
        r"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components",
    ] {
        for id in r.subkeys(HKEY_LOCAL_MACHINE, base) {
            let key = format!(r"{base}\{id}");
            let vals = r.values(HKEY_LOCAL_MACHINE, &key);
            if let Some(command) = text(&vals, "StubPath") {
                let name = text(&vals, "").unwrap_or(id);
                out.push(item(StartupKind::ActiveSetup, format!(r"HKLM\{key}"), name, command));
            }
        }
    }

    let detail = format!(
        "{} entries: Winlogon, debugger hijacks, AppInit, AppCert, LSA packages, Active Setup, boot commands.",
        out.len() - before
    );
    coverage.push(if r.0 == 0 {
        Coverage::ok("rare startup places", detail)
    } else {
        Coverage::partial("rare startup places", format!("{detail} {} keys could not be opened.", r.0), ADMIN)
    });
}

const CLASSES: [&str; 2] = [r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\WOW6432Node\CLSID"];
const SERVERS: [&str; 2] = ["InprocServer32", "LocalServer32"];

fn server(root: HKEY, class: &str, kind: &str) -> Option<String> {
    value(root, &format!(r"{class}\{kind}"), "")?.text().filter(|t| !t.trim().is_empty())
}

/// What Windows runs for a COM class.
#[derive(Debug, PartialEq)]
pub enum ClassServer {
    Dll(String),
    /// A program or a service, as a command line.
    Program(String),
    /// Registered, but in a way that names no file here.
    Unclear,
    Missing,
}

/// Finds the file behind a COM class. The user's own registration wins, as it does in Windows.
pub fn class_server(id: &str) -> ClassServer {
    // The ID comes from a task definition, so it must not lead to another key.
    if id.contains('\\') {
        return ClassServer::Unclear;
    }
    let class = format!(r"{}\{id}", CLASSES[0]);
    let mut registered = false;
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Some(dll) = server(root, &class, SERVERS[0]) {
            return ClassServer::Dll(dll);
        }
        if let Some(program) = server(root, &class, SERVERS[1]).or_else(|| service_of(root, &class)) {
            return ClassServer::Program(program);
        }
        // Without a file, a class can still lead to a service, another PC or a Store app.
        registered |= value(root, &class, "AppID").is_some()
            || matches!(open(root, &format!(r"SOFTWARE\Classes\PackagedCom\ClassIndex\{id}")), Open::Key(_));
    }
    if registered { ClassServer::Unclear } else { ClassServer::Missing }
}

/// The command of the service that answers for a class.
fn service_of(root: HKEY, class: &str) -> Option<String> {
    let app = value(root, class, "AppID")?.text().filter(|a| !a.contains('\\'))?;
    let name = value(HKEY_LOCAL_MACHINE, &format!(r"SOFTWARE\Classes\AppID\{app}"), "LocalService")?.text()?;
    if name.trim().is_empty() || name.contains('\\') {
        return None;
    }
    value(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{name}"), "ImagePath")?.text()
}

/// The startup item for a class that something names. `None` if the class is not registered.
pub fn class_item(kind: StartupKind, location: String, name: String, id: &str) -> Option<RawStartup> {
    Some(match class_server(id) {
        ClassServer::Dll(dll) => dll_item(kind, location, name, dll),
        ClassServer::Program(command) => item(kind, location, name, command),
        ClassServer::Unclear => bare(kind, location, name, format!("COM class {id}")),
        ClassServer::Missing => return None,
    })
}

/// Classes that this user has registered. They win over those of the PC and need no admin rights.
fn com_classes(out: &mut Vec<RawStartup>, coverage: &mut Vec<Coverage>) {
    let mut r = Reads(0);
    let (mut own, mut replaced) = (0, 0);
    for base in CLASSES {
        for id in r.subkeys(HKEY_CURRENT_USER, base) {
            let class = format!(r"{base}\{id}");
            for kind in SERVERS {
                let Some(command) = server(HKEY_CURRENT_USER, &class, kind) else { continue };
                own += 1;
                let machine = server(HKEY_LOCAL_MACHINE, &class, kind);
                // Registering the same file twice is common and changes nothing.
                let same = |a: &str| a.trim().trim_matches('"').eq_ignore_ascii_case(command.trim().trim_matches('"'));
                let hijack = machine.as_deref().is_some_and(|m| !same(m));
                replaced += usize::from(hijack);
                let start = if hijack { StartupKind::ComHijack } else { StartupKind::ComClass };
                let location = format!(r"HKCU\{class}\{kind}");
                let base = if kind == SERVERS[0] {
                    dll_item(start, location, id.clone(), command)
                } else {
                    item(start, location, id.clone(), command)
                };
                let detail = machine.filter(|_| hijack).map(|m| format!("replaces {m}"));
                out.push(RawStartup { detail, ..base });
            }
        }
    }
    let detail = format!("{own} classes registered for you; {replaced} replace one of the PC.");
    coverage.push(if r.0 == 0 {
        Coverage::ok("per-user COM classes", detail)
    } else {
        Coverage::partial("per-user COM classes", format!("{detail} {} keys could not be opened.", r.0), None)
    });
}

/// Tasks in the registry that the Task Scheduler does not list, or that were hidden on purpose.
/// Needs administrator rights. Returns a sentence for the coverage list.
pub fn hidden_tasks(listed: &HashSet<String>, out: &mut Vec<RawStartup>) -> String {
    const CACHE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";
    let mut stack = vec![String::new()];
    let (mut on_purpose, mut startable, mut no_class, mut leftover, mut denied) = (0, 0, 0, 0, 0);
    while let Some(folder) = stack.pop() {
        let key = match open(HKEY_LOCAL_MACHINE, &format!(r"{CACHE}\Tree{folder}")) {
            Open::Key(k) => k,
            Open::Missing => continue,
            Open::Denied => {
                denied += 1;
                continue;
            }
        };
        stack.extend(subkeys(&key).into_iter().map(|s| format!(r"{folder}\{s}")));
        let vals = values(&key);
        let Some(id) = text(&vals, "Id") else { continue }; // A folder.
        let no_rights = find(&vals, "SD").is_none_or(|v| v.data.is_empty());
        if !no_rights && listed.contains(&folder.to_lowercase()) {
            continue;
        }
        let no_index = find(&vals, "Index").and_then(RegValue::dword).unwrap_or(0) == 0;
        let (items, unlisted) = task_items(&folder, &id, stored_actions(CACHE, &id));
        let detail = match (no_rights, no_index) {
            (true, _) => taskcache::NO_RIGHTS,
            // Without anything to start, the mark hides nothing.
            (_, true) if !matches!(unlisted, taskcache::LEFTOVER | taskcache::NO_CLASS) => taskcache::NO_INDEX,
            _ => unlisted,
        };
        match detail {
            taskcache::NO_RIGHTS | taskcache::NO_INDEX => on_purpose += 1,
            taskcache::LEFTOVER => leftover += 1,
            taskcache::NO_CLASS => no_class += 1,
            _ => startable += 1,
        }
        out.extend(items.into_iter().map(|i| RawStartup { detail: Some(detail.into()), ..i }));
    }
    let mut note = format!(
        "Not shown by the Task Scheduler: {on_purpose} hidden on purpose, {startable} that may still start something, \
         {no_class} for a component that is not installed, {leftover} leftovers with nothing to start."
    );
    if denied > 0 {
        note.push_str(&format!(" {denied} registry keys could not be opened."));
    }
    note
}

/// What the registry says a task starts. `Ok(None)` if there is nothing, `Err` if that is unclear.
fn stored_actions(cache: &str, id: &str) -> Result<Option<Vec<Action>>, ()> {
    // The ID is text from the registry, so it must not lead to another key.
    if id.contains('\\') {
        return Err(());
    }
    match open(HKEY_LOCAL_MACHINE, &format!(r"{cache}\Tasks\{id}")) {
        Open::Key(k) => match find(&values(&k), "Actions") {
            Some(v) => taskcache::actions(&v.data).map(Some).ok_or(()),
            None => Ok(None),
        },
        Open::Missing => Ok(None),
        Open::Denied => Err(()),
    }
}

/// The items of an unlisted task, and what is known about it.
fn task_items(folder: &str, id: &str, actions: Result<Option<Vec<Action>>, ()>) -> (Vec<RawStartup>, &'static str) {
    const KIND: StartupKind = StartupKind::HiddenTask;
    let name = folder.rsplit('\\').next().unwrap_or(folder).to_owned();
    let nothing = || vec![bare(KIND, folder.to_owned(), name.clone(), format!("task {id}"))];
    let Ok(actions) = actions else { return (nothing(), taskcache::UNREADABLE) };
    let mut no_class = false;
    let items: Vec<RawStartup> = actions
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| match a {
            Action::Command(c) if c.is_empty() => None,
            Action::Command(c) => Some(item(KIND, folder.to_owned(), name.clone(), c)),
            Action::Class(id) => {
                let i = class_item(KIND, folder.to_owned(), name.clone(), &id);
                no_class |= i.is_none();
                i
            }
            Action::Message => None,
        })
        .collect();
    match (items.is_empty(), no_class) {
        (false, _) => (items, taskcache::NOT_LISTED),
        // It starts nothing now, but would again if someone registered the class.
        (true, true) => (nothing(), taskcache::NO_CLASS),
        (true, false) => (nothing(), taskcache::LEFTOVER),
    }
}

#[derive(Deserialize)]
#[serde(rename = "CommandLineEventConsumer", rename_all = "PascalCase")]
struct CommandConsumer {
    name: Option<String>,
    command_line_template: Option<String>,
    executable_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename = "ActiveScriptEventConsumer", rename_all = "PascalCase")]
struct ScriptConsumer {
    name: Option<String>,
    script_text: Option<String>,
    script_file_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename = "__EventFilter", rename_all = "PascalCase")]
struct Filter {
    name: Option<String>,
    query: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename = "__FilterToConsumerBinding", rename_all = "PascalCase")]
struct Binding {
    filter: Option<String>,
    consumer: Option<String>,
}

/// The name inside a WMI path such as `__EventFilter.Name="x"`.
fn wmi_name(path: &str) -> Option<String> {
    let (_, rest) = path.split_once(".Name=\"")?;
    Some(rest.strip_suffix('"')?.replace("\\\"", "\"").replace(r"\\", r"\"))
}

/// Adds consumers that run something. Returns how many bindings are left that don't.
fn subscriptions(out: &mut Vec<RawStartup>) -> Result<usize, wmi::WMIError> {
    let (mut bindings, mut shown) = (0, 0);
    for space in ["subscription", "default"] {
        let location = format!(r"ROOT\{space}");
        let conn = wmi::WMIConnection::with_namespace_path(&location)?;
        // `ROOT\default` lacks these classes on a normal PC, and then there is nothing to find.
        let Ok(commands) = conn.query::<CommandConsumer>() else { continue };
        let scripts: Vec<ScriptConsumer> = conn.query().unwrap_or_default();
        let filters: HashMap<String, String> = conn
            .query::<Filter>()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|f| Some((f.name?, f.query.unwrap_or_default())))
            .collect();
        let bound: Vec<Binding> = conn.query().unwrap_or_default();
        bindings += bound.len();
        let trigger = |consumer: &str| {
            bound
                .iter()
                .find(|b| b.consumer.as_deref().and_then(wmi_name).as_deref() == Some(consumer))
                .and_then(|b| filters.get(&wmi_name(b.filter.as_deref()?)?))
        };
        let commands = commands.into_iter().map(|c| {
            let command = c.command_line_template.filter(|t| !t.trim().is_empty()).or(c.executable_path);
            (c.name.unwrap_or_default(), command.unwrap_or_default(), true)
        });
        let scripts = scripts.into_iter().map(|s| {
            let script = s.script_text.filter(|t| !t.trim().is_empty()).or(s.script_file_name);
            (s.name.unwrap_or_default(), script.unwrap_or_default(), false)
        });
        for (name, command, is_command) in commands.chain(scripts) {
            let detail = match trigger(&name) {
                Some(query) => {
                    shown += 1;
                    format!("runs on: {query}")
                }
                None => "not connected to an event".into(),
            };
            let base = if is_command {
                item(StartupKind::WmiSubscription, location.clone(), name, command)
            } else {
                bare(StartupKind::WmiSubscription, location.clone(), name, command)
            };
            out.push(RawStartup { detail: Some(detail), ..base });
        }
    }
    Ok(usize::saturating_sub(bindings, shown))
}

/// Copies and frees a text that COM returned.
fn take(p: PWSTR) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: COM returned a NUL-terminated string that belongs to us; it is freed once, after
    // copying.
    unsafe {
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0.cast()));
        s.filter(|s| !s.is_empty())
    }
}

fn bits(elevated: bool, out: &mut Vec<RawStartup>) -> windows::core::Result<()> {
    crate::util::init_com();
    // SAFETY: COM is ready on this thread. All calls only read; smart pointers release the objects.
    unsafe {
        let manager: IBackgroundCopyManager = CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER)?;
        let jobs = manager.EnumJobs(if elevated { BG_JOB_ENUM_ALL_USERS } else { 0 })?;
        loop {
            let mut slot: [Option<IBackgroundCopyJob>; 1] = [None];
            let mut n = 0u32;
            jobs.Next(&mut slot, &mut n)?;
            let [Some(job)] = slot else { break };
            let name = job.GetDisplayName().ok().and_then(take).unwrap_or_default();
            let id = job.GetId().map(|g| format!("{g:?}")).unwrap_or_default();
            let (mut program, mut parameters) = (PWSTR::null(), PWSTR::null());
            let notify = job
                .cast::<IBackgroundCopyJob2>()
                .and_then(|j| j.GetNotifyCmdLine(&mut program, &mut parameters))
                .is_ok();
            let (program, parameters) = if notify { (take(program), take(parameters)) } else { (None, None) };
            let from = first_file(&job);
            out.push(match program {
                // The parameters already start with the program name.
                Some(p) => RawStartup {
                    detail: from,
                    command: parameters.map_or_else(|| p.clone(), |a| format!("{p} {a}")),
                    ..item(StartupKind::BitsJob, id, name, format!("\"{p}\""))
                },
                None => bare(StartupKind::BitsJob, id, name, from.unwrap_or_else(|| "no files".into())),
            });
        }
    }
    Ok(())
}

/// Where a job downloads from.
fn first_file(job: &IBackgroundCopyJob) -> Option<String> {
    let mut slot = [None];
    let mut n = 0u32;
    // SAFETY: as in `bits`.
    unsafe {
        job.EnumFiles().ok()?.Next(&mut slot, &mut n).ok()?;
        let [Some(file)] = slot else { return None };
        Some(format!("downloads {}", file.GetRemoteName().ok().and_then(take)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_wmi_names() {
        assert_eq!(wmi_name(r#"__EventFilter.Name="a \"b\"""#).as_deref(), Some("a \"b\""));
        assert_eq!(wmi_name(r#"\\PC\ROOT\subscription:X.Name="n""#).as_deref(), Some("n"));
        assert_eq!(wmi_name("nothing"), None);
    }

    #[test]
    fn class_ids_cannot_leave_their_key() {
        assert!(
            matches!(class_server("{0A29FF9E-7F9C-4437-8B11-F424491E3931}"), ClassServer::Dll(d) if d.contains('.'))
        );
        // Classes of Windows that a program and a service answer for.
        for (id, file) in [
            ("{9BA05972-F6A8-11CF-A442-00A0C90A8F39}", "rundll32"),
            ("{4991D34B-80A1-4291-83B6-3328366B9097}", "svchost"),
        ] {
            let s = class_server(id);
            assert!(matches!(&s, ClassServer::Program(c) if c.to_lowercase().contains(file)), "{id}: {s:?}");
        }
        assert_eq!(class_server("{00000000-1111-2222-3333-444444444444}"), ClassServer::Missing);
        assert_eq!(class_server(r"..\..\x"), ClassServer::Unclear);
    }

    #[test]
    fn unlisted_tasks_with_a_class_are_told_apart() {
        let of = |id: &str| {
            let (items, what) = task_items(r"\X\t", "{1}", Ok(Some(vec![Action::Class(id.into())])));
            (items.first().and_then(|i| i.target.clone()), what)
        };
        // A program behind the class was once taken for "nothing to start".
        let (target, what) = of("{9BA05972-F6A8-11CF-A442-00A0C90A8F39}");
        assert_eq!(what, taskcache::NOT_LISTED);
        assert!(target.is_some_and(|t| t.to_lowercase().ends_with("rundll32.exe")));
        assert_eq!(of("{00000000-1111-2222-3333-444444444444}"), (None, taskcache::NO_CLASS));
        assert_eq!(task_items(r"\X\t", "{1}", Ok(None)).1, taskcache::LEFTOVER);
    }

    #[test]
    fn unlisted_tasks_are_leftovers_only_when_nothing_can_start() {
        let state = |a| task_items(r"\A\b", "{1}", a);
        for nothing in [None, Some(vec![]), Some(vec![Action::Message])] {
            let (items, what) = state(Ok(nothing));
            assert_eq!((items.len(), what), (1, taskcache::LEFTOVER));
        }
        assert_eq!(state(Err(())).1, taskcache::UNREADABLE);
        let (items, what) = state(Ok(Some(vec![Action::Command(r"%windir%\System32\where.exe /?".into())])));
        assert_eq!((what, items[0].name.as_str()), (taskcache::NOT_LISTED, "b"));
        assert_eq!(items[0].target_exists, Some(true), "{:?}", items[0]);
    }

    #[test]
    fn finds_the_normal_logon_entries() {
        let (mut out, mut coverage) = (Vec::new(), Vec::new());
        crate::util::init_com();
        collect(false, &mut out, &mut coverage);
        let has = |k: StartupKind, n: &str| out.iter().any(|i| i.kind == k && i.name.eq_ignore_ascii_case(n));
        assert!(has(StartupKind::Winlogon, "Shell") && has(StartupKind::Winlogon, "Userinit"));
        assert!(has(StartupKind::LsaPackage, "msv1_0") && has(StartupKind::BootExecute, "BootExecute"));
        let userinit = out.iter().find(|i| i.name.eq_ignore_ascii_case("Userinit")).unwrap();
        assert_eq!(userinit.target_exists, Some(true), "{userinit:?}");
        assert_eq!(coverage.len(), 4, "{coverage:?}");
    }
}
