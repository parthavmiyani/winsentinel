//! Installs and removes the service. Both first make a plan that can be shown, and change nothing
//! until `apply` is called. If a step of the installation fails, the earlier ones are undone.

use crate::scm::{self, Installed};
use crate::{NAME, access};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles};
use windows::core::PCWSTR;
use winsentinel_collectors::{account_name, create_dir_with, is_elevated, known_folder, own_sid};

const EXE: &str = "winsentinel.exe";
const NEW: &str = "winsentinel.new.exe";
const OLD: &str = "winsentinel.old.exe";
const LINK: u32 = 0x400;
/// Files that WinSentinel writes. Nothing else is ever deleted from the history folder.
const HISTORY: &[&str] = &["history.db", "history.db-wal", "history.db-shm", "watch.lock", "summary.md", "summary.tmp"];

/// Where the service keeps its files. Windows names these folders, not the environment.
#[derive(Clone, Debug)]
pub struct Places {
    pub program: PathBuf,
    pub data: PathBuf,
}

impl Places {
    /// The real folders on this PC.
    pub fn known() -> Result<Self> {
        let of =
            |id| known_folder(id).map(|f| PathBuf::from(f).join(NAME)).context("Windows does not name its folders");
        Ok(Self { program: of(&FOLDERID_ProgramFiles)?, data: of(&FOLDERID_ProgramData)? })
    }

    fn exe(&self) -> PathBuf {
        self.program.join(EXE)
    }
}

/// The quotes matter: without them, Windows would also try `C:\Program.exe`.
fn command_line(exe: &Path, sid: &str) -> String {
    format!("\"{}\" service run --account {sid}", exe.display())
}

/// Whether a service command starts our program from its place.
fn is_ours(command: &str, exe: &Path) -> bool {
    let start = format!("\"{}\" ", exe.display());
    command.get(..start.len()).is_some_and(|c| c.eq_ignore_ascii_case(&start))
}

/// Windows and administrators may do everything, the user may read. Not even that user can change
/// the history, because a program running as them could too.
fn data_rights(sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})")
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether there is something at this path, even a broken link.
fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn need_elevation() -> Result<()> {
    if !is_elevated() {
        bail!("this needs administrator rights; nothing was changed");
    }
    Ok(())
}

/// Refuses a service that has our name but starts something else.
fn existing(places: &Places) -> Result<Option<Installed>> {
    let found = scm::query()?;
    if let Some(s) = &found
        && !is_ours(&s.command, &places.exe())
    {
        bail!("there is already another service called {NAME}, which starts: {}", s.command.escape_debug());
    }
    Ok(found)
}

/// A checked plan to install or update the service. Nothing happens before `apply`.
pub struct Install {
    places: Places,
    sid: String,
    user: String,
    program: Vec<u8>,
    existing: Option<Installed>,
}

impl Install {
    /// Reads `program`, which becomes the service, and looks at what is there already.
    pub fn plan(program: &Path) -> Result<Self> {
        let places = Places::known()?;
        let program = std::fs::read(program).with_context(|| format!("cannot read {}", program.display()))?;
        let sid = own_sid()?;
        let user = account_name(&sid).unwrap_or_else(|| sid.clone());
        for folder in [&places.program, &places.data].into_iter().filter(|f| present(f)) {
            access::check(folder)?;
        }
        let existing = existing(&places)?;
        Ok(Self { places, sid, user, program, existing })
    }

    /// The plan in words, one line for each step.
    pub fn steps(&self) -> Vec<String> {
        let (exe, data) = (self.places.exe(), self.places.data.display());
        let mut out = Vec::new();
        if self.existing.is_some() {
            out.push(format!("Stop the service {NAME}, replace its program and start it again"));
        }
        out.push(format!("Copy this program to {}", exe.display()));
        out.push(format!("  SHA-256 {}", hash(&self.program)));
        out.push(if present(&self.places.data) {
            format!("Keep the history in {data}")
        } else {
            format!(
                "Create the folder {data} for the history. {} can read it, only administrators can change it",
                self.user
            )
        });
        if self.existing.is_none() {
            out.push(format!("Create the service {NAME}, which starts with Windows and runs as LocalSystem"));
        }
        out.push(format!("  Command: {}", command_line(&exe, &self.sid)));
        out.push(format!("  All rights given up except {}", scm::PRIVILEGES.join(" and ")));
        out.push(format!("  It reads the settings of {}, and of no other user", self.user));
        out.push("Start the service".into());
        out
    }

    /// Does it. `say` gets a line for every step.
    pub fn apply(self, say: &mut dyn FnMut(&str)) -> Result<()> {
        need_elevation()?;
        let mut undo = Undo::default();
        match self.run(&mut undo, say) {
            Ok(()) => Ok(()),
            Err(e) => {
                let failed = undo.run();
                if failed.is_empty() {
                    Err(e).context("installing failed, and everything was put back")
                } else {
                    Err(e).with_context(|| format!("installing failed, and could not put back: {}", failed.join("; ")))
                }
            }
        }
    }

    fn run(self, undo: &mut Undo, say: &mut dyn FnMut(&str)) -> Result<()> {
        let Places { program: dir, data } = self.places.clone();
        if !present(&dir) {
            std::fs::create_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
            let d = dir.clone();
            undo.add("the program folder", move || Ok(std::fs::remove_dir(&d)?));
        }
        // Again, now that it can't be swapped any more by anyone without administrator rights.
        access::check(&dir)?;
        let (exe, new, old) = (dir.join(EXE), dir.join(NEW), dir.join(OLD));
        for f in [&new, &old].into_iter().filter(|f| present(f)) {
            remove(f)?; // Left over from an installation that was cut off.
        }
        put(&new, &self.program)?;
        let n = new.clone();
        undo.add("the copied program", move || if present(&n) { remove(&n) } else { Ok(()) });
        access::check(&new)?;
        if hash(&std::fs::read(&new)?) != hash(&self.program) {
            bail!("the copied program differs from this one");
        }
        say("The program was copied and checked");

        let service = scm::open_to_change()?;
        if let Some(s) = &service {
            scm::stop(s)?;
            undo.add("the old service", || scm::open_to_change()?.map_or(Ok(()), |s| scm::start(&s)));
            say("The old service was stopped");
        }
        if present(&exe) {
            std::fs::rename(&exe, &old).context("cannot replace the old program")?;
            let (e, o) = (exe.clone(), old.clone());
            undo.add("the old program", move || Ok(std::fs::rename(&o, &e)?));
        }
        std::fs::rename(&new, &exe).context("cannot place the program")?;
        let e = exe.clone();
        undo.add("the program", move || remove(&e));

        if present(&data) {
            access::check(&data)?;
        } else {
            create_dir_with(&data, &data_rights(&self.sid))
                .with_context(|| format!("cannot create {}", data.display()))?;
            let d = data.clone();
            undo.add("the history folder", move || {
                remove_history(&d)?;
                Ok(std::fs::remove_dir(&d)?)
            });
            access::check(&data)?;
            say("The history folder was created");
        }

        let command = command_line(&exe, &self.sid);
        let service = match (service, &self.existing) {
            (Some(s), Some(before)) => {
                let before = before.command.clone();
                undo.add("the old service settings", move || {
                    scm::open_to_change()?.map_or(Ok(()), |s| scm::change(&s, &before))
                });
                scm::change(&s, &command)?;
                s
            }
            (Some(_), None) => bail!("a service called {NAME} appeared in the meantime"),
            (None, _) => {
                let s = scm::create(&command)?;
                undo.add("the service", || scm::open_to_change()?.map_or(Ok(()), |s| scm::delete(&s)));
                say("The service was created");
                s
            }
        };
        undo.add("the started service", || scm::open_to_change()?.map_or(Ok(()), |s| scm::stop(&s)));
        scm::start(&service)?;
        say("The service is running");
        let made = scm::query()?.context("the service is gone again")?;
        if made.command != command {
            bail!("Windows stored another command than the one intended");
        }
        if present(&old) && remove(&old).is_err() {
            say("The old program is still in use, so its copy stays until the next installation");
        }
        Ok(())
    }
}

type Step = Box<dyn FnOnce() -> Result<()>>;

/// How to put things back, in the order they were done.
#[derive(Default)]
struct Undo(Vec<(&'static str, Step)>);

impl Undo {
    fn add(&mut self, what: &'static str, step: impl FnOnce() -> Result<()> + 'static) {
        self.0.push((what, Box::new(step)));
    }

    /// Newest first. Goes on after a failure and returns what could not be put back.
    fn run(self) -> Vec<String> {
        self.0.into_iter().rev().filter_map(|(what, f)| f().err().map(|e| format!("{what} ({e:#})"))).collect()
    }
}

/// Writes a new file. It never replaces one, so a link can't redirect it.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Deletes a file. A scanner may hold a fresh one for a moment, so it tries for a few seconds.
fn remove(path: &Path) -> Result<()> {
    for _ in 0..10 {
        if std::fs::remove_file(path).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    std::fs::remove_file(path).with_context(|| format!("cannot delete {}", path.display()))
}

fn is_log(name: &str) -> bool {
    name.strip_suffix(".jsonl")
        .is_some_and(|day| day.len() == 10 && day.bytes().all(|b| b == b'-' || b.is_ascii_digit()))
}

/// Our own files in the history folder, and the folder for logs.
fn history_files(data: &Path) -> (Vec<PathBuf>, PathBuf) {
    let logs = data.join("logs");
    let plain = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.file_attributes() & LINK == 0);
    let mut files: Vec<PathBuf> = HISTORY.iter().map(|f| data.join(f)).filter(|f| plain(f)).collect();
    let real = std::fs::symlink_metadata(&logs).is_ok_and(|m| m.is_dir() && m.file_attributes() & LINK == 0);
    if real && let Ok(list) = std::fs::read_dir(&logs) {
        files.extend(
            list.flatten()
                .filter(|e| e.file_name().to_str().is_some_and(is_log))
                .map(|e| e.path())
                .filter(|p| plain(p)),
        );
    }
    (files, logs)
}

fn remove_history(data: &Path) -> Result<()> {
    let (files, logs) = history_files(data);
    for f in files {
        remove(&f)?;
    }
    if present(&logs) {
        // Fails if there is something else in it, which is then kept.
        let _ = std::fs::remove_dir(&logs);
    }
    Ok(())
}

/// Names of everything in a folder that is not on the list.
fn others(dir: &Path, own: &[&str]) -> Vec<String> {
    let Ok(list) = std::fs::read_dir(dir) else { return Vec::new() };
    let names = list.flatten().map(|e| e.file_name().to_string_lossy().into_owned());
    names.filter(|n| !own.iter().any(|o| o.eq_ignore_ascii_case(n))).collect()
}

/// A checked plan to remove the service. Nothing happens before `apply`.
pub struct Uninstall {
    places: Places,
    installed: bool,
    delete_history: bool,
}

impl Uninstall {
    /// Looks at what is installed. Without `delete_history`, the history stays.
    pub fn plan(delete_history: bool) -> Result<Self> {
        let places = Places::known()?;
        let installed = existing(&places)?.is_some();
        let files = [EXE, NEW, OLD].iter().any(|f| present(&places.program.join(f)));
        if !installed && !files && !(delete_history && present(&places.data)) {
            bail!("the service is not installed");
        }
        Ok(Self { places, installed, delete_history })
    }

    /// The plan in words, one line for each step.
    pub fn steps(&self) -> Vec<String> {
        let Places { program, data } = &self.places;
        let mut out = Vec::new();
        if self.installed {
            out.push(format!("Stop and delete the service {NAME}"));
        }
        out.push(format!("Delete {}", self.places.exe().display()));
        let rest = others(program, &[EXE, NEW, OLD]);
        out.push(if rest.is_empty() {
            format!("Delete the folder {}", program.display())
        } else {
            format!("Keep the folder {}, because it holds something else: {}", program.display(), rest.join(", "))
        });
        if present(data) {
            out.push(if self.delete_history {
                format!("Delete the history in {} for good. It can't be restored", data.display())
            } else {
                format!("Keep the history in {}. To delete it too, add --delete-history", data.display())
            });
        }
        out
    }

    /// Does it. `say` gets a line for every step.
    pub fn apply(self, say: &mut dyn FnMut(&str)) -> Result<()> {
        need_elevation()?;
        let Places { program, data } = &self.places;
        if let Some(s) = scm::open_to_change()?.filter(|_| self.installed) {
            scm::stop(&s)?;
            scm::delete(&s)?;
            say("The service was stopped and deleted");
        }
        if present(program) {
            access::check(program)?;
            let own = std::env::current_exe().ok();
            let mut later = false;
            for f in [EXE, NEW, OLD].map(|f| program.join(f)).iter().filter(|f| present(f)) {
                // A running program can't delete itself.
                if own.as_ref().is_some_and(|o| o.as_os_str().eq_ignore_ascii_case(f.as_os_str())) {
                    remove_at_restart(f)?;
                    later = true;
                } else {
                    remove(f)?;
                }
            }
            let rest = others(program, &[]);
            if later {
                if rest.iter().all(|r| r.eq_ignore_ascii_case(EXE)) {
                    remove_at_restart(program)?;
                }
                say("You started the installed program itself, so Windows deletes it at the next restart");
            } else if rest.is_empty() {
                std::fs::remove_dir(program).with_context(|| format!("cannot delete {}", program.display()))?;
                say("The program and its folder were deleted");
            } else {
                say(&format!("The program was deleted. Its folder stays, because it holds: {}", rest.join(", ")));
            }
        }
        if self.delete_history && present(data) {
            access::check(data)?;
            remove_history(data)?;
            let rest = others(data, &[]);
            if rest.is_empty() {
                std::fs::remove_dir(data).with_context(|| format!("cannot delete {}", data.display()))?;
                say("The history was deleted");
            } else {
                say(&format!("The history was deleted. Its folder stays, because it holds: {}", rest.join(", ")));
            }
        }
        Ok(())
    }
}

fn remove_at_restart(path: &Path) -> Result<()> {
    let name = crate::wide(&path.to_string_lossy());
    // SAFETY: `name` ends with a NUL. No target means "delete".
    unsafe { MoveFileExW(PCWSTR(name.as_ptr()), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }
        .with_context(|| format!("cannot mark {} for deletion", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_service_path_is_quoted() {
        let exe = Places::known().unwrap().exe();
        let c = command_line(&exe, SID);
        assert!(c.starts_with('"') && c.contains("\\WinSentinel\\winsentinel.exe\" service run"), "{c}");
        assert!(is_ours(&c, &exe) && is_ours(&c.to_uppercase(), &exe));
        for other in [exe.display().to_string(), format!("{} service run", exe.display()), "\"C:\\x.exe\" y".into()] {
            assert!(!is_ours(&other, &exe), "{other}");
        }
    }

    /// Creates a real folder with the rights of the history folder and lets Windows judge them. Only
    /// the owner differs, because a standard user can't give a folder away.
    #[test]
    fn the_user_can_read_the_history_but_not_change_it() {
        let dir = std::env::temp_dir().join(format!("winsentinel-data-{}", std::process::id()));
        let sid = own_sid().unwrap();
        assert!(data_rights(SID).starts_with("O:BAD:P("));
        create_dir_with(&dir, &data_rights(&sid).replace("O:BA", "")).unwrap();
        let (write, read) = (std::fs::write(dir.join("a"), b"x"), std::fs::read_dir(&dir).map(|_| ()));
        let weak = access::check(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        // Administrators may write, also when a build server runs this test as one.
        assert!(write.is_err() != is_elevated() && read.is_ok());
        // The only thing wrong with it is the owner.
        assert!(is_elevated() || weak.unwrap_err().to_string().contains("belongs to"));
    }

    #[test]
    fn a_failed_installation_is_undone_in_reverse() {
        let done = Rc::new(RefCell::new(Vec::new()));
        let mut undo = Undo::default();
        for n in 1..=3 {
            let d = done.clone();
            undo.add("step", move || {
                d.borrow_mut().push(n);
                if n == 2 { bail!("stuck") } else { Ok(()) }
            });
        }
        assert_eq!(undo.run(), ["step (stuck)"]);
        assert_eq!(*done.borrow(), [3, 2, 1], "a failure must not stop the rest");
    }

    #[test]
    fn only_own_files_are_deleted() {
        let dir = std::env::temp_dir().join(format!("winsentinel-history-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        for f in ["history.db", "allowlist.json", "logs/2026-12-26.jsonl", "logs/notes.jsonl"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        remove_history(&dir).unwrap();
        let left = (others(&dir, &[]), others(&dir.join("logs"), &[]));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(left, (vec!["allowlist.json".into(), "logs".into()], vec!["notes.jsonl".into()]));
    }

    #[test]
    fn new_files_never_replace_others() {
        let f = std::env::temp_dir().join(format!("winsentinel-put-{}", std::process::id()));
        put(&f, b"one").unwrap();
        let second = put(&f, b"two");
        let kept = std::fs::read(&f).unwrap();
        remove(&f).unwrap();
        assert!(second.is_err() && kept == b"one");
    }

    #[test]
    fn nothing_happens_without_administrator_rights() {
        if is_elevated() || scm::query().unwrap().is_some() {
            return;
        }
        let i = Install::plan(&std::env::current_exe().unwrap()).unwrap();
        let steps = i.steps().join("\n");
        assert!(steps.contains("SHA-256") && steps.contains(PRIV) && steps.contains("only administrators"), "{steps}");
        assert!(i.apply(&mut |_| panic!("no step may run")).unwrap_err().to_string().contains("nothing was changed"));
        assert!(Uninstall::plan(false).is_err());
    }
    const PRIV: &str = "SeSystemProfilePrivilege";
}
