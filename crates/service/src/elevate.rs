//! Starts a program as administrator, after Windows has asked you.

use crate::wide;
use anyhow::{Result, bail};
use std::path::Path;
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::core::{PCWSTR, w};

/// One argument as Windows programs split their command line again.
fn quote(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            // Backslashes count double only in front of a quote.
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    out.push('"');
    out
}

/// Runs `program` as administrator in a window of its own and waits for its end. Returns its exit
/// code, or `None` if you said no when Windows asked.
pub fn run_as_admin(program: &Path, args: &[String]) -> Result<Option<u32>> {
    if !program.is_absolute() {
        bail!("the program to start needs a full path");
    }
    let line: Vec<String> = args.iter().map(|a| quote(a)).collect();
    if args.iter().any(|a| a.contains('\0')) {
        bail!("an argument is not valid");
    }
    let (file, line) = (wide(&program.to_string_lossy()), wide(&line.join(" ")));
    const SHOW_NORMAL: i32 = 1;
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(line.as_ptr()),
        nShow: SHOW_NORMAL,
        ..Default::default()
    };
    // SAFETY: the structure has its size set, and its texts end with a NUL and outlive the call.
    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        return if e.code() == ERROR_CANCELLED.to_hresult() { Ok(None) } else { Err(e.into()) };
    }
    if info.hProcess.is_invalid() {
        bail!("Windows started the program but gives no information about it");
    }
    exit_code(info.hProcess).map(Some)
}

fn exit_code(process: HANDLE) -> Result<u32> {
    let mut code = 0;
    // SAFETY: `process` was just handed to us by Windows; it is used here only and closed once.
    unsafe {
        let ended = WaitForSingleObject(process, INFINITE) == WAIT_OBJECT_0;
        let read = GetExitCodeProcess(process, &mut code);
        let _ = CloseHandle(process);
        if !ended {
            bail!("could not wait for the program");
        }
        read?;
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_stay_whole() {
        assert_eq!(quote("scan"), r#""scan""#);
        assert_eq!(quote(r"C:\Program Files\x"), r#""C:\Program Files\x""#);
        assert_eq!(quote(r"C:\folder\"), r#""C:\folder\\""#);
        assert_eq!(quote(r#"a" --yes "b"#), r#""a\" --yes \"b""#);
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote(""), r#""""#);
    }

    #[test]
    fn only_full_paths_are_started() {
        assert!(run_as_admin(Path::new("winsentinel.exe"), &[]).is_err());
    }
}
