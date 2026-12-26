//! Lets Ctrl+C, closing the window, signing out and shutdown end `watch` properly.

use crate::util::CollectError;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;
use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

/// Windows ends the process about 5 seconds after a close request, whatever we do.
const CLOSE_GRACE: Duration = Duration::from_millis(4500);

#[derive(Default)]
struct State {
    asked: bool,
    /// Windows will end the process soon.
    urgent: bool,
    finished: bool,
}

static STATE: Mutex<State> = Mutex::new(State { asked: false, urgent: false, finished: false });
static CHANGED: Condvar = Condvar::new();

fn change(f: impl FnOnce(&mut State)) {
    f(&mut STATE.lock().unwrap_or_else(PoisonError::into_inner));
    CHANGED.notify_all();
}

fn wait_until(limit: Duration, done: impl Fn(&State) -> bool) -> bool {
    let state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    let (state, _) = CHANGED.wait_timeout_while(state, limit, |s| !done(s)).unwrap_or_else(PoisonError::into_inner);
    done(&state)
}

/// Windows calls this on a thread of its own, so it may block.
unsafe extern "system" fn on_event(kind: u32) -> BOOL {
    let urgent = kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT;
    change(|s| {
        s.asked = true;
        s.urgent |= urgent;
    });
    if urgent {
        // The process ends as soon as this returns, so give the main thread time to save.
        wait_until(CLOSE_GRACE, |s| s.finished);
    }
    true.into()
}

pub fn install() -> Result<(), CollectError> {
    // SAFETY: `on_event` has the required signature and stays valid for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(on_event), true) }?;
    Ok(())
}

/// Asks for a stop, like Ctrl+C.
pub fn request() {
    change(|s| s.asked = true);
}

/// Passes on a stop request from Windows to a service. With `soon`, only seconds are left.
pub fn request_from_service(soon: bool) {
    change(|s| {
        s.asked = true;
        s.urgent |= soon;
    });
}

/// Waits for `limit`, or less if a stop was asked for. Returns whether to stop.
pub fn wait(limit: Duration) -> bool {
    wait_until(limit, |s| s.asked)
}

/// Whether there are only seconds left, because the window is closing or Windows is shutting down.
pub fn urgent() -> bool {
    wait_until(Duration::ZERO, |s| s.urgent)
}

/// Call after everything is saved.
pub fn finished() {
    change(|s| s.finished = true);
}
