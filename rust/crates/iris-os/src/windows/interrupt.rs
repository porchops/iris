//! The system calls under the operator's interrupt (ctrl-C): the console control routines, the event that wakes the cleanup
//! thread and what is done to stdio before a teardown. The names are the Linux module's. What runs on an interrupt, in what
//! order, and which thread parks meanwhile is `iris-proc`'s `interrupt` module.
//!
//! The system calls a routine on a new thread of this process for each event, the last registered first, until one answers
//! that it took the event. If none does, the default ends the process with `STATUS_CONTROL_C_EXIT`.
//!
//! **A close, a logoff and a shutdown cannot be refused.** The process is ended when the routine returns, so the routine that
//! takes one never returns: the cleanup thread ends the process. Windows ends it all the same when its own time limit runs out,
//! by default 5 seconds (`SPI_GETHUNGAPPTIMEOUT` for a close, `SPI_GETWAITTOKILLTIMEOUT` for the other two). A close was
//! measured at 5.0 seconds, and ends with the same exit code whether or not the cleanup had finished.
//!
//! **A program that has loaded `user32.dll` or `gdi32.dll` is not told of a logoff or a shutdown** this way (Microsoft's
//! documentation of `SetConsoleCtrlHandler`; no logoff was tried). This crate's test program has both loaded, so iris
//! must not count on either.
//!
//! **There is no `is_ignored`.** Windows has no documented way to ask whether whoever started this process disabled ctrl-C.
//! A process for which it is disabled is not sent the event at all, and adding a routine does not turn it back on.

use std::fs::OpenOptions;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use windows_sys::Win32::Foundation::{FALSE, STATUS_CONTROL_C_EXIT, TRUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, PHANDLER_ROUTINE, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler, SetStdHandle};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, INFINITE, SetEvent, TerminateProcess, WaitForSingleObject};
use windows_sys::core::BOOL;

/// The event a routine sets. Made by the first [`wake_pipe`] and never closed: a routine may run at any time.
static WAKE: OnceLock<OwnedHandle> = OnceLock::new();
/// Set on the first event taken, never cleared: from then on the process is on its way to ending.
static IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Has an interrupt been taken since this process started? Once true, the process is being ended by it.
#[must_use]
pub fn in_progress() -> bool {
    IN_PROGRESS.load(SeqCst)
}

/// Wake the cleanup thread, and say whether this was the first event taken in the process's life. A later one wakes nothing.
/// One swap, so of two events that arrive together only one is the first.
fn take(wake: &OwnedHandle) -> bool {
    let first = !IN_PROGRESS.swap(true, SeqCst);
    if first {
        // SAFETY: an event this process made and never closes.
        unsafe { SetEvent(wake.as_raw_handle()) };
    }
    first
}

/// End this process with what a shell sees from a program that ctrl-C ended. `TerminateProcess` and not `ExitProcess`, which
/// runs the libraries' exit code after stopping the other threads wherever they are, locks held.
fn end() -> ! {
    // SAFETY: this process's pseudo-handle.
    unsafe { TerminateProcess(GetCurrentProcess(), STATUS_CONTROL_C_EXIT as u32) };
    // not reached: a process may always end itself
    std::process::abort()
}

/// [`Handler`]'s routine: ctrl-C and nothing else.
unsafe extern "system" fn on_interrupt(event: u32) -> BOOL {
    let Some(wake) = WAKE.get().filter(|_| event == CTRL_C_EVENT) else { return FALSE };
    if !take(wake) {
        // a ctrl-C after the first event is the operator insisting: no more cleanup
        end();
    }
    TRUE
}

/// [`Termination`]'s routine: every event but ctrl-C.
unsafe extern "system" fn on_termination(event: u32) -> BOOL {
    let Some(wake) = WAKE.get() else { return FALSE };
    match event {
        // a repeat is taken and does nothing: the teardown is already running
        CTRL_BREAK_EVENT => {
            take(wake);
            TRUE
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            take(wake);
            loop {
                std::thread::park();
            }
        }
        _ => FALSE,
    }
}

/// Point standard output and standard error at the null device for the rest of the process's life. A job that panics writes to
/// standard error, and a write to a pipe nobody reads blocks for good, so the thread that must end the process would be stuck.
/// The old handles stay open: another thread may be blocked in a write to one.
pub fn silence_stdio() {
    // with no null device to be had, no handle at all: `std` drops what is written to one
    let null = OpenOptions::new().write(true).open("NUL").map_or(ptr::null_mut(), IntoRawHandle::into_raw_handle);
    for stream in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: a handle that is never closed, or none.
        unsafe { SetStdHandle(stream, null) };
    }
}

/// What the cleanup thread waits on. An event and not a pipe: the name is the Linux module's.
pub struct Wake {
    event: &'static OwnedHandle,
}

/// Make the event the routines set. Call it before [`Handler::install`] or [`Termination::install`], and keep the [`Wake`] on
/// the thread that waits. Without it they take nothing and every event keeps its default action.
pub fn wake_pipe() -> io::Result<Wake> {
    if WAKE.get().is_none() {
        // SAFETY: no security attributes and no name. It resets itself and starts unset.
        let event = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle nothing else owns. If another thread got there first, this one is closed here.
        let _ = WAKE.set(unsafe { OwnedHandle::from_raw_handle(event) });
    }
    WAKE.get().map(|event| Wake { event }).ok_or_else(|| io::Error::other("no event to wake on"))
}

impl Wake {
    /// Block until an interrupt is taken (`true`), or until the wait fails, so that nothing can ever wake the caller (`false`).
    #[must_use]
    pub fn wait(&self) -> bool {
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(self.event.as_raw_handle(), INFINITE) == WAIT_OBJECT_0 }
    }
}

/// One routine in this process's list, taken out again when dropped.
struct Registered(PHANDLER_ROUTINE);

impl Registered {
    fn add(routine: unsafe extern "system" fn(u32) -> BOOL) -> io::Result<Registered> {
        // SAFETY: a routine of this program, which stays where it is.
        if unsafe { SetConsoleCtrlHandler(Some(routine), TRUE) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Registered(Some(routine)))
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        // SAFETY: the routine `add` registered.
        unsafe { SetConsoleCtrlHandler(self.0, FALSE) };
    }
}

/// The installed ctrl-C routine of a [`Wake`]: the first ctrl-C wakes the waiter, a second ends the process at once. Dropping
/// it takes the routine out.
pub struct Handler {
    _routine: Registered,
}

impl Handler {
    /// Install the routine. `Err` installs nothing.
    pub fn install() -> io::Result<Handler> {
        Ok(Handler { _routine: Registered::add(on_interrupt)? })
    }
}

/// The counterpart of SIGTERM and SIGHUP: CTRL_BREAK, and the console's close, the logoff and the shutdown, run the cleanup
/// too. Without it they keep their default action. Dropping it takes the routine out.
pub struct Termination {
    routine: Option<Registered>,
}

impl Termination {
    /// Take the four events. Call [`wake_pipe`] first.
    #[must_use]
    pub fn install() -> Termination {
        Termination { routine: Registered::add(on_termination).ok() }
    }

    /// Was nothing taken?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routine.is_none()
    }
}

/// End this process as the interrupt that was taken would have: every event's default action exits with the same code.
pub fn die_as_taken() -> ! {
    end()
}

static HOLD_FLAG: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_hold(event: u32) -> BOOL {
    if event != CTRL_C_EVENT {
        return FALSE;
    }
    HOLD_FLAG.store(true, SeqCst);
    TRUE
}

/// A ctrl-C that only SETS A FLAG, for a loop that closes what it holds and ENDS NORMALLY (the Linux module says which). A
/// process with ctrl-C disabled is sent none, so the flag stays unset there. Restored on drop.
pub struct Flag {
    _routine: Registered,
}

impl Flag {
    /// Install the flag. `Err` installs nothing and the caller holds without it.
    ///
    /// # Errors
    /// The routine could not be registered.
    pub fn install() -> io::Result<Flag> {
        HOLD_FLAG.store(false, SeqCst);
        Ok(Flag { _routine: Registered::add(on_hold)? })
    }

    /// Has a ctrl-C been taken since this flag was installed?
    #[must_use]
    pub fn taken(&self) -> bool {
        HOLD_FLAG.load(SeqCst)
    }
}

#[cfg(test)]
mod tests;
