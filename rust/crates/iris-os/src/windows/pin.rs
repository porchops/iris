//! A held process handle for a process iris did not spawn (a persisted record's pid). While it is open the number is not handed out
//! again, so what is read through it, and what is later done through it, concerns the one process that was confirmed.
//!
//! The handle also carries the right to end that process, so that whatever ends it does so through the handle that was checked and
//! never through a second open. [`Pinned::end`] is the one thing here that ends anything, and only against a recorded start time.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::System::Threading::{PROCESS_TERMINATE, TerminateProcess};

use crate::snapshot::{self, Snapshot};

/// Why a process could not be pinned.
#[derive(Debug)]
pub enum PinError {
    /// No running process has that number, or (from [`pin_recorded`]) the one that has it is not the recorded one.
    Gone,
    /// Anything else, a refusal included: iris cannot say, so it must neither signal nor forget.
    Unavailable(io::Error),
}

/// Why a pinned process was not ended.
#[derive(Debug)]
pub enum EndFailure {
    /// It has exited, or it is not the recorded process: nothing was done.
    Gone,
    /// It could not be read or ended.
    Failed(io::Error),
}

/// A process held by a handle.
#[derive(Debug)]
pub struct Pinned {
    handle: OwnedHandle,
    pid: u32,
}

/// Hold the running process that has the number `pid`.
pub fn pin(pid: u32) -> Result<Pinned, PinError> {
    let handle = snapshot::open(pid, snapshot::READ | PROCESS_TERMINATE).map_err(PinError::Unavailable)?.ok_or(PinError::Gone)?;
    if snapshot::exited(handle.as_handle()).map_err(PinError::Unavailable)? {
        return Err(PinError::Gone);
    }
    Ok(Pinned { handle, pid })
}

/// [`pin`] for a recorded `(pid, start time)`: the start time is read through the handle that is returned, and a process with
/// another one has only the number, so it is [`PinError::Gone`].
pub fn pin_recorded(pid: u32, starttime: u64) -> Result<Pinned, PinError> {
    let pinned = pin(pid)?;
    let now = snapshot::creation_time(pinned.handle.as_handle()).map_err(PinError::Unavailable)?;
    if now != starttime {
        return Err(PinError::Gone);
    }
    Ok(pinned)
}

/// How long a process that refuses to be ended is given to show that it was leaving anyway. It was measured at under 4 ms for a
/// small one.
const EXITING: Duration = Duration::from_millis(250);

/// End the process behind a handle that carries the right to. `Ok(false)` is a process that had exited or was exiting: Windows
/// answers "access denied" for one that is on its way out and not signalled yet, so that answer alone is waited on, briefly.
pub(crate) fn terminate(process: BorrowedHandle<'_>) -> io::Result<bool> {
    // SAFETY: a live handle.
    if unsafe { TerminateProcess(process.as_raw_handle(), 1) } != 0 {
        return Ok(true);
    }
    let failure = io::Error::last_os_error();
    let wait = if failure.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) { EXITING } else { Duration::ZERO };
    if snapshot::wait_exit(process, wait)? { Ok(false) } else { Err(failure) }
}

impl Pinned {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// One observation of the pinned process, `Ok(None)` once it has exited.
    pub fn snapshot(&self) -> io::Result<Option<Snapshot>> {
        snapshot::observe(self.pid, self.handle.as_handle())
    }

    /// End this one process (not what it started), if its start time, read now through this handle, is the recorded one. It
    /// does not wait: [`Pinned::wait_exit`] does.
    pub fn end(&self, recorded_start: u64) -> Result<(), EndFailure> {
        if snapshot::creation_time(self.handle.as_handle()).map_err(EndFailure::Failed)? != recorded_start || self.has_exited().map_err(EndFailure::Failed)? {
            return Err(EndFailure::Gone);
        }
        // one that was already on its way out was not ended by this call
        if terminate(self.handle.as_handle()).map_err(EndFailure::Failed)? { Ok(()) } else { Err(EndFailure::Gone) }
    }

    /// Wait up to `timeout` for the pinned process to have exited.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        snapshot::wait_exit(self.handle.as_handle(), timeout)
    }

    /// Has the pinned process exited? A wait of zero time on the handle, not a signal.
    pub fn has_exited(&self) -> io::Result<bool> {
        snapshot::exited(self.handle.as_handle())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::tests::{NOBODY, SYSTEM, waiting_child};

    #[test]
    fn a_recorded_start_time_that_is_not_the_process_s_is_refused() {
        let mut child = waiting_child(&[]);
        let pid = child.0.id();
        let start = snapshot::running_start(pid).expect("readable").expect("running");
        let pinned = pin_recorded(pid, start).expect("the recorded process");
        assert_eq!(pinned.pid(), pid);
        assert_eq!(pinned.snapshot().expect("readable").map(|s| s.starttime), Some(start));
        for other in [start - 1, start + 1, 0] {
            assert!(matches!(pin_recorded(pid, other), Err(PinError::Gone)), "{other}");
        }
        assert!(child.0.try_wait().expect("wait").is_none(), "nothing was done to it");
    }

    #[test]
    fn a_pinned_process_is_ended_only_against_its_recorded_start_time() {
        let mut child = waiting_child(&[]);
        let pid = child.0.id();
        let start = snapshot::running_start(pid).expect("readable").expect("running");
        let pinned = pin(pid).expect("pinned");
        for other in [start - 1, start + 1, 0] {
            assert!(matches!(pinned.end(other), Err(EndFailure::Gone)), "{other}");
        }
        assert!(!pinned.wait_exit(Duration::from_millis(300)).expect("wait"), "a wrong start time ends nothing");
        pinned.end(start).expect("the recorded process is ended");
        assert!(pinned.wait_exit(Duration::from_secs(10)).expect("wait"));
        assert!(matches!(pinned.end(start), Err(EndFailure::Gone)), "it has exited");
        assert_eq!(child.0.wait().expect("wait").code(), Some(1));
    }

    #[test]
    fn a_refused_process_is_unavailable_and_a_missing_one_is_gone() {
        assert!(matches!(pin(SYSTEM), Err(PinError::Unavailable(e)) if e.kind() == io::ErrorKind::PermissionDenied));
        assert!(matches!(pin_recorded(SYSTEM, 1), Err(PinError::Unavailable(_))));
        assert!(matches!(pin(NOBODY), Err(PinError::Gone)));
        assert!(matches!(pin(0), Err(PinError::Gone)));
    }
}
