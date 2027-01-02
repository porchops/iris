//! Who a process is on macOS: `(exe, start time)`, its owner, its group and its command line, and which boot this is.
//!
//! **Three answers.** A read returns a value, or `Ok(None)` / `Ok(false)` when the process is gone, or `Err` when that could not be
//! told. Gone is exactly two things: `proc_pidinfo` says there is no such process (`ESRCH`), or the number is one no process can
//! have. A zombie is neither gone nor running: [`read`] observes it as not running and [`starttime_of`] still gives its start time,
//! as on Linux. Another user's process (`EPERM`) and every other failure is `Err`, never gone.
//!
//! `proc_pidinfo(PROC_PIDTBSDINFO)` is the one read that decides whether a process is running. `sysctl KERN_PROC_PID` and a signal
//! of zero both call a zombie present, `proc_pidpath` answers for other users and fails for a live process whose executable was
//! deleted, and an audit token goes stale on `exec`: none of them may decide that a process is gone.
//!
//! The start time is microseconds since the epoch, recorded by the kernel when the process was forked: it survives `exec` and differs
//! when a pid is handed out again. (Linux counts ticks since boot instead, so a value is only comparable with one from the same OS.)

use std::ffi::{c_int, c_void};
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;

/// The most of a command line this reads, as on Linux.
pub const CMDLINE_MAX: u64 = 1 << 16;

/// `PROC_PGRP_ONLY` of `sys/proc_info.h`: list the processes of one group. `libc` does not name it.
const PROC_PGRP_ONLY: u32 = 2;

/// One observation of one process. A gone process has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub pid: u32,
    /// The effective uid, from the same read as `starttime`.
    pub uid: u32,
    /// The path `proc_pidpath` gives. In a snapshot [`read`] made, `None` for a zombie and `Some` for every other process.
    pub exe: Option<String>,
    /// Microseconds since the epoch.
    pub starttime: u64,
    /// `I`, `R`, `S`, `T` or `Z`, from `pbi_status`.
    pub state: char,
    pub pgid: u32,
    /// The arguments, each followed by a NUL, up to [`CMDLINE_MAX`] bytes, or `None` when they could not be read (a zombie's cannot).
    pub cmdline: Option<Vec<u8>>,
}

impl Snapshot {
    /// The process is not a zombie.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state != 'Z'
    }

    /// Does this process's command line carry `--user-data-dir=<dir>` as a whole argument? `false` when it could not be read.
    #[must_use]
    pub fn names_user_data_dir(&self, dir: &str) -> bool {
        self.cmdline.as_deref().is_some_and(|line| cmdline_names_user_data_dir(line, dir))
    }
}

/// Does this command line carry `--user-data-dir=<dir>` as a whole argument? The same rule as the Linux one: the directory is
/// followed by the end, a NUL or a space, and the switch preceded by the start, a NUL or a space.
#[must_use]
pub fn cmdline_names_user_data_dir(line: &[u8], dir: &str) -> bool {
    let want: Vec<u8> = [b"--user-data-dir=".as_slice(), dir.as_bytes()].concat();
    if dir.is_empty() || want.len() > line.len() {
        return false;
    }
    let boundary = |b: Option<&u8>| b.is_none_or(|c| *c == 0 || *c == b' ');
    (0..=line.len() - want.len()).any(|at| line[at..at + want.len()] == want[..] && boundary(line.get(at + want.len())) && boundary(at.checked_sub(1).and_then(|i| line.get(i))))
}

/// `pid` as a `pid_t` that names one process, `None` for a number no process can have (0, or above the largest `pid_t`).
fn one_pid(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|p| *p > 0)
}

/// So that a call which fails without setting `errno` is not read as the failure of an earlier one.
fn clear_errno() {
    // SAFETY: `__error` returns this thread's `errno`.
    unsafe { *libc::__error() = 0 };
}

/// The kernel's record of a process, a zombie's included: `Ok(None)` for no such process.
///
/// The third argument is 1 so that the kernel also answers for a process marked dead. With 0 it says `ESRCH` from the start of
/// `exit`, while other threads still run and files are still open: a process still exiting would read as gone.
fn any_info(pid: u32) -> io::Result<Option<libc::proc_bsdinfo>> {
    let Some(pid) = one_pid(pid) else { return Ok(None) };
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: integers and arrays of integers only, so all zeros is a value.
    let mut info: libc::proc_bsdinfo = unsafe { zeroed() };
    clear_errno();
    // SAFETY: the buffer is `size` bytes.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 1, (&raw mut info).cast::<c_void>(), size) };
    if n == size {
        return Ok(Some(info));
    }
    if n > 0 {
        return Err(io::Error::other(format!("proc_pidinfo({pid}) returned {n} of {size} bytes")));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ESRCH) { Ok(None) } else { Err(e) }
}

/// [`any_info`] of a running process: `Ok(None)` for no such process and for a zombie.
fn running_info(pid: u32) -> io::Result<Option<libc::proc_bsdinfo>> {
    Ok(any_info(pid)?.filter(|i| i.pbi_status != libc::SZOMB))
}

fn start_of(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec)
}

fn state_of(status: u32) -> char {
    match status {
        1 => 'I',
        2 => 'R',
        4 => 'T',
        libc::SZOMB => 'Z',
        _ => 'S',
    }
}

/// The path of the running binary, as the system reports it (another user's included). `Ok(None)` when the process is gone or a zombie.
/// A live process whose executable was deleted is `Err`.
pub fn exe_of(pid: u32) -> io::Result<Option<String>> {
    let Some(raw) = one_pid(pid) else { return Ok(None) };
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    clear_errno();
    // SAFETY: the buffer is as long as the size given.
    let n = unsafe { libc::proc_pidpath(raw, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
    if n <= 0 {
        let failure = io::Error::last_os_error();
        // the failure does not say the process is gone, so ask the read that does
        return match running_info(pid)? {
            None => Ok(None),
            Some(_) => Err(failure),
        };
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).map(Some).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("the executable path of {pid} is not UTF-8")))
}

/// The arguments of `KERN_PROCARGS2`: `argc`, the executable path, NUL padding, `argc` NUL-terminated arguments, then the
/// environment (which is not returned).
fn parse_procargs2(buf: &[u8]) -> Option<Vec<u8>> {
    let argc = usize::try_from(i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?)).ok()?;
    let rest = &buf[4..];
    let rest = &rest[rest.iter().position(|b| *b == 0)?..];
    let rest = &rest[rest.iter().position(|b| *b != 0)?..];
    let mut end = 0;
    for _ in 0..argc {
        end += rest[end..].iter().position(|b| *b == 0)? + 1;
    }
    Some(rest[..end.min(CMDLINE_MAX as usize)].to_vec())
}

/// `None` when unreadable: the call answers `EINVAL` for a gone process and a refused one alike, so it says nothing about either.
fn command_line(pid: u32) -> Option<Vec<u8>> {
    let pid = one_pid(pid)?;
    let mut max: c_int = 0;
    let mut len = size_of::<c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `max` is `len` bytes.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 2, (&raw mut max).cast::<c_void>(), &raw mut len, null_mut(), 0) } != 0 {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(max).ok()?];
    let mut len = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: `buf` is `len` bytes.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast::<c_void>(), &raw mut len, null_mut(), 0) } != 0 {
        return None;
    }
    parse_procargs2(buf.get(..len)?)
}

/// One observation of `pid`, a zombie's with no executable and no command line. `Ok(None)` when it is gone. `Err` when it could not
/// be told, or when the number was handed to another process during the reads.
pub fn read(pid: u32) -> io::Result<Option<Snapshot>> {
    let Some(first) = any_info(pid)? else { return Ok(None) };
    // no path for a zombie, nor for one that becomes a zombie here: the second read says which it was
    let exe = exe_of(pid)?;
    let cmdline = command_line(pid);
    let Some(last) = any_info(pid)? else { return Ok(None) };
    if start_of(&last) != start_of(&first) {
        return Err(io::Error::other(format!("process {pid} was replaced while it was being read")));
    }
    let (exe, cmdline) = if last.pbi_status == libc::SZOMB {
        (None, None)
    } else {
        // a running process with no path is a contradiction, never a snapshot with a part missing
        let Some(exe) = exe else { return Err(io::Error::other(format!("process {pid} had no executable path and is still running"))) };
        (Some(exe), cmdline)
    };
    Ok(Some(Snapshot { pid, uid: last.pbi_uid, exe, starttime: start_of(&last), state: state_of(last.pbi_status), pgid: last.pbi_pgid, cmdline }))
}

/// The start time of `pid` if it is running, from the one read.
pub fn running_start(pid: u32) -> io::Result<Option<u64>> {
    Ok(running_info(pid)?.map(|i| start_of(&i)))
}

/// The start time of `pid`, a zombie's included.
pub fn starttime_of(pid: u32) -> io::Result<Option<u64>> {
    Ok(any_info(pid)?.map(|i| start_of(&i)))
}

/// The process exists and is not a zombie.
pub fn is_alive(pid: u32) -> io::Result<bool> {
    Ok(running_info(pid)?.is_some())
}

/// The process group of a running process, `None` when it is gone or could not be read.
#[must_use]
pub fn getpgid(pid: u32) -> Option<u32> {
    running_info(pid).ok().flatten().map(|i| i.pbi_pgid)
}

/// The pids the kernel lists in group `pgrp`.
fn group_members(pgrp: u32) -> io::Result<Vec<libc::pid_t>> {
    let mut room = 1024usize;
    while room <= 1 << 20 {
        let mut pids: Vec<libc::pid_t> = vec![0; room];
        let bytes = (room * size_of::<libc::pid_t>()) as c_int;
        clear_errno();
        // SAFETY: the buffer is `bytes` bytes.
        let n = unsafe { libc::proc_listpids(PROC_PGRP_ONLY, pgrp, pids.as_mut_ptr().cast::<c_void>(), bytes) };
        if n <= 0 {
            // libproc returns 0 both for an empty list and for a failed call: `errno` tells them apart
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(0) { Ok(Vec::new()) } else { Err(e) };
        }
        if n < bytes {
            pids.truncate(n as usize / size_of::<libc::pid_t>());
            return Ok(pids);
        }
        // the buffer was filled, so the list may have been cut
        room *= 2;
    }
    Err(io::Error::other(format!("the member list of process group {pgrp} does not fit")))
}

/// Does the group have a member that is not a zombie? `Ok(false)` only when it is known that none is left: a member that could
/// not be read is `Err`. Group 0 is the kernel's and is never a recorded one: `Err`.
///
/// A member may fork and exit between the listing and the reads, leaving a child the listing did not name, so the group is listed
/// again until a listing names nobody who has not already been found gone.
pub fn group_alive(pgrp: u32) -> io::Result<bool> {
    if pgrp == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "process group 0 is not a group to ask about"));
    }
    if one_pid(pgrp).is_none() {
        return Ok(false);
    }
    let mut gone: Vec<libc::pid_t> = Vec::new();
    for _ in 0..8 {
        let mut refused = None;
        let mut unseen = false;
        for member in group_members(pgrp)? {
            match running_info(u32::try_from(member).unwrap_or(0)) {
                Ok(Some(info)) if info.pbi_pgid == pgrp => return Ok(true),
                // gone, a zombie, or moved to another group
                Ok(_) => {}
                Err(e) => refused = Some(e),
            }
            if !gone.contains(&member) {
                gone.push(member);
                unseen = true;
            }
        }
        if let Some(e) = refused {
            return Err(e);
        }
        if !unseen {
            return Ok(false);
        }
    }
    Err(io::Error::other(format!("process group {pgrp} kept changing while it was read")))
}

/// This boot's id, the kernel's boot session UUID, `None` when unreadable.
#[must_use]
pub fn boot_id() -> Option<String> {
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: the name is NUL-terminated, `buf` is `len` bytes, and nothing is written to the system.
    if unsafe { libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(), buf.as_mut_ptr().cast::<c_void>(), &raw mut len, null_mut(), 0) } != 0 {
        return None;
    }
    let id = std::ffi::CStr::from_bytes_until_nul(buf.get(..len)?).ok()?.to_str().ok()?;
    (!id.is_empty()).then(|| id.to_string())
}

/// The effective uid this process runs as, the one a directory it makes belongs to.
#[must_use]
pub fn own_uid() -> Option<u32> {
    // SAFETY: no arguments, cannot fail.
    Some(unsafe { libc::geteuid() })
}

#[cfg(test)]
mod tests;
