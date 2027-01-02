//! Who a process is, as a persisted record can say it (SPEC I-3): `(exe, start time)`, the boot it belongs to, its group.
//!
//! The registries outlive reboots and are user-writable, so a recorded pid is a claim and never an identity. What a record can
//! be checked against is read here, from `/proc` on Linux (SPEC supervisor table). There is NO signal-0 probe: liveness is
//! `/proc/<pid>/stat` readable and not a zombie, the form the table asks of every OS. A held pidfd (the in-process handle that
//! pins a pid) is `iris-proc`'s (P8-18); this is the persisted half, and since P8-18 it reads through `iris_proc::snapshot`:
//! [`Procs::observe`] is ONE bracketed observation of a pid, which is what a decision (a record's confirmation, a teardown)
//! reads, once, instead of asking `/proc` three separate questions that three different processes could answer.
//!
//! The reads sit behind [`Procs`] so a decision (a record's confirmation, a teardown) is a pure function of what the trait
//! answers, and a test can put any process, boot or group in front of the Rust without starting one.

use std::io;

use iris_proc::snapshot;

/// The largest pid the C `pid_t` holds. A record naming a pid outside `1..=PID_MAX` cannot name a process, and is never read
/// further: `kill(-1, 0)` is a broadcast and `kill(0, ..)` a group, which is why the Python checks the range first.
pub const PID_MAX: i64 = 0x7FFF_FFFF;

/// One observation of one process: everything a decision about a recorded pid needs, read together (see
/// [`iris_proc::snapshot::read_in`], which brackets it so it is one process or nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    /// Not a zombie.
    pub running: bool,
    pub exe: Option<String>,
    pub starttime: Option<u64>,
    pub pgid: Option<u32>,
    /// The process's own command line, `None` when it could not be read (or the implementation cannot say): never confirms.
    pub cmdline: Option<Vec<u8>>,
}

impl Observed {
    /// Does the process's own command line carry `--user-data-dir=<dir>` as a whole argument?
    #[must_use]
    pub fn names_user_data_dir(&self, dir: &str) -> bool {
        self.cmdline.as_deref().is_some_and(|line| iris_proc::snapshot::cmdline_names_user_data_dir(line, dir))
    }
}

/// What the registries ask about a process.
///
/// **Three answers, not two.** A read of one process returns `Ok(None)` or `Ok(false)` when it is gone, and `Err` when it could not
/// be told (a platform may refuse to say anything about a process that exists). A refusal is never a `None`: a caller that gets
/// `Err` removes, drops, signals, reuses and reports as ended nothing on the strength of it.
///
/// The Linux reader never answers `Err`: it takes a failed read of `/proc` as no answer. `/proc/<pid>/stat` is readable by everyone,
/// so that normally means gone, but not always: with no file descriptor left, running processes (the caller included) read as gone.
/// `group_alive` skips a member whose stat it cannot read, and answers true when it cannot list `/proc`. `exe_of` (and
/// `Observed::exe`) is also `None` for a link that cannot be read or is not UTF-8.
pub trait Procs {
    /// ONE observation of `pid`, `None` when no readable process has that number. A zombie is observed with `running: false`.
    /// The default composes the separate reads (for a fake table that implements only those) and reports no command line, so a
    /// browser whose command line cannot be read is never confirmed by an implementation that cannot read it.
    fn observe(&self, pid: u32) -> io::Result<Option<Observed>> {
        if !self.is_alive(pid)? {
            return Ok(None);
        }
        Ok(Some(Observed { running: true, exe: self.exe_of(pid)?, starttime: self.starttime_of(pid)?, pgid: self.getpgid(pid), cmdline: None }))
    }

    /// The start time of `pid` if it is a running (not zombie) process, from as little as one read: all a decision about a recorded
    /// CREATOR needs. The default composes the separate reads; the Linux reader reads `stat` once and nothing of the process's
    /// arguments, so what it costs does not depend on what a stranger put in them (P8-18, audit LOW-4).
    fn running_start(&self, pid: u32) -> io::Result<Option<u64>> {
        if self.is_alive(pid)? { self.starttime_of(pid) } else { Ok(None) }
    }

    /// The resolved binary behind a pid (`readlink /proc/<pid>/exe`).
    fn exe_of(&self, pid: u32) -> io::Result<Option<String>>;
    /// Field 22 of `/proc/<pid>/stat` (ticks since boot).
    fn starttime_of(&self, pid: u32) -> io::Result<Option<u64>>;
    /// The process exists and is not a zombie. Read, never signalled.
    fn is_alive(&self, pid: u32) -> io::Result<bool>;
    /// The process group of a live pid (field 5 of its stat line). `None` for a running process is "could not be read": a teardown with a
    /// recorded group to match signals nothing and says it was unread, so that its record is kept, and an app's record stays held.
    fn getpgid(&self, pid: u32) -> Option<u32>;
    /// The group has a member that is not a zombie. `Ok(false)` only when it is known that no live member is left, `Err` when that could
    /// not be told.
    fn group_alive(&self, pgid: u32) -> io::Result<bool>;
    /// This boot's id (`/proc/sys/kernel/random/boot_id`), `None` when unreadable.
    fn boot_id(&self) -> Option<String>;
}

pub use iris_proc::snapshot::starttime_from_stat;

/// The uid this process runs as, `None` when it cannot be read. Asked of the same module the start time comes from, so a
/// platform supplies both or neither: the orphan sweep needs the two together.
#[must_use]
pub fn own_uid() -> Option<u32> {
    iris_proc::snapshot::own_uid()
}

/// The Linux reader: `/proc` itself, or another root for a test that wants a fake tree.
#[derive(Clone, Debug)]
pub struct LinuxProc {
    root: String,
}

impl Default for LinuxProc {
    fn default() -> Self {
        LinuxProc { root: snapshot::PROC_ROOT.to_string() }
    }
}

impl Procs for LinuxProc {
    fn observe(&self, pid: u32) -> io::Result<Option<Observed>> {
        Ok(snapshot::read_in(&self.root, pid).map(|s| Observed { running: s.is_running(), exe: s.exe, starttime: Some(s.starttime), pgid: Some(s.pgid), cmdline: s.cmdline }))
    }

    fn running_start(&self, pid: u32) -> io::Result<Option<u64>> {
        Ok(snapshot::running_start_in(&self.root, pid))
    }

    fn exe_of(&self, pid: u32) -> io::Result<Option<String>> {
        Ok(snapshot::exe_in(&self.root, pid))
    }

    fn starttime_of(&self, pid: u32) -> io::Result<Option<u64>> {
        Ok(snapshot::starttime_in(&self.root, pid))
    }

    fn is_alive(&self, pid: u32) -> io::Result<bool> {
        Ok(snapshot::is_alive_in(&self.root, pid))
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        snapshot::pgid_in(&self.root, pid)
    }

    fn group_alive(&self, pgid: u32) -> io::Result<bool> {
        Ok(snapshot::group_alive_in(&self.root, pgid))
    }

    fn boot_id(&self) -> Option<String> {
        snapshot::boot_id_in(&self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_proc::snapshot::state_and_group;
    use std::fs;

    #[test]
    fn the_stat_line_is_read_from_the_last_paren() {
        let stat = "123 (a) b ) c) S 1 456 789 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 1 2";
        assert_eq!(starttime_from_stat(stat), Some(98765));
        assert_eq!(state_and_group(stat), Some(('S', 456)));
        assert_eq!(starttime_from_stat("garbage"), None);
    }

    #[test]
    fn a_zombie_is_not_alive_and_a_group_of_only_zombies_is_gone() {
        use std::os::unix::process::CommandExt;
        // our own child, in its own group, that exits and is NOT waited for: the kernel keeps its table entry (a zombie)
        let mut child = std::process::Command::new("true").process_group(0).spawn().expect("true");
        let pid = child.id();
        let p = LinuxProc::default();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| state_and_group(&s).map(|(c, _)| c) != Some('Z')) {
            assert!(std::time::Instant::now() < end, "the child never became a zombie");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!p.is_alive(pid).unwrap(), "a zombie holds no port and does no work: a corpse is not alive");
        assert!(p.starttime_of(pid).unwrap().is_some(), "though its entry is still readable");
        assert!(!p.group_alive(pid).unwrap(), "and a group whose only member is a zombie is gone");
        child.wait().unwrap();
        assert!(!p.is_alive(pid).unwrap());
    }

    #[test]
    fn this_process_is_alive_and_has_an_identity() {
        let p = LinuxProc::default();
        let me = std::process::id();
        assert!(p.is_alive(me).unwrap());
        assert!(p.exe_of(me).unwrap().is_some());
        assert!(p.starttime_of(me).unwrap().is_some());
        assert!(p.getpgid(me).is_some());
        assert!(!p.is_alive(PID_MAX as u32).unwrap());
        assert!(p.boot_id().is_some_and(|b| b.len() >= 32));
    }
}
