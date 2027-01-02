//! The one door a child is started through on Windows, and the handles held on it afterwards. Which child gets which containment
//! is `iris-proc`'s, as on Linux.
//!
//! **Every start in iris goes through here**, not only the browser's. While this door starts a child, the handles meant for it
//! are inheritable, and a child started any other way at that moment would get a copy of each.
//!
//! **The job is the tree.** A child is put in a job of its own by the call that creates it (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), so
//! it is never outside one, and whatever it starts joins the job. There are no process groups, sessions or signals here:
//! ending is ending the job. [`Lifetime::DiesWithParent`] is a job that kills on close, so the system ends the tree when this
//! process ends in any way. A [`Lifetime::Detached`] job does not, and nothing can open it again once this process has gone:
//! a later process has only the pids it recorded.
//!
//! **No console reaches back.** A child gets a console of its own with no window, so a ctrl-C typed at this process's console is
//! not delivered to it.
//!
//! **What the program does with its arguments is its own business.** They arrive as passed in anything that splits its command
//! line with `CommandLineToArgvW` or the C runtime. `cmd.exe` does not.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::windows::cmdline;
use crate::windows::job::Job;
use crate::pin;
use crate::snapshot;

/// Whether the child ends when this process does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// The job kills on close: the child and all it started end with iris (a browser).
    DiesWithParent,
    /// The job does not: the tree outlives this process (a dev server a later `iris down` stops).
    Detached,
}

/// What a child and all it starts may not exceed, set on the job before the child exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The memory all the job's processes together may commit, in bytes. An allocation past it fails.
    pub data: u64,
}

/// How one child is to be contained.
#[derive(Clone, Copy, Debug)]
pub struct Containment<'a> {
    /// An absolute path to an `.exe`.
    pub program: &'a OsStr,
    pub lifetime: Lifetime,
    /// Handles the child gets besides its three standard streams, under the same values. They need not be inheritable.
    pub keep_handles: &'a [BorrowedHandle<'a>],
    pub limits: Option<Limits>,
}

/// What one of a child's standard streams is: the null device (the default), a pipe to this process, or a handle handed over.
#[derive(Debug)]
pub struct Stdio(Stream);

#[derive(Debug)]
enum Stream {
    Null,
    Piped,
    Handle(OwnedHandle),
}

impl Stdio {
    #[must_use]
    pub fn null() -> Stdio {
        Stdio(Stream::Null)
    }

    #[must_use]
    pub fn piped() -> Stdio {
        Stdio(Stream::Piped)
    }
}

impl From<OwnedHandle> for Stdio {
    fn from(handle: OwnedHandle) -> Stdio {
        Stdio(Stream::Handle(handle))
    }
}

impl From<File> for Stdio {
    fn from(file: File) -> Stdio {
        Stdio::from(OwnedHandle::from(file))
    }
}

/// What `configure` adds to a child: the methods of `std::process::Command` that iris uses, which mean what they mean there.
/// Environment names ignore case, the last change to a name wins with its spelling, and the block is sorted by name.
#[derive(Debug)]
pub struct Command {
    args: Vec<OsString>,
    clear: bool,
    env: Vec<(OsString, Option<OsString>)>,
    cwd: Option<PathBuf>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
}

impl Command {
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Command {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    pub fn args(&mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> &mut Command {
        for arg in args {
            self.arg(arg);
        }
        self
    }

    pub fn env(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Command {
        self.env.push((name.as_ref().to_owned(), Some(value.as_ref().to_owned())));
        self
    }

    pub fn env_remove(&mut self, name: impl AsRef<OsStr>) -> &mut Command {
        self.env.push((name.as_ref().to_owned(), None));
        self
    }

    pub fn env_clear(&mut self) -> &mut Command {
        self.clear = true;
        self.env.clear();
        self
    }

    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Command {
        self.cwd = Some(dir.as_ref().to_owned());
        self
    }

    pub fn stdin(&mut self, stdio: impl Into<Stdio>) -> &mut Command {
        self.stdin = stdio.into();
        self
    }

    pub fn stdout(&mut self, stdio: impl Into<Stdio>) -> &mut Command {
        self.stdout = stdio.into();
        self
    }

    pub fn stderr(&mut self, stdio: impl Into<Stdio>) -> &mut Command {
        self.stderr = stdio.into();
        self
    }
}

/// One child's handles are inheritable at a time, and only while this is held.
pub(crate) static SPAWNING: Mutex<()> = Mutex::new(());

/// Handles made inheritable for one `CreateProcessW`, put back when dropped.
struct Inheritable(Vec<HANDLE>);

impl Inheritable {
    fn mark(handles: &[HANDLE]) -> io::Result<Inheritable> {
        let mut marked = Inheritable(Vec::new());
        for &handle in handles {
            let mut flags = 0;
            // SAFETY: a live handle and one writable word.
            if unsafe { GetHandleInformation(handle, &raw mut flags) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & HANDLE_FLAG_INHERIT == 0 {
                // SAFETY: a live handle.
                if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                marked.0.push(handle);
            }
        }
        Ok(marked)
    }
}

impl Drop for Inheritable {
    fn drop(&mut self) {
        for &handle in &self.0 {
            // SAFETY: a handle that was live when marked and is still owned by the caller.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

/// The attribute list of one `CreateProcessW`. It keeps pointers to the values it is given, so they are borrowed for its life.
struct Attributes<'a> {
    storage: Vec<u64>,
    values: std::marker::PhantomData<&'a [HANDLE]>,
}

impl<'a> Attributes<'a> {
    fn new(entries: [(u32, &'a [HANDLE]); 2]) -> io::Result<Attributes<'a>> {
        let mut size = 0;
        // SAFETY: the sizing call, which writes only `size` (and reports failure by design).
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &raw mut size) };
        let mut storage = vec![0u64; size.div_ceil(8)];
        // SAFETY: `storage` holds `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &raw mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = Attributes { storage, values: std::marker::PhantomData };
        for (attribute, values) in entries {
            // SAFETY: an initialized list, and `values` outlives it.
            let ok = unsafe { UpdateProcThreadAttribute(list.as_ptr(), 0, attribute as usize, values.as_ptr().cast(), mem::size_of_val(values), ptr::null_mut(), ptr::null()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: an initialized list, deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

/// The handle a `CreateFileW` or `CreateNamedPipeW` answered with.
fn made(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn open(name: &str, access: u32) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: a name that ends in a NUL, no security attributes (so not inheritable) and no template.
    made(unsafe { CreateFileW(name.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, ptr::null(), OPEN_EXISTING, 0, ptr::null_mut()) })
}

/// A pipe for one stream: this process's end and the child's. `std`'s `ChildStdout` and its kin read and write by overlapped
/// calls, which an anonymous pipe cannot take, so this process's end is a named pipe opened for them. The child's is ordinary.
/// The first instance of a name, with one instance: somebody who got there first makes this fail, never share.
fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let name = format!(r"\\.\pipe\iris-spawn-{}-{}-{now}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let (ours, theirs) = if child_reads { (PIPE_ACCESS_OUTBOUND, GENERIC_READ) } else { (PIPE_ACCESS_INBOUND, GENERIC_WRITE) };
    // SAFETY: a name that ends in a NUL and no security attributes (so not inheritable). Byte mode and waiting are both zero.
    let ours = made(unsafe { CreateNamedPipeW(wide.as_ptr(), ours | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 1 << 16, 1 << 16, 0, ptr::null()) })?;
    Ok((ours, open(&name, theirs)?))
}

/// The child's handle for a stream, and this process's end of it when it is a pipe.
fn stream(stdio: Stdio, child_reads: bool) -> io::Result<(OwnedHandle, Option<OwnedHandle>)> {
    Ok(match stdio.0 {
        Stream::Null => (open("NUL", if child_reads { GENERIC_READ } else { GENERIC_WRITE })?, None),
        Stream::Piped => {
            let (ours, theirs) = pipe(child_reads)?;
            (theirs, Some(ours))
        }
        Stream::Handle(handle) => (handle, None),
    })
}

/// The process and its job, shared by the [`Child`] and every [`Held`] on it. The job's handle closes with the last of them,
/// which for a child that dies with its parent ends the tree.
#[derive(Debug)]
struct Started {
    process: OwnedHandle,
    job: Job,
    pid: u32,
    /// The processes of the job that a teardown has seen and not yet seen gone. They stay until one does, so that no later
    /// call, by any hold, answers as if it had never known of them. The lock is never held across a wait.
    unconfirmed: Mutex<Members>,
}

/// A child [`spawn`] started: `std::process::Child` as far as iris uses it. **Unlike that one**, dropping the last handle on a
/// [`Lifetime::DiesWithParent`] child ends it and all it started.
#[derive(Debug)]
pub struct Child {
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
    started: Arc<Started>,
}

/// Start `what.program` contained as `what` says. `configure` adds arguments, a working directory, an environment and stdio
/// (the default is the null device for all three). The child inherits those three handles and `what.keep_handles`, no other.
/// On an error nothing was started.
pub fn spawn(what: &Containment<'_>, configure: impl FnOnce(&mut Command)) -> io::Result<Child> {
    let mut cmd = Command { args: Vec::new(), clear: false, env: Vec::new(), cwd: None, stdin: Stdio::null(), stdout: Stdio::null(), stderr: Stdio::null() };
    configure(&mut cmd);
    let Command { args, clear, env, cwd, stdin, stdout, stderr } = cmd;
    let application: Vec<u16> = cmdline::units(what.program)?.into_iter().chain([0]).collect();
    let mut line = cmdline::command_line(what.program, &args)?;
    let env = cmdline::environment(clear, std::env::vars_os(), &env)?;
    let cwd: Option<Vec<u16>> = cwd.map(|dir| cmdline::units(dir.as_os_str()).map(|units| units.into_iter().chain([0]).collect())).transpose()?;

    let (child_in, ours_in) = stream(stdin, true)?;
    let (child_out, ours_out) = stream(stdout, false)?;
    let (child_err, ours_err) = stream(stderr, false)?;
    let job = Job::new(what.lifetime == Lifetime::DiesWithParent, what.limits.map(|l| l.data))?;

    let mut handles: Vec<HANDLE> = [&child_in, &child_out, &child_err].map(|h| h.as_raw_handle()).to_vec();
    handles.extend(what.keep_handles.iter().map(|h| h.as_raw_handle()));
    // a handle named twice makes the call fail
    handles.sort_unstable();
    handles.dedup();
    let jobs = [job.0.as_raw_handle()];
    let mut attributes = Attributes::new([(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles), (PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)])?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child_in.as_raw_handle();
    startup.StartupInfo.hStdOutput = child_out.as_raw_handle();
    startup.StartupInfo.hStdError = child_err.as_raw_handle();
    startup.lpAttributeList = attributes.as_ptr();
    let mut info = PROCESS_INFORMATION::default();
    let (ok, failure) = {
        let _one = SPAWNING.lock().unwrap_or_else(PoisonError::into_inner);
        let _marked = Inheritable::mark(&handles)?;
        // SAFETY: the program, line (writable), environment and directory end in NULs and live past the call; the attribute
        // list and what it points to do too.
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                env.as_ref().map_or(ptr::null(), |block| block.as_ptr().cast()),
                cwd.as_ref().map_or(ptr::null(), |dir| dir.as_ptr()),
                (&raw const startup).cast(),
                &raw mut info,
            )
        };
        (ok, io::Error::last_os_error())
    };
    if ok == 0 {
        return Err(failure);
    }
    // nothing from here to the return can fail, so no started process is ever left behind by an error
    // SAFETY: two new handles of the call, each owned once. The thread's is closed at once.
    let (process, _) = unsafe { (OwnedHandle::from_raw_handle(info.hProcess), OwnedHandle::from_raw_handle(info.hThread)) };
    Ok(Child {
        stdin: ours_in.map(ChildStdin::from),
        stdout: ours_out.map(ChildStdout::from),
        stderr: ours_err.map(ChildStderr::from),
        started: Arc::new(Started { process, job, pid: info.dwProcessId, unconfirmed: Mutex::default() }),
    })
}

impl Started {
    fn exit_status(&self) -> io::Result<ExitStatus> {
        let mut code = 0;
        // SAFETY: a live handle and one writable word.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ExitStatus::from_raw(code))
    }

    fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        snapshot::wait_exit(self.process.as_handle(), timeout)
    }
}

impl Child {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.started.pid
    }

    /// `Ok(None)` is "still running", decided by a wait and never by the exit code (259 is one a process may exit with). An
    /// error is "could not tell".
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if !self.started.wait_exit(Duration::ZERO)? {
            return Ok(None);
        }
        self.started.exit_status().map(Some)
    }

    /// Wait for this process (not what it started) to exit. Its stdin is closed first, as `std` does.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        // SAFETY: a live handle.
        if unsafe { WaitForSingleObject(self.started.process.as_raw_handle(), INFINITE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.started.exit_status()
    }

    /// End this one process, not what it started ([`Held::kill_tree_and_wait`] ends the tree). Nothing if it has exited.
    pub fn kill(&mut self) -> io::Result<()> {
        pin::terminate(self.started.process.as_handle()).map(|_| ())
    }
}

impl AsHandle for Child {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.started.process.as_handle()
    }
}

/// What a tree that was to be ended was found to be when the time ran out.
#[derive(Debug)]
pub enum NotGone {
    /// This many processes are still in the job (at least the leader, when its exit has not been seen).
    Left(u32),
    /// It could not be told: the job or the child could not be asked, or a process of the job could not be opened to be waited
    /// for and nothing else was left.
    Unknown(io::Error),
}

/// A child held so that it can be asked about and ended together with everything it started.
#[derive(Debug)]
pub struct Held(Arc<Started>);

impl Held {
    /// Hold `child`. It does not fail: the handles are the ones the start made.
    pub fn new(child: &Child) -> io::Result<Held> {
        Ok(Held(Arc::clone(&child.started)))
    }

    /// A second hold on the same process, for a job that runs on another thread.
    pub fn try_clone(&self) -> io::Result<Held> {
        Ok(Held(Arc::clone(&self.0)))
    }

    /// Wait up to `timeout` for the child itself to have exited. Nothing is done to it.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        self.0.wait_exit(timeout)
    }

    /// How many processes the tree has now: zero only when the child and all it started have gone. A child's hidden
    /// `conhost.exe` counts.
    pub fn processes(&self) -> io::Result<u32> {
        self.0.job.processes()
    }

    /// End the whole job, then wait up to `budget` for every process in it to have exited. `Ok` means that each one seen in the
    /// job is signalled, so `snapshot` reads it as gone at once. An `Err` means the tree may still be running, so nothing it
    /// writes into may be removed yet.
    ///
    /// The job's count alone is not enough: Windows lowers it before it signals the process. So each process listed in the job
    /// is opened, confirmed through that handle to be in THIS job (a number can be reused), and waited for; the child itself is
    /// waited for through the handle its start gave. The job is first
    /// closed to new processes, so that none joins between the listing and the end, and it is listed again while waiting. One
    /// that cannot be opened is not skipped: it is tried again until no process object has its number, and if that does not
    /// happen in time the answer is `Err`.
    ///
    /// **What was seen is kept.** After an `Err` the processes not seen gone stay with the child, and a later call, through any
    /// hold, answers `Ok` only once each of them has been seen gone too. For one that refuses to be opened that can be long after
    /// it ended: its number is refused for as long as anything on the host still holds the dead process.
    ///
    /// Two calls may run at once: they share what they know, and each returns within its own budget.
    ///
    /// **Not covered:** a process that had left the job's list before the first look, because it was exiting by itself, may
    /// read as running for a few milliseconds more. So may one that joined between the listing and the end if the job could not
    /// be closed to it (a hold without that right). A process that a system service made for the tree (WMI, a COM server) was
    /// never in the job. After an `Err` the job stays closed to new processes.
    pub fn kill_tree_and_wait(&self, budget: Duration) -> Result<(), NotGone> {
        let job = &self.0.job;
        // failures of the two are read from what is left below, which also holds for a job that was already empty
        let _ = job.close_to_new();
        let known = || self.0.unconfirmed.lock().unwrap_or_else(PoisonError::into_inner);
        // looked at before the end, while all of them are surely listed; a failed look ends the tree all the same
        let _ = known().look(job, self.0.pid);
        let _ = job.terminate();
        // a budget past the end of the clock is no deadline
        let end = Instant::now().checked_add(budget);
        loop {
            let one = {
                let mut members = known();
                members.look(job, self.0.pid).map_err(NotGone::Unknown)?;
                members.drop_exited().map_err(NotGone::Unknown)?;
                let left = job.processes().map_err(NotGone::Unknown)?;
                if left == 0 && members.held.is_empty() && members.unopened.is_empty() && self.0.wait_exit(Duration::ZERO).map_err(NotGone::Unknown)? {
                    return Ok(());
                }
                if end.is_some_and(|end| Instant::now() >= end) {
                    let waited_for = u32::try_from(members.held.len()).unwrap_or(u32::MAX);
                    return Err(match members.unopened.values().next() {
                        Some(unopened) if left == 0 && waited_for == 0 => NotGone::Unknown(again(unopened)),
                        _ => NotGone::Left(left.max(waited_for).max(1)),
                    });
                }
                members.held.values().next().map(Arc::clone)
            };
            // returns as soon as that one exits
            match one {
                Some(one) => drop(snapshot::wait_exit(one.as_handle(), Duration::from_millis(5)).map_err(NotGone::Unknown)?),
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}

/// The same failure as `error`, which stays where it is kept.
fn again(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(|| io::Error::from(error.kind()), io::Error::from_raw_os_error)
}

/// The processes of a job that are still to be seen gone, by number.
#[derive(Debug, Default)]
struct Members {
    /// Held open, so the number stays theirs until they are dropped.
    held: BTreeMap<u32, Arc<OwnedHandle>>,
    /// Listed and not openable, with why.
    unopened: BTreeMap<u32, io::Error>,
}

impl Members {
    /// Take in what the job lists now. Not `leader`, the child itself: the handle its start gave answers for it, also when it
    /// refuses to be opened, and keeps its number from ever being free.
    fn look(&mut self, job: &Job, leader: u32) -> io::Result<()> {
        // those that could not be opened are asked again even when the job no longer lists them
        let again: Vec<u32> = self.unopened.keys().copied().collect();
        for pid in job.pids()?.into_iter().chain(again) {
            if pid == leader || self.held.contains_key(&pid) {
                continue;
            }
            let ours = snapshot::open(pid, snapshot::READ).and_then(|found| match found {
                Some(process) => Ok(job.contains(process.as_handle())?.then_some(process)),
                None => Ok(None),
            });
            match ours {
                Ok(Some(process)) => {
                    self.unopened.remove(&pid);
                    self.held.insert(pid, Arc::new(process));
                }
                // no process has the number, or one of somebody else's has it: ours is gone
                Ok(None) => drop(self.unopened.remove(&pid)),
                Err(e) => drop(self.unopened.insert(pid, e)),
            }
        }
        Ok(())
    }

    fn drop_exited(&mut self) -> io::Result<()> {
        let mut gone = Vec::new();
        for (&pid, process) in &self.held {
            if snapshot::exited(process.as_handle())? {
                gone.push(pid);
            }
        }
        for pid in gone {
            self.held.remove(&pid);
        }
        Ok(())
    }
}

#[cfg(test)]
impl Held {
    fn limit_flags(&self) -> io::Result<u32> {
        self.0.job.limit_flags()
    }

    /// The same child through a job handle that may only be asked, which is how a tree that will not end looks from here.
    fn without_the_right_to_end(&self) -> io::Result<Held> {
        use windows_sys::Win32::Foundation::DuplicateHandle;
        use windows_sys::Win32::System::SystemServices::JOB_OBJECT_QUERY;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        let mut job = ptr::null_mut();
        // SAFETY: this process's pseudo-handle, a live job handle and one writable handle.
        if unsafe { DuplicateHandle(GetCurrentProcess(), self.0.job.0.as_raw_handle(), GetCurrentProcess(), &raw mut job, JOB_OBJECT_QUERY, 0, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle nothing else owns.
        let job = Job(unsafe { OwnedHandle::from_raw_handle(job) });
        Ok(Held(Arc::new(Started { process: self.0.process.try_clone()?, job, pid: self.0.pid, unconfirmed: Mutex::default() })))
    }
}

/// The status of a clean exit, for a caller that is asked to wait for a child it has already reaped.
#[must_use]
pub fn exit_success() -> ExitStatus {
    ExitStatus::from_raw(0)
}

#[cfg(test)]
mod tests;
