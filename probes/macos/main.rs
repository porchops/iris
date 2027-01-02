//! What macOS lets an ordinary user's process do with a headless Chrome and with another process: the facts a macOS port of
//! iris rests on. Run on a Mac by `.github/workflows/mac-probe.yml`:
//!
//! ```text
//! rustc --edition 2024 -o probe probes/macos/main.rs
//! ./probe <path to chrome-headless-shell> <pinned version>
//! ```
//!
//! No manifest and no dependency on purpose: `bin/gate` admits manifests under `rust/` only, and only workspace members there.
//! Every operating system call is declared here by hand, from the XNU and libSystem headers.
//!
//! Each item is measured against a process this program started itself, never "the call answered", and carries at least one
//! control that must fail, except the one that is only an observation (quarantine, where nothing is shown to be blocked). See
//! `verdict.rs` for how the answers and the exit status come out. Chrome is spoken to over the
//! pipe on descriptors 3 and 4 only; no debugging port is ever asked for.

mod verdict;

use std::ffi::{c_char, c_int, c_void};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use verdict::{Item, Ps, browser_broke_off, parse_procargs2, read_ps, render, sandbox_answer, signal_answer, survivors, tool_says};

const REQUIRED: &[&str] = &[
    "pipe-roundtrip",
    "exit-on-pipe-close",
    "start-time-and-uid",
    "exe-path",
    "command-line",
    "reused-pid",
    "safe-signal",
    "exec-makes-token-stale",
    "exe-path-after-delete",
    "quarantine-attribute-on-download",
    "code-signature-valid",
    "gatekeeper-accepts",
    "runs-as-downloaded",
    "quarantined-copy-observation",
    "sandbox-on",
    "gone-vs-refused:proc_pidinfo",
    "gone-vs-refused:proc_pidinfo-arg-1",
    "gone-vs-refused:sysctl-kern-proc-pid",
    "gone-vs-refused:sysctl-procargs2",
    "gone-vs-refused:proc_pidpath",
    "gone-vs-refused:kill-0",
    "gone-vs-refused:task_name_for_pid",
];

// ---- operating system declarations --------------------------------------------------------------------------------------

/// `struct proc_bsdinfo` (xnu `bsd/sys/proc_info.h`), 136 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdInfo {
    flags: u32,
    status: u32,
    xstatus: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    ruid: u32,
    rgid: u32,
    svuid: u32,
    svgid: u32,
    rfu_1: u32,
    comm: [u8; 16],
    name: [u8; 32],
    nfiles: u32,
    pgid: u32,
    pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    nice: i32,
    start_tvsec: u64,
    start_tvusec: u64,
}
const _: () = assert!(size_of::<ProcBsdInfo>() == 136);

/// `audit_token_t`: val[1] is the effective uid, val[5] the pid, val[7] the pid version.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct AuditToken {
    val: [u32; 8],
}

const PROC_PIDTBSDINFO: c_int = 3;
const CTL_KERN: c_int = 1;
const KERN_ARGMAX: c_int = 8;
const KERN_PROC: c_int = 14;
const KERN_PROC_PID: c_int = 1;
const KERN_PROCARGS2: c_int = 49;
const TASK_AUDIT_TOKEN: u32 = 15;
const F_DUPFD: c_int = 0;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
const SIGKILL: c_int = 9;
const POLLIN: i16 = 1;
/// `RTLD_DEFAULT` is `(void *)-2` on macOS.
const RTLD_DEFAULT: isize = if cfg!(target_os = "macos") { -2 } else { 0 };

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, size: c_int) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, size: u32) -> c_int;
    fn sysctl(name: *mut c_int, namelen: u32, oldp: *mut c_void, oldlenp: *mut usize, newp: *mut c_void, newlen: usize) -> c_int;
    static mach_task_self_: u32;
    fn task_name_for_pid(target: u32, pid: c_int, name: *mut u32) -> c_int;
    fn task_info(task: u32, flavor: u32, out: *mut u32, count: *mut u32) -> c_int;
    // variadic, and it must be declared so: arm64 macOS passes variadic arguments on the stack
    fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn dup2(from: c_int, to: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn fork() -> c_int;
    fn getpid() -> c_int;
    fn getuid() -> u32;
    fn pause() -> c_int;
    fn _exit(status: c_int) -> !;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn poll(fds: *mut PollFd, count: u32, timeout_ms: c_int) -> c_int;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    /// Where `errno` is.
    fn __error() -> *mut c_int;
}

// ---- process readings ---------------------------------------------------------------------------------------------------

fn os_error() -> String {
    io::Error::last_os_error().to_string()
}

fn bsd_info(pid: c_int) -> Result<ProcBsdInfo, String> {
    // SAFETY: an all-zero `ProcBsdInfo` is a valid value (integers only).
    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let size = size_of::<ProcBsdInfo>() as c_int;
    // SAFETY: the buffer is `size` bytes.
    let n = unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if n == size { Ok(info) } else { Err(format!("proc_pidinfo({pid}) returned {n} of {size}: {}", os_error())) }
}

fn exe_path(pid: c_int) -> Result<PathBuf, String> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: the buffer is as long as the size given.
    let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return Err(format!("proc_pidpath({pid}) returned {n}: {}", os_error()));
    }
    buf.truncate(n as usize);
    Ok(PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(buf)))
}

fn command_line(pid: c_int) -> Result<Vec<Vec<u8>>, String> {
    let mut max: c_int = 0;
    let mut len = size_of::<c_int>();
    let mut mib = [CTL_KERN, KERN_ARGMAX];
    // SAFETY: `max` is `len` bytes.
    if unsafe { sysctl(mib.as_mut_ptr(), 2, (&raw mut max).cast(), &raw mut len, std::ptr::null_mut(), 0) } != 0 || max <= 0 {
        return Err(format!("sysctl KERN_ARGMAX: {}", os_error()));
    }
    let mut buf = vec![0u8; max as usize];
    let mut len = buf.len();
    let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
    // SAFETY: `buf` is `len` bytes.
    if unsafe { sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0) } != 0 {
        return Err(format!("sysctl KERN_PROCARGS2({pid}): {}", os_error()));
    }
    buf.truncate(len);
    parse_procargs2(&buf).ok_or_else(|| format!("KERN_PROCARGS2({pid}) gave {len} bytes that do not hold the arguments"))
}

fn audit_token(pid: c_int) -> Result<AuditToken, String> {
    let mut name = 0u32;
    // SAFETY: reading the task-self port libSystem set up, and one valid out pointer.
    let kr = unsafe { task_name_for_pid(mach_task_self_, pid, &raw mut name) };
    if kr != 0 {
        return Err(format!("task_name_for_pid({pid}) returned kern_return {kr}"));
    }
    let mut token = AuditToken { val: [0; 8] };
    let mut count = 8u32;
    // SAFETY: `token` is `count` 32-bit words.
    let kr = unsafe { task_info(name, TASK_AUDIT_TOKEN, token.val.as_mut_ptr(), &raw mut count) };
    if kr != 0 || count != 8 {
        return Err(format!("task_info(TASK_AUDIT_TOKEN, {pid}) returned kern_return {kr}, {count} words"));
    }
    Ok(token)
}

type SignalWithToken = unsafe extern "C" fn(*mut AuditToken, c_int) -> c_int;

fn signal_with_token_fn() -> Option<SignalWithToken> {
    // looked up at run time, so that a system without it is an answer and not a link error
    // SAFETY: a NUL-terminated name.
    let symbol = unsafe { dlsym(RTLD_DEFAULT as *mut c_void, c"proc_signal_with_audittoken".as_ptr()) };
    // SAFETY: the symbol, when present, has this signature (xnu `libproc.h`).
    (!symbol.is_null()).then(|| unsafe { std::mem::transmute::<*mut c_void, SignalWithToken>(symbol) })
}

/// Send `sig` to exactly the process `token` names. `Ok` when the call says it did.
fn signal_token(send: SignalWithToken, token: AuditToken, sig: c_int) -> Result<String, String> {
    let mut token = token;
    // SAFETY: one valid token.
    let r = unsafe { send(&raw mut token, sig) };
    let text = format!("proc_signal_with_audittoken(pid {}, pidversion {}, signal {sig}) returned {r}", token.val[5], token.val[7]);
    if r == 0 { Ok(text) } else { Err(format!("{text} (last error: {})", os_error())) }
}

// ---- processes this program starts --------------------------------------------------------------------------------------

/// A child of ours, killed and reaped when dropped.
struct Owned(Child);

impl Owned {
    fn pid(&self) -> c_int {
        self.0.id() as c_int
    }

    fn exit_within(&mut self, wait: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + wait;
        loop {
            if let Ok(Some(status)) = self.0.try_wait() {
                return Some(status);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // a child we are not allowed to kill (the root one) is not waited for, or this would hang
        if self.exit_within(Duration::ZERO).is_none() && self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

/// This program again, doing nothing, with an argument vector we chose.
fn holder(args: &[&str]) -> io::Result<Owned> {
    let me = std::env::current_exe()?;
    Command::new(me).arg("--hold").args(args).stdin(Stdio::null()).stdout(Stdio::null()).spawn().map(Owned)
}

struct Ran {
    status: Option<ExitStatus>,
    output: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.status.is_some_and(|s| s.success())
    }

    /// Yes or no as the tool's own exit status says it, or nothing: a timeout or an unexpected status is not an answer.
    fn says(&self, no_codes: &[i32]) -> Option<bool> {
        tool_says(self.status.and_then(|s| s.code()), no_codes)
    }

    fn describe(&self) -> String {
        let how = match self.status {
            None => "did not finish in time (killed)".to_string(),
            Some(s) => match (s.code(), s.signal()) {
                (Some(c), _) => format!("exit {c}"),
                (None, sig) => format!("killed by signal {}", sig.unwrap_or(0)),
            },
        };
        let text = self.output.trim().replace('\n', " | ");
        format!("{how}: {}", text.chars().take(1500).collect::<String>())
    }
}

/// Why there is nothing from a command: the program would not start, or this probe could not set up to run it.
enum RunError {
    Start(String),
    Setup(String),
}

impl From<RunError> for String {
    fn from(e: RunError) -> String {
        match e {
            RunError::Start(why) | RunError::Setup(why) => why,
        }
    }
}

/// Run a command to its end or to `wait`. Output goes to a file, so a grandchild that keeps it open cannot hang this.
fn run(dir: &Path, program: impl AsRef<std::ffi::OsStr>, args: &[&str], wait: Duration) -> Result<Ran, RunError> {
    let log = dir.join("command.log");
    let setup = |e: io::Error| RunError::Setup(format!("no log file for the command: {e}"));
    let file = File::create(&log).map_err(setup)?;
    let errors = file.try_clone().map_err(setup)?;
    let name = program.as_ref().to_string_lossy().into_owned();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(errors)
        .spawn()
        .map(Owned)
        .map_err(|e| RunError::Start(format!("could not start {name}: {e}")))?;
    let status = child.exit_within(wait);
    drop(child);
    let output = String::from_utf8_lossy(&fs::read(&log).unwrap_or_default()).into_owned();
    Ok(Ran { status, output })
}

// ---- the browser pipe ---------------------------------------------------------------------------------------------------

struct Piped {
    child: Group,
    to_child: PipeWriter,
    from_child: PipeReader,
    pending: Vec<u8>,
}

/// `fd` duplicated at 5 or above and marked close-on-exec, so placing it on 3 or 4 cannot clobber another end.
fn above_four(fd: c_int) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD` on an open descriptor; the result is new and owned by nothing else.
    let moved = unsafe { fcntl(fd, F_DUPFD, 5 as c_int) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by `fcntl`.
    let moved = unsafe { OwnedFd::from_raw_fd(moved) };
    // SAFETY: `F_SETFD` on a descriptor we own.
    if unsafe { fcntl(moved.as_raw_fd(), F_SETFD, FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(moved)
}

impl Piped {
    /// Start `cmd` with our pipes on its descriptors 3 (it reads) and 4 (it writes).
    fn spawn(mut cmd: Command) -> io::Result<Piped> {
        // hold 0 to 4 against reuse, so neither these pipes nor the ones std makes for the spawn can land on 3 or 4
        let mut held = Vec::new();
        loop {
            let null = File::open("/dev/null")?;
            if null.as_raw_fd() >= 5 {
                break;
            }
            held.push(null);
        }
        let (child_reads, to_child) = io::pipe()?;
        let (from_child, child_writes) = io::pipe()?;
        let child_reads = above_four(child_reads.as_raw_fd())?;
        let child_writes = above_four(child_writes.as_raw_fd())?;
        let (r, w) = (child_reads.as_raw_fd(), child_writes.as_raw_fd());
        // SAFETY: between fork and exec only `dup2`; both descriptors outlive the spawn.
        unsafe {
            cmd.pre_exec(move || {
                if dup2(r, 3) < 0 || dup2(w, 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = Group(Owned(cmd.spawn()?));
        drop((child_reads, child_writes, held));
        Ok(Piped { child, to_child, from_child, pending: Vec::new() })
    }

    fn send(&mut self, message: &str) -> io::Result<()> {
        self.to_child.write_all(message.as_bytes())?;
        self.to_child.write_all(b"\0")
    }

    /// Bytes from the child, waiting at most `wait`. `Ok(0)` is end of file.
    fn read_some(&mut self, chunk: &mut [u8], wait: Duration) -> Result<usize, String> {
        let mut p = PollFd { fd: self.from_child.as_raw_fd(), events: POLLIN, revents: 0 };
        // SAFETY: one valid `pollfd`.
        let ready = unsafe { poll(&raw mut p, 1, wait.as_millis().max(1) as c_int) };
        if ready == 0 {
            return Err("timed out".to_string());
        }
        if ready < 0 {
            return Err(format!("poll: {}", os_error()));
        }
        self.from_child.read(chunk).map_err(|e| e.to_string())
    }

    /// The next NUL-ended message that starts the reply to `id`.
    fn reply(&mut self, id: u32, wait: Duration) -> Result<String, String> {
        let end = Instant::now() + wait;
        let mark = format!("{{\"id\":{id},");
        let mut chunk = [0u8; 8192];
        loop {
            while let Some(at) = self.pending.iter().position(|b| *b == 0) {
                let message: Vec<u8> = self.pending.drain(..=at).collect();
                let message = String::from_utf8_lossy(&message[..at]).into_owned();
                if message.starts_with(&mark) {
                    return Ok(message);
                }
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("no reply to message {id} within {wait:?}"));
            }
            match self.read_some(&mut chunk, left) {
                Ok(0) => return Err(format!("the pipe closed before a reply to message {id}")),
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(e) if e == "timed out" => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn ask(&mut self, id: u32, message: &str, wait: Duration) -> Result<String, String> {
        self.send(message).map_err(|e| format!("write: {e}"))?;
        self.reply(id, wait)
    }
}

/// The value of the first `"key":"..."` in `json`.
fn field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mark = format!("\"{key}\":\"");
    let rest = &json[json.find(&mark)? + mark.len()..];
    rest.get(..rest.find('"')?)
}

// ---- Chrome -------------------------------------------------------------------------------------------------------------

/// The launch line iris uses, without `--no-sandbox`. `over_pipe` false leaves out `--remote-debugging-pipe` (the control).
fn chrome_command(binary: &Path, profile: &Path, sandbox: bool, over_pipe: bool, errors: &Path) -> io::Result<Command> {
    let mut cmd = Command::new(binary);
    if over_pipe {
        cmd.arg("--remote-debugging-pipe");
    }
    cmd.args(["--headless", "--disable-gpu", "--force-device-scale-factor=1", "--window-size=1280,800"])
        .args(["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader"])
        .arg(format!("--user-data-dir={}", profile.display()));
    if !sandbox {
        cmd.arg("--no-sandbox");
    }
    cmd.arg("about:blank").stdin(Stdio::null()).stdout(Stdio::null()).stderr(File::create(errors)?).process_group(0);
    Ok(cmd)
}

/// A browser's child process, which leads its own group: dropped, the whole group is killed.
struct Group(Owned);

impl std::ops::Deref for Group {
    type Target = Owned;
    fn deref(&self) -> &Owned {
        &self.0
    }
}

impl std::ops::DerefMut for Group {
    fn deref_mut(&mut self) -> &mut Owned {
        &mut self.0
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // while the leader is unreaped, so that the number is still its own
        if self.0.exit_within(Duration::ZERO).is_none() {
            // SAFETY: a negative pid names the group made with `process_group(0)`.
            unsafe { kill(-self.0.pid(), SIGKILL) };
        }
    }
}

struct Chrome {
    pipe: Piped,
}

const VERSION_REQUEST: &str = "{\"id\":1,\"method\":\"Browser.getVersion\"}";

/// `(pid, command)` of every process under `root`, from `ps`.
fn descendants(dir: &Path, root: c_int) -> Result<Vec<(c_int, String)>, String> {
    let ps = run(dir, "/bin/ps", &["-axww", "-o", "pid=,ppid=,command="], Duration::from_secs(20))?;
    if !ps.ok() {
        return Err(format!("ps: {}", ps.describe()));
    }
    let rows: Vec<(c_int, c_int, String)> = ps
        .output
        .lines()
        .filter_map(|l| {
            let (pid, rest) = l.trim_start().split_once(' ')?;
            let (ppid, command) = rest.trim_start().split_once(' ')?;
            Some((pid.parse().ok()?, ppid.parse().ok()?, command.trim().to_string()))
        })
        .collect();
    let mut found: Vec<(c_int, String)> = Vec::new();
    let mut parents = vec![root];
    while let Some(parent) = parents.pop() {
        for (pid, _, command) in rows.iter().filter(|r| r.1 == parent) {
            parents.push(*pid);
            found.push((*pid, command.clone()));
        }
    }
    Ok(found)
}

fn tail(path: &Path) -> String {
    let text = String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(6)..].join(" | ")
}

/// Items `pipe-roundtrip` and `exit-on-pipe-close`.
fn pipe_items(dir: &Path, binary: &Path, version: &str) -> Vec<Item> {
    let mut trip = Item::new("pipe-roundtrip");
    let mut close = Item::new("exit-on-pipe-close");

    let ran = run(dir, binary, &["--version"], Duration::from_secs(30));
    let runs = ran.as_ref().is_ok_and(|r| r.ok() && r.output.contains(version));
    let saw = ran.map_or_else(String::from, |r| r.describe());
    trip.reference("the browser runs at all (--version)", runs, saw.clone());
    close.reference("the browser runs at all (--version)", runs, saw);

    // the plumbing, proven without Chrome: a shell that copies descriptor 3 to descriptor 4
    let mut sh = Command::new("/bin/sh");
    sh.args(["-c", "exec cat <&3 >&4"]);
    let echoed = Piped::spawn(sh).map_err(|e| e.to_string()).and_then(|mut p| {
        p.send("{\"id\":7,}").map_err(|e| e.to_string())?;
        p.reply(7, Duration::from_secs(10))
    });
    trip.reference("a shell copying fd 3 to fd 4 echoes a message back", echoed.is_ok(), format!("{echoed:?}"));

    let launch = |name: &str, over_pipe: bool| -> Result<Chrome, String> {
        let errors = dir.join(format!("{name}.stderr"));
        let cmd = chrome_command(binary, &dir.join(name), true, over_pipe, &errors).map_err(|e| e.to_string())?;
        Piped::spawn(cmd).map(|pipe| Chrome { pipe }).map_err(|e| e.to_string())
    };

    match launch("control", false) {
        Ok(mut chrome) => {
            let got = chrome.pipe.ask(1, VERSION_REQUEST, Duration::from_secs(15));
            trip.control("Chrome holding fds 3 and 4 but started without --remote-debugging-pipe answers Browser.getVersion", got.is_ok(), format!("{got:?}"));
            let early = chrome.pipe.child.exit_within(Duration::ZERO);
            trip.reference("that Chrome was still running, holding both ends, when the wait ended", early.is_none(), format!("exit: {early:?}"));
        }
        Err(e) => trip.could_not_run(format!("the control browser did not start: {e}")),
    }

    let mut chrome = match launch("pipe", true) {
        Ok(chrome) => chrome,
        Err(e) => {
            trip.could_not_run(format!("Chrome did not start: {e}"));
            close.could_not_run("Chrome did not start");
            return vec![trip, close];
        }
    };
    match chrome.pipe.ask(1, VERSION_REQUEST, Duration::from_secs(45)) {
        Ok(reply) => {
            trip.note(format!("reply over fd 4: {reply}"));
            trip.answer(reply.contains(version));
        }
        Err(e) => {
            trip.note(format!("{e}; Chrome's stderr ends: {}", tail(&dir.join("pipe.stderr"))));
            trip.answer(false);
            close.could_not_run("there was no round trip, so closing the pipe would prove nothing");
            return vec![trip, close];
        }
    }

    let pid = chrome.pipe.child.pid();
    let early = chrome.pipe.child.exit_within(Duration::from_secs(5));
    close.control("Chrome exits within 5 s while both pipes are still open", early.is_some(), format!("{early:?}"));
    if early.is_some() {
        return vec![trip, close];
    }
    let before = descendants(dir, pid).map(|tree| {
        tree.into_iter()
            .map(|(helper, command)| (format!("{helper} {}", command.chars().take(120).collect::<String>()), helper))
            .collect::<Vec<_>>()
    });
    let read_all = |tree: &[(String, c_int)]| tree.iter().map(|(name, helper)| (name.clone(), ps_read(dir, *helper))).collect::<Vec<_>>();
    match &before {
        Ok(tree) if !tree.is_empty() => {
            let reads = read_all(tree);
            close.reference("ps shows every helper running before the close", reads.iter().all(|r| matches!(r.1, Ps::Running { .. })), format!("{:?}", reads.iter().map(|r| &r.1).collect::<Vec<_>>()));
        }
        Ok(_) => close.could_not_run("no child process was listed, so whether helpers outlive it cannot be seen"),
        Err(e) => close.could_not_run(format!("child processes not listed: {e}")),
    }
    match holder(&["gone"]).and_then(|mut h| h.0.kill().and_then(|()| h.0.wait()).map(|_| h.pid())) {
        Ok(gone) => match ps_read(dir, gone) {
            Ps::CouldNotAsk(why) => close.could_not_run(why),
            read => close.control("the same reading calls a child that was killed and reaped running", matches!(read, Ps::Running { .. }), format!("{read:?}")),
        },
        Err(e) => close.could_not_run(format!("no reaped child to read: {e}")),
    }
    // take the browser apart and close both of our ends; `child` kills nothing until it is dropped
    let Piped { mut child, to_child, from_child, .. } = chrome.pipe;
    let started = Instant::now();
    drop((to_child, from_child));
    let status = child.exit_within(Duration::from_secs(20));
    match status {
        Some(s) => close.note(format!("closed both ends; Chrome exited by itself after {:?}: {s:?}", started.elapsed())),
        None => close.note("closed both ends; Chrome was still running after 20 s"),
    }
    if let Ok(tree) = before {
        std::thread::sleep(Duration::from_secs(3));
        match survivors(&read_all(&tree)) {
            Ok(left) => {
                close.note(format!("it had {} child processes before the close; still running 3 s after: {left:?} (only processes it was the parent of were looked for)", tree.len()));
                close.answer(status.is_some() && left.is_empty());
            }
            Err(e) => close.could_not_run(format!("a helper could not be asked about: {e}")),
        }
    }
    vec![trip, close]
}

/// Why a page was not driven: the browser did not do its part, or the probe could not do its own.
enum Trouble {
    Browser(String),
    Probe(String),
}

/// Start Chrome, attach to a page over the pipe and have it evaluate `6*7`. The reply is returned with the running browser.
fn open_page(dir: &Path, binary: &Path, name: &str, sandbox: bool) -> Result<(Chrome, String), Trouble> {
    let errors = dir.join(format!("{name}.stderr"));
    let cmd = chrome_command(binary, &dir.join(name), sandbox, true, &errors).map_err(|e| Trouble::Probe(e.to_string()))?;
    // the same binary ran for the control, so a spawn that fails is ours (a pipe, a fork), not the switch under test
    let mut chrome = Chrome { pipe: Piped::spawn(cmd).map_err(|e| Trouble::Probe(format!("did not start: {e}")))? };
    let wait = Duration::from_secs(45);
    let ran = (|| {
        chrome.pipe.ask(1, VERSION_REQUEST, wait)?;
        let targets = chrome.pipe.ask(2, "{\"id\":2,\"method\":\"Target.createTarget\",\"params\":{\"url\":\"about:blank\"}}", wait)?;
        let target = field(&targets, "targetId").ok_or_else(|| format!("no targetId: {targets}"))?.to_string();
        let attached = chrome.pipe.ask(
            3,
            &format!("{{\"id\":3,\"method\":\"Target.attachToTarget\",\"params\":{{\"targetId\":\"{target}\",\"flatten\":true}}}}"),
            wait,
        )?;
        let session = field(&attached, "sessionId").ok_or_else(|| format!("no sessionId: {attached}"))?.to_string();
        chrome.pipe.ask(
            4,
            &format!("{{\"id\":4,\"sessionId\":\"{session}\",\"method\":\"Runtime.evaluate\",\"params\":{{\"expression\":\"6*7\"}}}}"),
            wait,
        )
    })();
    match ran {
        Ok(reply) if reply.contains("\"value\":42") => Ok((chrome, reply)),
        Ok(reply) => Err(Trouble::Browser(format!("the page did not run a script: {reply}"))),
        Err(e) => {
            let ours = !browser_broke_off(&e);
            let why = format!("{e}; Chrome's stderr ends: {}", tail(&errors));
            Err(if ours { Trouble::Probe(why) } else { Trouble::Browser(why) })
        }
    }
}

/// Item `sandbox-on`.
fn sandbox_item(dir: &Path, binary: &Path) -> Item {
    let mut item = Item::new("sandbox-on");
    item.note("counted: every renderer and the GPU process. Reported and NOT counted: the browser process, utility services, the zygote");
    // SAFETY: a null operation asks only "is this process sandboxed".
    let sandboxed = |pid: c_int| unsafe { sandbox_check(pid, std::ptr::null(), 0) };

    match Command::new("/usr/bin/sandbox-exec").args(["-p", "(version 1)(allow default)", "/bin/sleep", "30"]).spawn().map(Owned) {
        Ok(known) => {
            std::thread::sleep(Duration::from_secs(1));
            let r = sandboxed(known.pid());
            item.reference("sandbox_check says 1 for a process started under sandbox-exec", r == 1, format!("returned {r}"));
        }
        Err(e) => item.reference("sandbox_check says 1 for a process started under sandbox-exec", false, e.to_string()),
    }
    match holder(&["not-sandboxed"]) {
        Ok(plain) => {
            let r = sandboxed(plain.pid());
            item.control("sandbox_check says sandboxed for a plain child of this program", r != 0, format!("returned {r}"));
        }
        Err(e) => item.could_not_run(format!("holder: {e}")),
    }

    // `(--type, sandbox_check)` of every child of a browser that has run a script in a page
    let children = |name: &str, sandbox: bool, notes: &mut Vec<String>| -> Result<Vec<(String, i32)>, Trouble> {
        let (chrome, evaluated) = open_page(dir, binary, name, sandbox)?;
        notes.push(format!("{name}: a page evaluated 6*7: {evaluated}"));
        let pid = chrome.pipe.child.pid();
        let tree = descendants(dir, pid).map_err(Trouble::Probe)?;
        notes.push(format!("{name}: browser process {pid} sandbox_check={}", sandboxed(pid)));
        let mut found = Vec::new();
        for (child, command) in tree {
            let switch = |wanted: &str| command.split_whitespace().find_map(|a| a.strip_prefix(wanted)).unwrap_or("-").to_string();
            let kind = switch("--type=");
            let r = sandboxed(child);
            notes.push(format!(
                "{name}: child {child} --type={kind} --utility-sub-type={} --service-sandbox-type={} sandbox_check={r} --no-sandbox-on-its-line={}",
                switch("--utility-sub-type="),
                switch("--service-sandbox-type="),
                command.contains("--no-sandbox")
            ));
            found.push((kind, r));
        }
        Ok(found)
    };

    let mut notes = Vec::new();
    let why = |t: Trouble| match t {
        Trouble::Browser(why) | Trouble::Probe(why) => why,
    };
    match children("unsandboxed", false, &mut notes).map_err(why).and_then(|found| sandbox_answer(&found).map(|_| found)) {
        Ok(found) => {
            let any = found.iter().any(|c| (c.0 == "renderer" || c.0 == "gpu-process") && c.1 != 0);
            item.control("a renderer or the GPU process of Chrome started with --no-sandbox is reported sandboxed", any, format!("{found:?}"));
        }
        Err(e) => item.could_not_run(format!("the --no-sandbox control: {e}")),
    }
    match children("sandboxed", true, &mut notes) {
        Ok(found) => match sandbox_answer(&found) {
            Ok(on) => item.answer(on),
            Err(e) => item.could_not_run(e),
        },
        // Chrome works without the sandbox (the control) and not with it: a "no"
        Err(Trouble::Browser(e)) => {
            item.note(format!("with the sandbox on: {e}"));
            item.answer(false);
        }
        Err(Trouble::Probe(e)) => item.could_not_run(e),
    }
    for n in notes {
        item.note(n);
    }
    item
}

// ---- identity, pid reuse and signals ------------------------------------------------------------------------------------

/// Cycle forks until the kernel hands `target` out again, and hold that process. Children that get another number exit at once.
fn reuse(target: c_int, within: Duration) -> Result<u64, String> {
    let end = Instant::now() + within;
    let mut forks = 0u64;
    while Instant::now() < end {
        // SAFETY: the child calls only `getpid`, `pause` and `_exit`, which are async-signal-safe.
        let pid = unsafe { fork() };
        if pid == 0 {
            // SAFETY: as above.
            unsafe {
                if getpid() == target {
                    loop {
                        pause();
                    }
                }
                _exit(0);
            }
        }
        if pid < 0 {
            return Err(format!("fork: {}", os_error()));
        }
        forks += 1;
        if pid == target {
            return Ok(forks);
        }
        // SAFETY: our own child, which is exiting.
        unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
    }
    Err(format!("pid {target} was not handed out again after {forks} forks in {within:?}"))
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Items `start-time-and-uid`, `exe-path`, `command-line`, `reused-pid` and `safe-signal`.
fn process_items(dir: &Path) -> Vec<Item> {
    let mut identity = Item::new("start-time-and-uid");
    let mut exe = Item::new("exe-path");
    let mut line = Item::new("command-line");
    let mut reused = Item::new("reused-pid");
    let mut signal = Item::new("safe-signal");

    // no such process: above the largest pid XNU hands out (99999)
    const NOBODY: c_int = 999_999;
    let args = ["--user-data-dir=/tmp/a b=c", "", "marker-7f3a"];
    let before = now();
    let child = holder(&args);
    let after = now();
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            let why = format!("our own process did not start: {e}");
            for item in [&mut identity, &mut exe, &mut line, &mut reused, &mut signal] {
                item.could_not_run(why.clone());
            }
            return vec![identity, exe, line, reused, signal];
        }
    };
    let pid = child.pid();
    let me = std::env::current_exe().unwrap_or_default();

    // a call that cannot read this very process is a broken declaration here, not a "no" about macOS
    // SAFETY: no arguments, cannot fail.
    let own = unsafe { getpid() };
    let read = bsd_info(own);
    identity.reference("proc_pidinfo reads this process itself", read.as_ref().is_ok_and(|i| i.pid == own as u32), format!("{:?}", read.map(|i| (i.pid, i.uid, i.start_tvsec))));
    let read = exe_path(own);
    exe.reference("proc_pidpath reads this process itself", read.is_ok(), format!("{read:?}"));
    let read = command_line(own);
    line.reference("KERN_PROCARGS2 reads this process itself", read.as_ref().is_ok_and(|a| a.len() == std::env::args_os().count()), format!("{:?}", read.map(|a| a.len())));

    // start time and owner, one reading
    let gone = bsd_info(NOBODY);
    identity.control("proc_pidinfo for a pid that does not exist", gone.is_ok(), gone.err().unwrap_or_else(|| "it answered".into()));
    // SAFETY: no arguments, cannot fail.
    let (my_uid, my_pid) = unsafe { (getuid(), getpid()) };
    match (bsd_info(pid), bsd_info(pid)) {
        (Ok(a), Ok(b)) => {
            let start = Duration::new(a.start_tvsec, (a.start_tvusec * 1000) as u32);
            let slack = Duration::from_millis(100);
            let checks = [
                ("pid", a.pid == pid as u32),
                ("parent", a.ppid == my_pid as u32),
                ("uid", a.uid == my_uid && a.ruid == my_uid),
                ("start time inside the spawn window", start + slack >= before && start <= after + slack),
                ("same on a second read", (a.start_tvsec, a.start_tvusec, a.uid) == (b.start_tvsec, b.start_tvusec, b.uid)),
            ];
            identity.note(format!(
                "pid {pid}: read pid={} ppid={} uid={} ruid={} start={}.{:06}; we are pid {my_pid} uid {my_uid}; spawned between {:.6} and {:.6}",
                a.pid, a.ppid, a.uid, a.ruid, a.start_tvsec, a.start_tvusec, before.as_secs_f64(), after.as_secs_f64()
            ));
            for (name, ok) in checks {
                identity.note(format!("{name}: {}", if ok { "matches" } else { "DOES NOT MATCH" }));
            }
            identity.answer(checks.iter().all(|c| c.1));
        }
        (a, b) => {
            identity.note(format!("our own live process: {:?} then {:?}", a.err(), b.err()));
            identity.answer(false);
        }
    }
    if let Ok(ps) = run(dir, "/bin/ps", &["-o", "pid=,uid=,lstart=", "-p", &pid.to_string()], Duration::from_secs(10)) {
        identity.note(format!("ps says: {}", ps.describe()));
    }
    identity.note(match bsd_info(1) {
        Ok(i) => format!("another user's process (pid 1, uid {}) is readable, start={}", i.uid, i.start_tvsec),
        Err(e) => format!("another user's process (pid 1) is not readable: {e}"),
    });

    // executable path
    let gone = exe_path(NOBODY);
    exe.control("proc_pidpath for a pid that does not exist", gone.is_ok(), format!("{gone:?}"));
    match exe_path(pid) {
        Ok(path) => {
            let same = fs::canonicalize(&path).ok() == fs::canonicalize(&me).ok() && !me.as_os_str().is_empty();
            exe.note(format!("read {}; expected {}", path.display(), me.display()));
            exe.answer(same);
        }
        Err(e) => {
            exe.note(e);
            exe.answer(false);
        }
    }

    // command line
    let gone = command_line(NOBODY);
    line.control("KERN_PROCARGS2 for a pid that does not exist", gone.is_ok(), format!("{:?}", gone.map(|a| a.len())));
    let mut wanted = vec![me.as_os_str().as_encoded_bytes().to_vec(), b"--hold".to_vec()];
    wanted.extend(args.iter().map(|a| a.as_bytes().to_vec()));
    let show = |v: &[Vec<u8>]| format!("{:?}", v.iter().map(|a| String::from_utf8_lossy(a)).collect::<Vec<_>>());
    match command_line(pid) {
        Ok(got) => {
            line.note(format!("read {}; spawned {}", show(&got), show(&wanted)));
            line.answer(got == wanted);
        }
        Err(e) => {
            line.note(e);
            line.answer(false);
        }
    }
    line.note(match command_line(1) {
        Ok(a) => format!("another user's command line (pid 1) is readable: {}", show(&a)),
        Err(e) => format!("another user's command line (pid 1) is not readable: {e}"),
    });
    drop(child);

    reuse_and_signal(&mut reused, &mut signal);
    vec![identity, exe, line, reused, signal, exec_item(), deleted_exe_item(dir)]
}

fn reuse_and_signal(reused: &mut Item, signal: &mut Item) {
    let send = signal_with_token_fn();
    if send.is_none() {
        signal.could_not_run("proc_signal_with_audittoken is not present on this system, so nothing about it was measured");
    }
    signal.note("what an audit token is good for: signalling exactly the one process image it was read from");
    signal.note("what it is not: ESRCH (3) from this call means gone OR exec'd since (see exec-makes-token-stale), never gone by itself; decide gone from the start time");
    signal.note("from the shape of the calls, not measured here: it signals one process, never a process group, and it cannot be waited on or polled for exit");
    signal.note("a zombie has no token (see gone-vs-refused:task_name_for_pid); read the token first and the start time after it, or the token may be a stranger's");
    let (mut delivered, mut stale_refused) = (None, None);

    // SAFETY: no arguments, cannot fail.
    let own = unsafe { getpid() };
    let read = audit_token(own);
    signal.reference("an audit token is had for this process itself", read.as_ref().is_ok_and(|t| t.val[5] == own as u32), format!("{read:?}"));

    // a token that differs only in pid version must not reach the process
    match (holder(&["tamper"]), send) {
        (Ok(mut child), Some(send)) => match audit_token(child.pid()) {
            Ok(token) => {
                // SAFETY: no arguments.
                let uid = unsafe { getuid() };
                let names_it = token.val[5] == child.0.id() && token.val[1] == uid;
                signal.note(format!("audit token of our child {}: {:?}; names its pid and our uid: {names_it}", child.pid(), token.val));
                let mut wrong = token;
                wrong.val[7] = wrong.val[7].wrapping_add(1);
                // SIGKILL, which no inherited disposition or mask can swallow
                let sent = signal_token(send, wrong, SIGKILL);
                let died = child.exit_within(Duration::from_secs(2));
                signal.control(
                    "signalling with the pid version changed by one reaches the process",
                    sent.is_ok() || died.is_some(),
                    format!("{sent:?}, child exit: {died:?}"),
                );
                let sent = signal_token(send, token, SIGKILL);
                let died = child.exit_within(Duration::from_secs(10));
                signal.note(format!("the true token: {sent:?}, child exit: {died:?}"));
                delivered = Some(names_it && sent.is_ok() && died.and_then(|s| s.signal()) == Some(SIGKILL));
            }
            Err(e) => signal.could_not_run(format!("no audit token for our own child without privilege: {e}")),
        },
        (Ok(_), None) => {}
        (Err(e), _) => signal.could_not_run(format!("our own process did not start: {e}")),
    }

    // a pid handed out a second time, and the first holder's token against the second
    reuse_pid(reused, signal, send, &mut stale_refused);
    match signal_answer(delivered, stale_refused) {
        Some(safe) => signal.answer(safe),
        None => signal.could_not_run(format!("not both halves ran: delivery {delivered:?}, stale token refused {stale_refused:?}")),
    }
}

fn reuse_pid(reused: &mut Item, signal: &mut Item, send: Option<SignalWithToken>, stale_refused: &mut Option<bool>) {
    let victim = match holder(&["victim"]) {
        Ok(v) => v,
        Err(e) => return reused.could_not_run(format!("our own process did not start: {e}")),
    };
    let pid = victim.pid();
    let (old, old_token) = (bsd_info(pid), audit_token(pid));
    let again = bsd_info(pid);
    let old = match (old, again) {
        (Ok(old), Ok(again)) => {
            let differs = (old.start_tvsec, old.start_tvusec) != (again.start_tvsec, again.start_tvusec);
            reused.control("the same live process read twice looks like a reuse", differs, format!("{}.{:06} twice", old.start_tvsec, old.start_tvusec));
            old
        }
        _ => return reused.could_not_run("the start time of our own process cannot be read, so there is nothing to tell apart"),
    };
    drop(victim);
    let forks = match reuse(pid, Duration::from_secs(240)) {
        Ok(forks) => forks,
        Err(e) => return reused.could_not_run(e),
    };
    match bsd_info(pid) {
        Ok(new) => {
            reused.note(format!(
                "pid {pid} came back after {forks} forks: start was {}.{:06}, is {}.{:06}",
                old.start_tvsec, old.start_tvusec, new.start_tvsec, new.start_tvusec
            ));
            reused.answer((new.start_tvsec, new.start_tvusec) != (old.start_tvsec, old.start_tvusec));
        }
        Err(e) => reused.could_not_run(format!("the new holder of pid {pid} cannot be read: {e}")),
    }
    match (send, old_token) {
        (Some(send), Ok(token)) => {
            let sent = signal_token(send, token, SIGKILL);
            std::thread::sleep(Duration::from_millis(500));
            let mut status = 0;
            // SAFETY: our own child; 1 is WNOHANG.
            let ended = unsafe { waitpid(pid, &raw mut status, 1) };
            signal.note(format!("the dead process's token against the new holder of pid {pid}: {sent:?}, waitpid: {ended}"));
            *stale_refused = Some(sent.is_err() && ended == 0);
            if sent.is_ok() || ended != 0 {
                signal.note("A STALE TOKEN REACHED ANOTHER PROCESS");
            }
        }
        (Some(_), Err(e)) => signal.note(format!("no token was had for the first holder of pid {pid}: {e}")),
        (None, _) => {}
    }
    // SAFETY: our own child, not yet reaped.
    unsafe {
        kill(pid, SIGKILL);
        waitpid(pid, std::ptr::null_mut(), 0);
    }
}

/// Item `exec-makes-token-stale`: a shell that execs another program after its token was read, the shape of a launcher script.
fn exec_item() -> Item {
    let mut item = Item::new("exec-makes-token-stale");
    let Some(send) = signal_with_token_fn() else {
        item.could_not_run("proc_signal_with_audittoken is not present on this system");
        return item;
    };
    // bash by name: macOS's `/bin/sh` execs another shell on its way up, so it says when it is settled before anything is read
    let spawned = Command::new("/bin/bash").args(["-c", "echo ready; read line; exec /bin/sleep 600"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map(Owned);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            item.could_not_run(format!("the shell did not start: {e}"));
            return item;
        }
    };
    let pid = child.pid();
    let mut ready = [0u8; 6];
    if let Err(e) = child.0.stdout.take().ok_or_else(|| io::Error::other("no stdout")).and_then(|mut o| o.read_exact(&mut ready)) {
        item.could_not_run(format!("the shell did not say it was ready: {e}"));
        return item;
    }
    let (first, second, before) = (audit_token(pid), audit_token(pid), bsd_info(pid));
    let (Ok(old), Ok(again), Ok(before)) = (first, second, before) else {
        item.could_not_run("no token or start time for the shell before its exec");
        return item;
    };
    item.control("the pid version of a process that has not exec'd changes between two reads", old.val[7] != again.val[7], format!("{} then {}", old.val[7], again.val[7]));
    if let Err(e) = child.0.stdin.take().ok_or_else(|| "no stdin".to_string()).and_then(|mut i| i.write_all(b"go\n").map_err(|e| e.to_string())) {
        item.could_not_run(format!("the shell could not be told to exec: {e}"));
        return item;
    }
    let end = Instant::now() + Duration::from_secs(10);
    let mut path = exe_path(pid);
    while !path.as_ref().is_ok_and(|p| p.ends_with("sleep")) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        path = exe_path(pid);
    }
    item.reference("the process runs the new program", path.as_ref().is_ok_and(|p| p.ends_with("sleep")), format!("{path:?}"));
    let (after, new) = (bsd_info(pid), audit_token(pid));
    let (Ok(after), Ok(new)) = (after, new) else {
        item.could_not_run("no start time or token after the exec");
        return item;
    };
    let same_start = (before.start_tvsec, before.start_tvusec) == (after.start_tvsec, after.start_tvusec);
    item.note(format!("pid {pid}: start {}.{:06} before, {}.{:06} after; pid version {} before, {} after", before.start_tvsec, before.start_tvusec, after.start_tvsec, after.start_tvusec, old.val[7], new.val[7]));
    let sent = signal_token(send, old, SIGKILL);
    let died = child.exit_within(Duration::from_secs(2));
    item.note(format!("the token from before the exec, against the live process: {sent:?}, exit: {died:?}"));
    let refused = sent.is_err() && died.is_none();
    let sent = signal_token(send, new, SIGKILL);
    let died = child.exit_within(Duration::from_secs(10));
    item.reference("a token read after the exec reaches it", sent.is_ok() && died.and_then(|s| s.signal()) == Some(SIGKILL), format!("{sent:?}, exit: {died:?}"));
    if refused && same_start {
        item.note("so a refusal from a token is not proof the process is gone: the start time survived the exec and the token did not");
    }
    item.answer(same_start && old.val[7] != new.val[7] && refused);
    item
}

/// Item `exe-path-after-delete`: does `proc_pidpath` still answer for a live process whose executable file is no longer there?
fn deleted_exe_item(dir: &Path) -> Item {
    let mut item = Item::new("exe-path-after-delete");
    let gone = read_pidpath(999_999);
    item.control("proc_pidpath answers for a pid that never existed", gone.found, gone.show());
    let mut answered = Vec::new();
    for case in ["deleted", "replaced", "renamed"] {
        let file = dir.join(format!("exe-{case}"));
        let started = std::env::current_exe()
            .and_then(|me| fs::copy(me, &file))
            .and_then(|_| Command::new(&file).arg("--hold").stdin(Stdio::null()).spawn().map(Owned));
        let child = match started {
            Ok(c) => c,
            Err(e) => {
                item.could_not_run(format!("{case}: the copy did not start: {e}"));
                return item;
            }
        };
        let before = read_pidpath(child.pid());
        item.reference(&format!("{case}: it answers while the file is as it was"), before.found, before.show());
        let changed = match case {
            "deleted" => fs::remove_file(&file),
            "replaced" => {
                let other = dir.join("exe-other");
                fs::copy("/bin/ls", &other).and_then(|_| fs::rename(&other, &file))
            }
            _ => fs::rename(&file, dir.join("exe-moved-away")),
        };
        if let Err(e) = changed {
            item.could_not_run(format!("{case}: the file could not be changed: {e}"));
            return item;
        }
        let after = read_pidpath(child.pid());
        item.note(format!("{case}, process still alive: {}", after.show()));
        let alive = bsd_info(child.pid());
        item.reference(&format!("{case}: the process is still alive (proc_pidinfo)"), alive.is_ok(), format!("{:?}", alive.map(|i| i.status)));
        answered.push(after.found);
    }
    item.note("yes means it answered in all three cases; a force-ejected volume was not tried");
    item.answer(answered.iter().all(|a| *a));
    item
}

// ---- gone or refused ----------------------------------------------------------------------------------------------------

/// What one call said about one pid: the raw return value and `errno`, and whether it handed anything back.
struct Reading {
    found: bool,
    ret: i64,
    errno: c_int,
    detail: String,
}

impl Reading {
    /// What a caller has to go on to tell one failure from another.
    fn signature(&self) -> (bool, i64, c_int) {
        (self.found, self.ret, self.errno)
    }

    fn show(&self) -> String {
        let meaning = if self.errno == 0 { String::new() } else { format!(" ({})", io::Error::from_raw_os_error(self.errno)) };
        format!("returned {} errno {}{meaning}, {}{}", self.ret, self.errno, if self.found { "answered" } else { "no answer" }, self.detail)
    }
}

/// Run `call` with `errno` cleared, and give its return value and the `errno` it left.
fn with_errno(call: impl FnOnce() -> i64) -> (i64, c_int) {
    // SAFETY: `__error` gives this thread's own `errno`.
    unsafe { *__error() = 0 };
    let ret = call();
    // SAFETY: as above.
    let errno = unsafe { *__error() };
    (ret, errno)
}

fn read_bsdinfo(pid: c_int) -> Reading {
    read_bsdinfo_with(pid, 0)
}

/// The same call with a non-zero `arg`, which for this flavor asks the kernel to look among zombies too.
fn read_bsdinfo_zombies(pid: c_int) -> Reading {
    read_bsdinfo_with(pid, 1)
}

fn read_bsdinfo_with(pid: c_int, arg: u64) -> Reading {
    // SAFETY: integers only.
    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let size = size_of::<ProcBsdInfo>() as c_int;
    // SAFETY: the buffer is `size` bytes.
    let (ret, errno) = with_errno(|| i64::from(unsafe { proc_pidinfo(pid, PROC_PIDTBSDINFO, arg, (&raw mut info).cast(), size) }));
    let found = ret == i64::from(size);
    let detail = if found { format!(": uid {} start {}.{:06} status {}", info.uid, info.start_tvsec, info.start_tvusec, info.status) } else { String::new() };
    Reading { found, ret, errno, detail }
}

/// `struct kinfo_proc` fields by offset (xnu `bsd/sys/sysctl.h`): the offsets are proven on our own process before they are trusted.
struct Kinfo {
    start: (i64, i32),
    stat: u8,
    pid: i32,
    ruid: u32,
    uid: u32,
}

fn kinfo(buf: &[u8]) -> Option<Kinfo> {
    let word = |at: usize| Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?));
    Some(Kinfo {
        start: (i64::from_ne_bytes(buf.get(0..8)?.try_into().ok()?), word(8)? as i32),
        stat: *buf.get(36)?,
        pid: word(40)? as i32,
        ruid: word(392)?,
        uid: word(420)?,
    })
}

fn kern_proc(pid: c_int) -> (i64, c_int, Vec<u8>) {
    let mut buf = vec![0u8; 4096];
    let mut len = buf.len();
    let mut mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid];
    // SAFETY: `buf` is `len` bytes.
    let (ret, errno) = with_errno(|| i64::from(unsafe { sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0) }));
    buf.truncate(if ret == 0 { len } else { 0 });
    (ret, errno, buf)
}

fn read_kern_proc(pid: c_int) -> Reading {
    let (ret, errno, buf) = kern_proc(pid);
    let got = kinfo(&buf);
    let detail = match &got {
        Some(k) => format!(": {} bytes, pid {} uid {} ruid {} stat {} start {}.{:06}", buf.len(), k.pid, k.uid, k.ruid, k.stat, k.start.0, k.start.1),
        None => format!(": {} bytes", buf.len()),
    };
    Reading { found: ret == 0 && got.is_some_and(|k| k.pid == pid), ret, errno, detail }
}

fn read_procargs(pid: c_int) -> Reading {
    let mut buf = vec![0u8; 1 << 20];
    let mut len = buf.len();
    let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
    // SAFETY: `buf` is `len` bytes.
    let (ret, errno) = with_errno(|| i64::from(unsafe { sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0) }));
    buf.truncate(if ret == 0 { len } else { 0 });
    let args = parse_procargs2(&buf);
    let detail = if ret == 0 { format!(": {} bytes, {:?} arguments", buf.len(), args.as_ref().map(Vec::len)) } else { String::new() };
    Reading { found: args.is_some_and(|a| !a.is_empty()), ret, errno, detail }
}

fn read_pidpath(pid: c_int) -> Reading {
    let mut buf = vec![0u8; 4096];
    // SAFETY: the buffer is as long as the size given.
    let (ret, errno) = with_errno(|| i64::from(unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), 4096) }));
    let detail = if ret > 0 { format!(": {}", String::from_utf8_lossy(&buf[..ret as usize])) } else { String::new() };
    Reading { found: ret > 0, ret, errno, detail }
}

fn read_kill0(pid: c_int) -> Reading {
    assert!(pid > 0, "never a group or a broadcast");
    // SAFETY: signal 0 delivers nothing.
    let (ret, errno) = with_errno(|| i64::from(unsafe { kill(pid, 0) }));
    Reading { found: ret == 0, ret, errno, detail: String::new() }
}

fn read_task_name(pid: c_int) -> Reading {
    let mut name = 0u32;
    // SAFETY: the task-self port and one valid out pointer.
    let (ret, errno) = with_errno(|| i64::from(unsafe { task_name_for_pid(mach_task_self_, pid, &raw mut name) }));
    // a Mach call: the answer is the `kern_return`, and `errno` is noise that must not count as telling two failures apart
    Reading { found: ret == 0, ret, errno: 0, detail: format!(" (a kern_return; errno held {errno}, which this call does not define)") }
}

/// A root-owned `sleep` started through `sudo -n`, ended the same way.
struct RootSleeper {
    _sudo: Owned,
    pid: c_int,
    dir: PathBuf,
}

impl RootSleeper {
    fn start(dir: &Path) -> Result<RootSleeper, String> {
        let sudo = Command::new("sudo").args(["-n", "/bin/sleep", "600"]).stdin(Stdio::null()).spawn().map(Owned).map_err(|e| e.to_string())?;
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            // sudo may stay as the parent (with one level between) or become the command itself
            let mut all = vec![(sudo.pid(), run(dir, "/bin/ps", &["-o", "command=", "-p", &sudo.pid().to_string()], Duration::from_secs(10))?.output)];
            all.extend(descendants(dir, sudo.pid())?);
            if let Some((pid, _)) = all.iter().find(|(_, c)| c.trim() == "/bin/sleep 600") {
                return Ok(RootSleeper { pid: *pid, _sudo: sudo, dir: dir.to_path_buf() });
            }
            if Instant::now() >= end {
                return Err("sudo -n did not start /bin/sleep".to_string());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for RootSleeper {
    fn drop(&mut self) {
        let _ = run(&self.dir, "sudo", &["-n", "/bin/kill", "-9", &self.pid.to_string()], Duration::from_secs(10));
    }
}

fn ps_read(dir: &Path, pid: c_int) -> Ps {
    match run(dir, "/bin/ps", &["-o", "uid=,stat=", "-p", &pid.to_string()], Duration::from_secs(10)) {
        Ok(ran) => read_ps(ran.status.and_then(|s| s.code()), &ran.output),
        Err(e) => Ps::CouldNotAsk(e.into()),
    }
}

/// One item per call: can its failure for another user's process be told from its failure for a process that is gone?
fn presence_items(dir: &Path) -> Result<Vec<Item>, String> {
    const NOBODY: c_int = 999_999;
    let live = holder(&["presence-live"]).map_err(|e| e.to_string())?;
    let mut zombie = holder(&["presence-zombie"]).map_err(|e| e.to_string())?;
    let mut reaped = holder(&["presence-reaped"]).map_err(|e| e.to_string())?;
    let reaped_pid = reaped.pid();
    reaped.0.kill().and_then(|()| reaped.0.wait()).map_err(|e| e.to_string())?;
    // killed and deliberately not waited for until the readings are done
    zombie.0.kill().map_err(|e| e.to_string())?;
    std::thread::sleep(Duration::from_secs(1));
    let root = RootSleeper::start(dir);

    let zombie_read = ps_read(dir, zombie.pid());
    let is_zombie = zombie_read == Ps::Zombie;
    let zombie_state = format!("{zombie_read:?}");
    let root_read = root.as_ref().map_or_else(|e| Ps::CouldNotAsk(e.clone()), |r| ps_read(dir, r.pid));
    let is_root = matches!(&root_read, Ps::Running { uid, .. } if uid == "0");
    let root_state = format!("{root_read:?}");

    let mut subjects = vec![
        ("live, ours", live.pid()),
        ("never existed", NOBODY),
        ("exited and reaped", reaped_pid),
        ("zombie", zombie.pid()),
        ("launchd (root)", 1),
    ];
    if let Ok(r) = &root {
        subjects.push(("root sleep we started", r.pid));
    }

    // the kinfo_proc offsets, proven on our own live process against proc_pidinfo
    // SAFETY: no arguments.
    let my_uid = unsafe { getuid() };
    let offsets = match (kinfo(&kern_proc(live.pid()).2), bsd_info(live.pid())) {
        (Some(k), Ok(b)) => (
            k.pid == live.pid() && k.uid == my_uid && k.ruid == my_uid && k.start == (b.start_tvsec as i64, b.start_tvusec as i32),
            format!("kinfo pid {} uid {} ruid {} start {}.{:06}; proc_pidinfo start {}.{:06}", k.pid, k.uid, k.ruid, k.start.0, k.start.1, b.start_tvsec, b.start_tvusec),
        ),
        (k, b) => (false, format!("kinfo read: {}, proc_pidinfo: {:?}", k.is_some(), b.err())),
    };

    type Call = fn(c_int) -> Reading;
    let calls: [(&str, Call); 7] = [
        ("proc_pidinfo", read_bsdinfo),
        ("proc_pidinfo-arg-1", read_bsdinfo_zombies),
        ("sysctl-kern-proc-pid", read_kern_proc),
        ("sysctl-procargs2", read_procargs),
        ("proc_pidpath", read_pidpath),
        ("kill-0", read_kill0),
        ("task_name_for_pid", read_task_name),
    ];
    let mut items = Vec::new();
    for (name, call) in calls {
        let mut item = Item::new(&format!("gone-vs-refused:{name}"));
        let readings: Vec<(&str, c_int, Reading)> = subjects.iter().map(|(label, pid)| (*label, *pid, call(*pid))).collect();
        for (label, pid, r) in &readings {
            item.note(format!("{label} (pid {pid}): {}", r.show()));
        }
        let at = |label: &str| readings.iter().find(|r| r.0 == label).map(|r| &r.2);
        let (Some(mine), Some(never), Some(reaped), Some(one)) = (at("live, ours"), at("never existed"), at("exited and reaped"), at("launchd (root)")) else {
            continue;
        };
        item.control("it answers for a pid that never existed", never.found, never.show());
        item.control("it answers for a child that exited and was reaped", reaped.found, reaped.show());
        item.reference("it answers for our own live process", mine.found, mine.show());
        item.reference("the zombie subject is a zombie", is_zombie, format!("ps: {zombie_state}"));
        item.reference("the root sleeper subject is alive and root-owned", is_root, format!("ps: {root_state}"));
        if name == "sysctl-kern-proc-pid" {
            item.reference("the struct offsets agree with proc_pidinfo on our own process", offsets.0, offsets.1.clone());
        }
        let others = [Some(one), at("root sleep we started")];
        let told_apart = others.iter().flatten().all(|o| o.signature() != never.signature() && o.signature() != reaped.signature());
        let refused = others.iter().flatten().any(|o| !o.found);
        item.note(match (told_apart, refused) {
            (false, _) => "CANNOT tell refused from gone: another user's process reads exactly like one that is not there".to_string(),
            (true, true) => "tells refused from gone by the return value and errno".to_string(),
            (true, false) => "never refused here: it answers for another user's process, so gone is a different reading".to_string(),
        });
        if let Some(z) = at("zombie") {
            item.note(match (z.found, z.signature() == never.signature()) {
                (true, _) => "a zombie still answers here",
                (false, true) => "a zombie reads exactly like a process that is not there",
                (false, false) => "a zombie does not answer, and reads differently from a process that is not there",
            });
        }
        if name == "sysctl-kern-proc-pid" {
            item.note("gone here is return 0, errno 0 and zero bytes: a caller that tests only the return value reads gone as present");
        }
        item.answer(told_apart);
        items.push(item);
    }
    Ok(items)
}

// ---- the downloaded browser ---------------------------------------------------------------------------------------------

const QUARANTINE: &str = "com.apple.quarantine";

fn has_quarantine(dir: &Path, file: &Path) -> Result<bool, String> {
    if !file.exists() {
        return Err(format!("{} does not exist", file.display()));
    }
    let ran = run(dir, "/usr/bin/xattr", &["-p", QUARANTINE, &file.to_string_lossy()], Duration::from_secs(20))?;
    match ran.status.and_then(|s| s.code()) {
        Some(0) => Ok(true),
        Some(1) if ran.output.contains("No such xattr") => Ok(false),
        _ => Err(format!("xattr -p: {}", ran.describe())),
    }
}

/// The five items about the download.
fn download_items(dir: &Path, binary: &Path, version: &str) -> Result<Vec<Item>, String> {
    let wait = Duration::from_secs(60);
    let folder = binary.parent().ok_or("the browser path has no folder")?;
    let name = binary.file_name().ok_or("the browser path has no file name")?;
    let original = fs::read(binary).map_err(|e| format!("cannot read {}: {e}", binary.display()))?;

    // copies of the whole folder, so the download itself is never touched
    let copy = |label: &str| -> Result<PathBuf, String> {
        let to = dir.join(label);
        let ran = run(dir, "/usr/bin/ditto", &[&folder.to_string_lossy(), &to.to_string_lossy()], wait)?;
        if ran.ok() { Ok(to.join(name)) } else { Err(format!("ditto: {}", ran.describe())) }
    };
    let truncated = copy("truncated")?;
    fs::write(&truncated, &original[..original.len().min(4096)]).map_err(|e| e.to_string())?;
    let flipped = copy("flipped")?;
    let mut bytes = original.clone();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    fs::write(&flipped, bytes).map_err(|e| e.to_string())?;
    let quarantined = copy("quarantined")?;

    let mut attribute = Item::new("quarantine-attribute-on-download");
    let fresh = dir.join("fresh-file");
    fs::write(&fresh, b"x").map_err(|e| e.to_string())?;
    match has_quarantine(dir, &fresh) {
        Ok(found) => attribute.control("a file this program just wrote carries the quarantine attribute", found, format!("{found}")),
        Err(e) => attribute.could_not_run(e),
    }
    let stamp = format!("0081;{:x};Safari;", now().as_secs());
    let mark = |file: &Path| -> Result<String, String> {
        let ran = run(dir, "/usr/bin/xattr", &["-r", "-w", QUARANTINE, &stamp, &file.to_string_lossy()], wait)?;
        Ok(ran.describe())
    };
    let set = mark(quarantined.parent().unwrap_or(dir))?;
    let got = has_quarantine(dir, &quarantined);
    attribute.reference("the attribute, once set on a copy, is read back", got == Ok(true), format!("{got:?}; set: {set}"));
    match has_quarantine(dir, binary) {
        Ok(yes) => {
            attribute.answer(yes);
            let all = run(dir, "/usr/bin/xattr", &["-l", "-r", &folder.to_string_lossy()], wait)?;
            attribute.note(format!("every extended attribute in the extracted folder: {}", all.describe()));
        }
        Err(e) => attribute.could_not_run(e),
    }

    // codesign: 0 verifies, 1 and 3 are its refusals. spctl: 0 accepts, 3 rejects (1 is what it gave for a broken signature)
    let verify = |file: &Path| run(dir, "/usr/bin/codesign", &["--verify", "--strict", "--verbose=4", &file.to_string_lossy()], wait);
    let mut signature = Item::new("code-signature-valid");
    let bad = verify(&flipped)?;
    match bad.says(&[1, 3]) {
        Some(verified) => signature.control("a copy with one byte changed verifies", verified, bad.describe()),
        None => signature.could_not_run(format!("codesign on the altered copy: {}", bad.describe())),
    }
    let good = verify(Path::new("/bin/ls"))?;
    signature.reference("/bin/ls verifies", good.says(&[1, 3]) == Some(true), good.describe());
    let ours = verify(binary)?;
    signature.note(format!("codesign --verify: {}", ours.describe()));
    signature.note(format!("codesign -dvvv: {}", run(dir, "/usr/bin/codesign", &["-dvvv", &binary.to_string_lossy()], wait)?.describe()));
    match ours.says(&[1, 3]) {
        Some(verified) => signature.answer(verified),
        None => signature.could_not_run("codesign gave no verdict"),
    }

    let assess = |file: &Path| run(dir, "/usr/sbin/spctl", &["--assess", "--type", "execute", "-vv", &file.to_string_lossy()], wait);
    let mut gatekeeper = Item::new("gatekeeper-accepts");
    let status = run(dir, "/usr/sbin/spctl", &["--status"], wait)?;
    gatekeeper.note(format!("spctl --status: {}", status.describe()));
    gatekeeper.reference("Gatekeeper assessments are enabled on this machine", status.ok() && status.output.contains("assessments enabled"), status.describe());
    let bad = assess(&flipped)?;
    match bad.says(&[1, 3]) {
        Some(accepted) => gatekeeper.control("a copy with one byte changed is accepted", accepted, bad.describe()),
        None => gatekeeper.could_not_run(format!("spctl on the altered copy: {}", bad.describe())),
    }
    let good = assess(Path::new("/System/Applications/Calculator.app"))?;
    gatekeeper.reference("Calculator.app is accepted", good.says(&[3]) == Some(true), good.describe());
    let ours = assess(binary)?;
    let theirs = assess(&quarantined)?;
    gatekeeper.note(format!("as downloaded: {}", ours.describe()));
    gatekeeper.note(format!("quarantined copy: {}", theirs.describe()));
    gatekeeper.note("spctl judges applications; a bare tool can be rejected although it runs, so read this beside the two items below");
    match ours.says(&[3]) {
        Some(accepted) => gatekeeper.answer(accepted),
        None => gatekeeper.could_not_run("spctl gave no verdict"),
    }

    // the quarantined copy first, before any approval of the same code could be remembered
    let observation = quarantine_observation(dir, &quarantined, version, &mark)?;

    let mut runs = Item::new("runs-as-downloaded");
    match attempt(dir, &truncated, &["--version"]) {
        Ok((ran, saw)) => runs.control("a copy cut to 4096 bytes runs", ran.is_some(), saw),
        Err(e) => runs.could_not_run(e),
    }
    match attempt(dir, binary, &["--version"]) {
        Ok((ran, saw)) => {
            runs.note(format!("--version: {saw}"));
            runs.answer(ran.is_some_and(|out| out.contains(version)));
        }
        Err(e) => runs.could_not_run(e),
    }
    Ok(vec![attribute, signature, gatekeeper, observation, runs])
}

/// Try to run a program. `Ok` with its output when it ran and exited 0, `Ok` with `None` when it did not (it would not start,
/// exited otherwise or was killed), and `Err` when that was not learned: a timeout, or the probe's own setup failing.
fn attempt(dir: &Path, program: &Path, args: &[&str]) -> Result<(Option<String>, String), String> {
    match run(dir, program, args, Duration::from_secs(30)) {
        Ok(ran) if ran.status.is_none() => Err(format!("{} {}", program.display(), ran.describe())),
        Ok(ran) => {
            let saw = ran.describe();
            Ok((ran.ok().then_some(ran.output), saw))
        }
        Err(RunError::Start(why)) => Ok((None, why)),
        Err(RunError::Setup(why)) => Err(why),
    }
}

/// Item `quarantined-copy-observation`. Nothing on this machine is shown to be blocked by quarantine, so running says nothing
/// either way about a machine that does block: this is what was seen, never a yes.
fn quarantine_observation(dir: &Path, copy: &Path, version: &str, mark: &dyn Fn(&Path) -> Result<String, String>) -> Result<Item, String> {
    let mut item = Item::new("quarantined-copy-observation");
    let got = has_quarantine(dir, copy);
    item.reference("the executable that is run carries the quarantine attribute", got == Ok(true), format!("{got:?}"));
    item.note("does NOT cover: launch by a GUI app or by Terminal, a machine with a person logged in, a managed Mac, another macOS version, or a full page load (about:blank and one script only)");
    let csrutil = run(dir, "/usr/bin/csrutil", &["status"], Duration::from_secs(30));
    item.note(format!("csrutil status: {}", csrutil.map_or_else(String::from, |r| r.describe())));

    // does quarantine block anything here? this program, unnotarized, marked the same way
    let other = dir.join("unnotarized");
    std::env::current_exe().and_then(|me| fs::copy(me, &other)).map_err(|e| e.to_string())?;
    mark(&other)?;
    let got = has_quarantine(dir, &other);
    match attempt(dir, &other, &["--noop"]) {
        Ok((ran, saw)) => item.note(format!("an unnotarized program marked the same way (attribute {got:?}) ran: {}: {saw}", ran.is_some())),
        Err(e) => item.note(format!("an unnotarized program marked the same way (attribute {got:?}), outcome not learned: {e}")),
    }

    match open_page(dir, copy, "quarantined-page", true) {
        Ok((_chrome, reply)) => item.note(format!("from the quarantined copy, a page ran a script over the pipe: {reply}")),
        Err(Trouble::Browser(e)) => item.note(format!("from the quarantined copy, no page ran: {e}")),
        Err(Trouble::Probe(e)) => item.could_not_run(e),
    }
    match attempt(dir, copy, &["--version"]) {
        Ok((ran, saw)) => {
            item.note(format!("--version from this CI job ran: {}: {saw}", ran.is_some_and(|out| out.contains(version))));
            item.observe();
        }
        Err(e) => item.could_not_run(e),
    }
    Ok(item)
}

// ---- the run ------------------------------------------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--noop") {
        return;
    }
    if args.get(1).is_some_and(|a| a == "--hold") {
        std::thread::sleep(Duration::from_secs(600));
        return;
    }
    let [_, binary, version] = args.as_slice() else {
        eprintln!("usage: probe <chrome-headless-shell> <pinned version>");
        std::process::exit(2);
    };
    // nothing here may hang the job silently
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(1200));
        println!("PROBE FAILED: watchdog, the run did not finish in 1200 s");
        std::process::exit(1);
    });
    let dir = std::env::temp_dir().join(format!("mac-probe-{}", std::process::id()));
    if let Err(e) = fs::create_dir_all(&dir) {
        println!("PROBE FAILED: no working folder: {e}");
        std::process::exit(1);
    }
    let binary = Path::new(binary);
    println!("probe of {} (pinned {version})", binary.display());

    // one section panicking or failing leaves its items unreported, which is red
    let mut items = Vec::new();
    let mut section = |name: &str, work: &dyn Fn() -> Result<Vec<Item>, String>| {
        println!("running: {name}");
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            Ok(Ok(mut found)) => items.append(&mut found),
            Ok(Err(e)) => println!("section {name} could not run: {e}"),
            Err(_) => println!("section {name} panicked"),
        }
    };
    let present = || if binary.is_file() { Ok(()) } else { Err(format!("there is no browser at {}", binary.display())) };
    section("processes", &|| Ok(process_items(&dir)));
    section("presence", &|| presence_items(&dir));
    section("download", &|| {
        present()?;
        download_items(&dir, binary, version)
    });
    section("pipe", &|| present().map(|()| pipe_items(&dir, binary, version)));
    section("sandbox", &|| present().map(|()| vec![sandbox_item(&dir, binary)]));

    let (text, code) = render(REQUIRED, &items);
    print!("{text}");
    let _ = fs::remove_dir_all(&dir);
    std::process::exit(code);
}
