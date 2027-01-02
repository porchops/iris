//! Who a process is on Windows: `(exe, creation time)` and the command line, read through ONE process handle, and the user this
//! process runs as.
//!
//! A handle refers to one process and its number is not handed out again while it is open, so everything read through it is one
//! observation of one process. Nothing here enumerates processes or ends one.
//!
//! **"I could not look" is not "gone".** Linux can answer a plain `None` for a pid because `/proc/<pid>/stat` is readable by
//! everyone. `OpenProcess` can be refused for a process that exists, and a caller deletes a browser's profile directory when the
//! process that made it is gone. So every question here answers `io::Result<Option<_>>`: `Ok(None)` is "no running process has
//! this number", and `Err` is "this could not be read", on which nothing may be removed or forgotten.
//!
//! **A process that has exited can still be opened** while anybody holds a handle to it. It reads as not running, decided by a
//! wait of zero time on the handle. The exit code is never asked: 259, "still active", is also a code a process can exit with.
//!
//! **The start time is the creation FILETIME**, all 64 bits: 100 nanosecond units since 1601, not ticks since a boot. It does not
//! start again after a restart, so no boot id is needed to tell two boots apart, and a record made here carries a null one.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::Duration;

use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, LocalFree, UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::{GetLengthSid, GetTokenInformation, IsValidSid, PSID, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessId, GetProcessTimes, INFINITE, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

/// The rights every read here asks for: the limited query, and the wait that tells a running process from an exited one.
pub(crate) const READ: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

/// `ProcessCommandLineInformation`. Not a documented contract, so a failure or an odd answer is "unreadable".
const COMMAND_LINE_CLASS: i32 = 60;

/// One observation of one RUNNING process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub pid: u32,
    /// The full path of the image. `None` only for a path that was read and is not valid Unicode, which can equal no recorded one:
    /// a failed read of a running process is an error, never this.
    pub exe: Option<String>,
    /// The creation FILETIME (see the module).
    pub starttime: u64,
    /// The command line as the one string Windows keeps, in UTF-8, or `None` when it could not be read whole.
    pub cmdline: Option<Vec<u8>>,
}

impl Snapshot {
    /// Does this process's command line carry `--user-data-dir=<dir>` as a whole argument? `false` when the command line could not
    /// be read. See [`cmdline_names_user_data_dir`].
    #[must_use]
    pub fn names_user_data_dir(&self, dir: &str) -> bool {
        self.cmdline.as_deref().is_some_and(|line| cmdline_names_user_data_dir(line, dir))
    }
}

/// Is `dir` the user data directory Chrome would take from this command line? The rules are those of Chromium's
/// `base/command_line.cc` at 151.0.7922.34: the line is trimmed and split by `CommandLineToArgvW` and each argument trimmed; a
/// switch starts with `--`, `-` or `/`, its name is taken in any case and the last one wins (one with no `=` sets an empty
/// value); nothing after `--` or after `--single-argument` is a switch. The program name is not an argument. `dir` is compared
/// byte for byte, with no case folding and `/` and `\` kept apart, although the file system would take either: the browser was
/// launched with the string iris recorded, and another spelling is not confirmed. A line that is not UTF-8 or holds a NUL never
/// confirms.
#[must_use]
pub fn cmdline_names_user_data_dir(line: &[u8], dir: &str) -> bool {
    let Ok(line) = std::str::from_utf8(line) else { return false };
    if dir.is_empty() {
        return false;
    }
    // Rust's `trim` and Chromium's `kWhitespaceWide` are the same set, Unicode's White_Space
    let Some(args) = arguments(line.trim()) else { return false };
    let mut named = None;
    for arg in args.iter().skip(1).map(|a| a.trim()) {
        if arg == "--" {
            break;
        }
        let Some(switch) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')).or_else(|| arg.strip_prefix('/')) else { continue };
        let (name, value) = switch.split_once('=').unwrap_or((switch, ""));
        // this one Chromium compares with its case
        if name == "single-argument" {
            break;
        }
        if name.eq_ignore_ascii_case("user-data-dir") {
            named = Some(value);
        }
    }
    named == Some(dir)
}

/// The arguments of a command line, the program name first. `None` for an empty line (for which `CommandLineToArgvW` would answer
/// this program's own path), one with a NUL, or one the call refuses.
pub(crate) fn arguments(line: &str) -> Option<Vec<String>> {
    if line.is_empty() || line.contains('\0') {
        return None;
    }
    let wide: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let mut count = 0i32;
    // SAFETY: `wide` ends in a NUL and `count` is one writable int.
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &raw mut count) };
    if argv.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..usize::try_from(count).unwrap_or(0) {
        // SAFETY: the call returned `count` pointers, each to a string that ends in a NUL.
        let text = unsafe {
            let at = *argv.add(i);
            let len = (0..).take_while(|n| *at.add(*n) != 0).count();
            std::slice::from_raw_parts(at, len)
        };
        out.push(String::from_utf16_lossy(text));
    }
    // SAFETY: `argv` is the one block the call allocated, freed once, and nothing borrows from it now.
    unsafe { LocalFree(argv.cast()) };
    Some(out)
}

/// A handle to the process that has the number `pid`, `Ok(None)` when none has it. `Err` for every other failure.
pub(crate) fn open(pid: u32, access: u32) -> io::Result<Option<OwnedHandle>> {
    // SAFETY: three integer arguments; the result is a new handle or null.
    let raw = unsafe { OpenProcess(access, 0, pid) };
    if raw.is_null() {
        let failure = io::Error::last_os_error();
        // the one code that means no process has the number; a refusal, above all, does not
        return if failure.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) { Ok(None) } else { Err(failure) };
    }
    // SAFETY: `raw` is a handle the call just made and nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // Windows ignores the low bits of the number asked for, so ask the handle which process it is
    // SAFETY: a live handle.
    let found = unsafe { GetProcessId(handle.as_raw_handle()) };
    if found == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((found == pid).then_some(handle))
}

/// Has the process behind the handle exited? A wait of zero time.
pub(crate) fn exited(process: BorrowedHandle<'_>) -> io::Result<bool> {
    wait_exit(process, Duration::ZERO)
}

/// Wait up to `timeout` for the process behind the handle to have exited.
pub(crate) fn wait_exit(process: BorrowedHandle<'_>, timeout: Duration) -> io::Result<bool> {
    // rounded up, so a wait is never shorter than asked, and never `INFINITE`
    let millis = u32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX).min(INFINITE - 1);
    // SAFETY: a live handle.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), millis) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The creation FILETIME of the process behind the handle.
pub(crate) fn creation_time(process: BorrowedHandle<'_>) -> io::Result<u64> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut ended, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a live handle and four writable FILETIMEs.
    if unsafe { GetProcessTimes(process.as_raw_handle(), &raw mut created, &raw mut ended, &raw mut kernel, &raw mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn exe(process: BorrowedHandle<'_>) -> io::Result<Option<String>> {
    let mut name = vec![0u16; 1 << 15];
    let mut len = 1u32 << 15;
    // SAFETY: the buffer holds `len` units and the call writes no more than that.
    if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), 0, name.as_mut_ptr(), &raw mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(name.get(..len as usize).and_then(|path| String::from_utf16(path).ok()))
}

fn command_line(process: BorrowedHandle<'_>) -> Option<Vec<u8>> {
    // a UNICODE_STRING and its text, whose length is a u16 count of bytes: this holds the longest one, whole
    let mut buf = vec![0u64; (1 << 16) / 8 + 8];
    let size = u32::try_from(buf.len() * 8).ok()?;
    // SAFETY: the buffer is writable for `size` bytes and the returned-length pointer may be null.
    let status = unsafe { NtQueryInformationProcess(process.as_raw_handle(), COMMAND_LINE_CLASS, buf.as_mut_ptr().cast(), size, ptr::null_mut()) };
    if status < 0 {
        return None;
    }
    command_line_in(&buf)
}

/// The text of the answer, a `UNICODE_STRING` whose characters lie behind it in the same buffer. `None` for an empty text, an odd
/// length, a pointer or length that leaves the buffer, text that is not UTF-16 and text with a NUL: never a partial line.
fn command_line_in(buf: &[u64]) -> Option<Vec<u8>> {
    let bytes = buf.len() * 8;
    if bytes < size_of::<UNICODE_STRING>() {
        return None;
    }
    // SAFETY: the buffer is 8-byte aligned and at least as long as the header, and every bit pattern is a valid header.
    let header = unsafe { ptr::read(buf.as_ptr().cast::<UNICODE_STRING>()) };
    let len = usize::from(header.Length);
    let offset = (header.Buffer as usize).checked_sub(buf.as_ptr() as usize)?;
    if len == 0 || len % 2 != 0 || offset % 2 != 0 || offset < size_of::<UNICODE_STRING>() || offset.checked_add(len)? > bytes {
        return None;
    }
    // SAFETY: `offset..offset + len` lies inside the buffer and starts on a u16 boundary.
    let units = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(offset).cast::<u16>(), len / 2) };
    let text = String::from_utf16(units).ok()?;
    (!text.contains('\0')).then(|| text.into_bytes())
}

/// Everything about the process behind a handle, `Ok(None)` once it has exited. The exit is asked LAST, so a process that ended
/// during the reads is not reported as running. A process that is ending stops giving its image path before the wait says it has
/// ended, and then the answer is the error: a caller reads an image that is not the recorded one as a stranger's.
pub(crate) fn observe(pid: u32, process: BorrowedHandle<'_>) -> io::Result<Option<Snapshot>> {
    let starttime = creation_time(process)?;
    let (exe, cmdline) = (exe(process), command_line(process));
    if exited(process)? {
        return Ok(None);
    }
    Ok(Some(Snapshot { pid, exe: exe?, starttime, cmdline }))
}

/// One observation of `pid`: `Ok(None)` when no running process has that number, `Err` when that could not be told.
pub fn read(pid: u32) -> io::Result<Option<Snapshot>> {
    match open(pid, READ)? {
        Some(process) => observe(pid, process.as_handle()),
        None => Ok(None),
    }
}

/// The start time of `pid` if it is running: all a decision about a recorded creator needs, with no exe or command line read.
/// `Ok(None)` is gone; on `Err` the creator may well be running.
pub fn running_start(pid: u32) -> io::Result<Option<u64>> {
    let Some(process) = open(pid, READ)? else { return Ok(None) };
    let start = creation_time(process.as_handle())?;
    Ok((!exited(process.as_handle())?).then_some(start))
}

/// Is a process with this number running? Asked of a handle's wait, which does nothing to the process.
pub fn is_alive(pid: u32) -> io::Result<bool> {
    running_start(pid).map(|start| start.is_some())
}

/// A user's security identifier, in its binary form. Two compare equal when they are the same account.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sid {
    len: u8,
    /// `SECURITY_MAX_SID_SIZE`, zero past `len`.
    bytes: [u8; 68],
}

/// Never the identifier itself: it names the account, and a `Debug` ends up in a log or a failed assertion.
impl std::fmt::Debug for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sid(..)")
    }
}

impl Sid {
    /// A copy of the SID at `sid`.
    ///
    /// # Safety
    /// `sid` is null or points to a SID the system wrote, readable for its whole length.
    pub(crate) unsafe fn copy_of(sid: PSID) -> Option<Sid> {
        // SAFETY: the caller's promise; `IsValidSid` is asked before the length.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return None;
        }
        // SAFETY: a valid SID has a length, and that many bytes are readable.
        let len = unsafe { GetLengthSid(sid) } as usize;
        let mut bytes = [0u8; 68];
        let into = bytes.get_mut(..len)?;
        // SAFETY: as above.
        into.copy_from_slice(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) });
        Some(Sid { len: u8::try_from(len).ok()?, bytes })
    }
}

/// The SID a token names for `class`, `TokenOwner` or `TokenUser`.
fn token_sid(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> Option<Sid> {
    // aligned, and longer than the largest SID with the structure that goes before it. The pointer in that structure points back
    // into this buffer, so the copy is made here, before the buffer goes.
    let mut buf = [0u64; 16];
    let mut used = 0u32;
    // SAFETY: the buffer is writable for the length given.
    if unsafe { GetTokenInformation(token.as_raw_handle(), class, buf.as_mut_ptr().cast(), 128, &raw mut used) } == 0 {
        return None;
    }
    // SAFETY: the call wrote the structure of its class at the start of the buffer, whose SID pointer is into the same buffer.
    unsafe {
        let sid = if class == TokenOwner { (*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner } else { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        Sid::copy_of(sid)
    }
}

/// The user this process runs as: the owner SID of its token, which is what a file it makes is owned by. `None` when it cannot be
/// read, or when the owner is not the token's user (an elevated token can name the Administrators group, and then "owned by the
/// owner" would take in every administrator's files).
#[must_use]
pub fn own_uid() -> Option<Sid> {
    let mut raw = ptr::null_mut();
    // SAFETY: the pseudo-handle of this process, and one writable handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) } == 0 {
        return None;
    }
    // SAFETY: a handle the call just made and nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let owner = token_sid(token.as_handle(), TokenOwner)?;
    (token_sid(token.as_handle(), TokenUser)? == owner).then_some(owner)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Read;

    use super::*;
    use crate::pin::{PinError, pin};
    use crate::spawn::{Child, Command, Containment, Lifetime, Stdio, spawn};

    /// The pid of the `System` process, which an ordinary user may not open.
    pub(crate) const SYSTEM: u32 = 4;
    /// A number no process has.
    pub(crate) const NOBODY: u32 = 0xFFFF_FFF0;

    pub(crate) fn system32(name: &str) -> String {
        format!("{}\\System32\\{name}", std::env::var("SystemRoot").expect("SystemRoot"))
    }

    /// A child of this test, ended when dropped. It reads its stdin, so it also ends if this process dies.
    pub(crate) struct Started(pub Child);

    impl Drop for Started {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A program of System32 started through the door, to die with this process.
    fn started(name: &str, configure: impl FnOnce(&mut Command)) -> Child {
        let program = system32(name);
        let what = Containment { program: program.as_ref(), lifetime: Lifetime::DiesWithParent, keep_handles: &[], limits: None };
        spawn(&what, configure).expect("it starts")
    }

    /// `cmd /k` with a remark for its command, so that `rest` is on its command line and it waits on its stdin.
    pub(crate) fn waiting_child(rest: &[&str]) -> Started {
        Started(started("cmd.exe", |c| {
            c.args(["/d", "/q", "/k", "rem"]).args(rest).stdin(Stdio::piped());
        }))
    }

    #[test]
    fn a_child_reads_as_itself_and_asking_leaves_it_running() {
        let dir = r"C:\no such dir\profile";
        let arg = format!("--user-data-dir={dir}");
        let mut child = waiting_child(&[&arg]);
        let pid = child.0.id();
        let seen = read(pid).expect("readable").expect("running");
        assert_eq!(seen.pid, pid);
        assert!(seen.exe.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(&system32("cmd.exe"))), "{:?}", seen.exe);
        let line = format!("\"{}\" /d /q /k rem \"{arg}\"", system32("cmd.exe"));
        assert_eq!(seen.cmdline.as_deref(), Some(line.as_bytes()));
        assert!(seen.names_user_data_dir(dir) && !seen.names_user_data_dir(r"C:\no such dir"));
        // the same number through the handle the spawn gave, and an absolute time: within a minute of now
        assert_eq!(seen.starttime, creation_time(child.0.as_handle()).expect("times"));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("after 1970").as_secs();
        let started = (seen.starttime / 10_000_000).saturating_sub(11_644_473_600);
        assert!(now.abs_diff(started) < 60, "started {started}, now {now}");
        for _ in 0..100 {
            assert!(is_alive(pid).expect("readable"));
        }
        assert_eq!(running_start(pid).expect("readable"), Some(seen.starttime));
        assert!(child.0.try_wait().expect("wait").is_none(), "still running after being asked");
    }

    #[test]
    fn an_exited_process_that_is_still_held_open_is_not_running() {
        let mut child = waiting_child(&[]);
        let pid = child.0.id();
        let held = pin(pid).expect("pinned");
        assert!(!held.has_exited().expect("wait"));
        child.0.kill().expect("kill");
        child.0.wait().expect("wait");
        // `child` still holds its handle, and so does `held`: the number still opens
        assert_eq!(read(pid).expect("readable"), None);
        assert_eq!(running_start(pid).expect("readable"), None);
        assert!(!is_alive(pid).expect("readable"));
        assert!(held.has_exited().expect("wait"));
        assert_eq!(held.snapshot().expect("readable"), None);
        assert!(matches!(pin(pid), Err(PinError::Gone)), "an exited process is not pinned");
    }

    #[test]
    fn a_process_that_is_ending_is_never_read_without_its_image() {
        // the exit is asynchronous: the image path stops being readable before the wait says the process has ended
        for _ in 0..50 {
            let mut child = waiting_child(&[]);
            let pid = child.0.id();
            child.0.kill().expect("kill");
            let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match read(pid) {
                    Ok(None) => break,
                    Ok(Some(seen)) => assert!(seen.exe.is_some(), "read as running with no image"),
                    Err(_) => {}
                }
                assert!(std::time::Instant::now() < end, "never read as gone");
            }
        }
    }

    #[test]
    fn exit_code_259_is_an_exit() {
        let mut child = started("cmd.exe", |c| {
            c.args(["/d", "/c", "exit", "259"]);
        });
        assert_eq!(child.wait().expect("wait").code(), Some(259), "the code that means still active");
        assert_eq!(running_start(child.id()).expect("readable"), None);
    }

    #[test]
    fn a_process_that_may_not_be_opened_is_not_reported_gone() {
        for refused in [read(SYSTEM).err(), running_start(SYSTEM).err(), is_alive(SYSTEM).err()] {
            assert_eq!(refused.expect("an error, not an answer").kind(), io::ErrorKind::PermissionDenied);
        }
        // the controls: a number nobody has is an answer
        for nobody in [0, NOBODY] {
            assert_eq!(read(nobody).expect("an answer"), None);
            assert_eq!(running_start(nobody).expect("an answer"), None);
        }
    }

    #[test]
    fn a_number_windows_would_round_to_another_process_is_nobody() {
        // `OpenProcess` ignores the low two bits of a pid
        let child = waiting_child(&[]);
        for off in 1..4 {
            assert_eq!(read(child.0.id() + off).expect("an answer"), None, "+{off}");
        }
    }

    #[test]
    fn a_command_line_is_split_as_windows_splits_it() {
        let d = r"C:\Temp\iris profile\ab";
        let names = |line: &str| cmdline_names_user_data_dir(line.as_bytes(), d);
        for yes in [
            r#""C:\x\chrome.exe" "--user-data-dir=C:\Temp\iris profile\ab" about:blank"#,
            r#"chrome.exe --user-data-dir="C:\Temp\iris profile\ab""#,
            r#"chrome.exe --user-data-dir=C:\other "--user-data-dir=C:\Temp\iris profile\ab""#,
        ] {
            assert!(names(yes), "{yes}");
        }
        for no in [
            r#"chrome.exe --user-data-dir=C:\Temp\iris profile\ab"#,
            r#"chrome.exe "--user-data-dir=C:\Temp\iris profile\abc""#,
            r#"chrome.exe "--user-data-dir=C:\Temp\iris profile\ab\sub""#,
            r#"chrome.exe "--user-data-dir=c:\temp\iris profile\ab""#,
            r#"chrome.exe "--user-data-dir=C:/Temp/iris profile/ab""#,
            r#"chrome.exe "x--user-data-dir=C:\Temp\iris profile\ab""#,
            r#"chrome.exe "--other=--user-data-dir=C:\Temp\iris profile\ab""#,
            r#"chrome.exe -- "--user-data-dir=C:\Temp\iris profile\ab""#,
            r#"chrome.exe "--user-data-dir=C:\Temp\iris profile\ab" --user-data-dir=C:\other"#,
            r#""--user-data-dir=C:\Temp\iris profile\ab""#,
            "",
        ] {
            assert!(!names(no), "{no}");
        }
        // a quoted directory that ends in a backslash is written with two
        assert!(cmdline_names_user_data_dir(br#"c.exe "--user-data-dir=C:\a b\\""#, r"C:\a b\"));
        assert!(!cmdline_names_user_data_dir(b"c.exe --user-data-dir=", ""));
        assert!(!cmdline_names_user_data_dir(b"c.exe --user-data-dir=C:\\a\0", r"C:\a"));
        assert!(!cmdline_names_user_data_dir(b"c.exe --user-data-dir=C:\\a \xff", r"C:\a"));
    }

    #[test]
    fn a_command_line_is_read_as_chrome_reads_it() {
        let d = r"C:\a\p";
        let names = |line: &str| cmdline_names_user_data_dir(line.as_bytes(), d);
        for no in [
            r"c.exe --user-data-dir=C:\a\p -user-data-dir=D:\real",
            r"c.exe --user-data-dir=C:\a\p /user-data-dir=D:\real",
            r"c.exe --user-data-dir=C:\a\p --USER-DATA-DIR=D:\real",
            r"c.exe --user-data-dir=C:\a\p --user-data-dir",
            r#"c.exe --user-data-dir=C:\a\p " --user-data-dir=D:\real""#,
            r"c.exe --single-argument --user-data-dir=C:\a\p",
            r"c.exe -single-argument=x --user-data-dir=C:\a\p",
            r" --user-data-dir=C:\a\p",
        ] {
            assert!(!names(no), "{no}");
        }
        for yes in [
            r"c.exe -user-data-dir=C:\a\p",
            r"c.exe /user-data-dir=C:\a\p",
            r"c.exe --USER-Data-Dir=C:\a\p",
            r"  c.exe --user-data-dir=C:\a\p",
            r#"c.exe " --user-data-dir=C:\a\p ""#,
            r"c.exe --user-data-dir=C:\other /user-data-dir=C:\a\p",
            r"c.exe --user-data-dir=C:\a\p --single-argument --user-data-dir=C:\other",
            r"c.exe --SINGLE-ARGUMENT --user-data-dir=C:\a\p",
        ] {
            assert!(names(yes), "{yes}");
        }
    }

    #[test]
    fn a_malformed_command_line_answer_is_unreadable() {
        let answer = |length: u16, offset: usize, units: &[u16]| {
            let mut buf = vec![0u64; 8];
            let base = buf.as_mut_ptr().cast::<u8>();
            // SAFETY: the header and `units` both fit in the 64 bytes of `buf`.
            unsafe {
                base.add(16).cast::<u16>().copy_from_nonoverlapping(units.as_ptr(), units.len());
                base.cast::<UNICODE_STRING>().write(UNICODE_STRING { Length: length, MaximumLength: length, Buffer: base.wrapping_add(offset).cast() });
            }
            command_line_in(&buf)
        };
        let ab = [u16::from(b'a'), u16::from(b'b')];
        assert_eq!(answer(4, 16, &ab), Some(b"ab".to_vec()), "the control");
        assert_eq!(answer(0, 16, &ab), None, "empty");
        assert_eq!(answer(3, 16, &ab), None, "half a character");
        assert_eq!(answer(50, 16, &ab), None, "past the end");
        assert_eq!(answer(4, 63, &ab), None, "starts at the end");
        assert_eq!(answer(4, 0, &ab), None, "inside the header");
        assert_eq!(answer(4, 16, &[0xD800, 0x61]), None, "not UTF-16");
        assert_eq!(answer(4, 16, &[0x61, 0]), None, "a NUL");
        assert_eq!(command_line_in(&[]), None);
    }

    #[test]
    fn the_uid_is_the_user_whoami_names() {
        let mut whoami = started("whoami.exe", |c| {
            c.args(["/user", "/fo", "csv", "/nh"]).stdout(Stdio::piped());
        });
        let mut out = Vec::new();
        whoami.stdout.take().expect("piped").read_to_end(&mut out).expect("its output");
        let text = String::from_utf8_lossy(&out);
        let named = text.trim().rsplit(',').next().unwrap_or("").trim_matches('"');
        assert!(whoami.wait().expect("wait").success() && named.starts_with("S-1-"), "whoami named no SID");
        let sid = own_uid().expect("an unelevated token");
        // `S-1-<authority>-<sub>...` from the binary form
        let bytes = &sid.bytes[..usize::from(sid.len)];
        let authority = bytes[2..8].iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        let subs: String = bytes[8..].chunks_exact(4).map(|c| format!("-{}", u32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect();
        // no values in the message: a SID names the account
        assert!(format!("S-{}-{authority}{subs}", bytes[0]) == named, "own_uid is not the SID whoami names");
        assert!(own_uid() == Some(sid), "the same answer twice");
        assert_eq!(format!("{sid:?}"), "Sid(..)");
    }
}
