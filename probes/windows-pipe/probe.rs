//! Windows pipe probe (row P1 of the cross-platform scope). Can a parent drive the pinned chrome-headless-shell over
//! a CDP pipe on native Windows, and can it own the process tree it starts? Probe code, not product code.
//!
//! One file, no dependencies, hand-declared FFI. See README.md beside it for the build and run commands.
//!
//! Usage: probe.exe run <chrome-headless-shell.exe> <work dir>
//! The other modes (helper, inspect, sleeper) are started by `run` itself.
//!
//! Safety rules this file keeps: every process it starts is inside a job object with KILL_ON_JOB_CLOSE, nothing is
//! terminated except by a handle or a job the probe holds, every wait and every pipe write has a deadline, and a
//! watchdog ends the run.
//!
//! What was not measured must never come out as "yes" or as exit code 0: the judgments are the pure functions under
//! "judging", and `rustc --test` on this file checks them.
#![allow(non_snake_case, clippy::too_many_arguments)]

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

type H = isize;
type Bool = i32;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lpReserved: *mut u16,
    lpDesktop: *mut u16,
    lpTitle: *mut u16,
    dwX: u32,
    dwY: u32,
    dwXSize: u32,
    dwYSize: u32,
    dwXCountChars: u32,
    dwYCountChars: u32,
    dwFillAttribute: u32,
    dwFlags: u32,
    wShowWindow: u16,
    cbReserved2: u16,
    lpReserved2: *mut u8,
    hStdInput: H,
    hStdOutput: H,
    hStdError: H,
}

#[repr(C)]
struct StartupInfoExW {
    info: StartupInfoW,
    attributes: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: H,
    thread: H,
    pid: u32,
    tid: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    exe: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(read: *mut H, write: *mut H, sa: *const SecurityAttributes, size: u32) -> Bool;
    fn SetHandleInformation(handle: H, mask: u32, flags: u32) -> Bool;
    fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *const SecurityAttributes, disposition: u32, flags: u32, template: H) -> H;
    fn InitializeProcThreadAttributeList(list: *mut c_void, count: u32, flags: u32, size: *mut usize) -> Bool;
    fn UpdateProcThreadAttribute(list: *mut c_void, flags: u32, attribute: usize, value: *const c_void, size: usize, previous: *mut c_void, returned: *mut usize) -> Bool;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(app: *const u16, command: *mut u16, psa: *const c_void, tsa: *const c_void, inherit: Bool, flags: u32, env: *const c_void, cwd: *const u16, startup: *const StartupInfoExW, info: *mut ProcessInformation) -> Bool;
    fn CloseHandle(handle: H) -> Bool;
    fn WaitForSingleObject(handle: H, ms: u32) -> u32;
    fn GetExitCodeProcess(process: H, code: *mut u32) -> Bool;
    fn TerminateProcess(process: H, code: u32) -> Bool;
    fn GetProcessTimes(process: H, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64) -> Bool;
    fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> H;
    fn QueryFullProcessImageNameW(process: H, flags: u32, name: *mut u16, size: *mut u32) -> Bool;
    fn GetLastError() -> u32;
    fn PeekNamedPipe(pipe: H, buffer: *mut c_void, size: u32, read: *mut u32, available: *mut u32, left: *mut u32) -> Bool;
    fn ReadFile(handle: H, buffer: *mut u8, size: u32, read: *mut u32, overlapped: *mut c_void) -> Bool;
    fn WriteFile(handle: H, buffer: *const u8, size: u32, written: *mut u32, overlapped: *mut c_void) -> Bool;
    fn GetFileType(handle: H) -> u32;
    fn CreateJobObjectW(sa: *const SecurityAttributes, name: *const u16) -> H;
    fn SetInformationJobObject(job: H, class: i32, info: *const c_void, size: u32) -> Bool;
    fn QueryInformationJobObject(job: H, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> Bool;
    fn AssignProcessToJobObject(job: H, process: H) -> Bool;
    fn TerminateJobObject(job: H, code: u32) -> Bool;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> H;
    fn Process32FirstW(snapshot: H, entry: *mut ProcessEntry32W) -> Bool;
    fn Process32NextW(snapshot: H, entry: *mut ProcessEntry32W) -> Bool;
    fn GetCurrentProcess() -> H;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: H, access: u32, token: *mut H) -> Bool;
    fn GetTokenInformation(token: H, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> Bool;
    fn IsTokenRestricted(token: H) -> Bool;
    fn GetSidSubAuthority(sid: *const c_void, index: u32) -> *const u32;
    fn GetSidSubAuthorityCount(sid: *const c_void) -> *const u8;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(process: H, class: i32, info: *mut c_void, size: u32, returned: *mut u32) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(table: *mut c_void, size: *mut u32, order: Bool, family: u32, class: i32, reserved: u32) -> u32;
}

const HANDLE_FLAG_INHERIT: u32 = 1;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STARTF_USESTDHANDLES: u32 = 0x100;
const ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;
const QUERY_LIMITED: u32 = 0x1000;
const INVALID_HANDLE: H = -1;
const WAIT_OBJECT_0: u32 = 0;
const BLINK: &str = "--blink-settings=primaryHoverType=1,availableHoverTypes=1,primaryPointerType=1,availablePointerTypes=1";

/// The page under test: a green ground with a magenta square in the corner, so a uniform image cannot pass.
const PAGE: &str = "data:text/html,<title>iris-probe</title><body style='margin:0;background:rgb(12,200,90)'><div style='position:absolute;left:0;top:0;width:100px;height:100px;background:rgb(200,30,160)'></div>";
const GROUND: [u8; 3] = [12, 200, 90];
const SQUARE: [u8; 3] = [200, 30, 160];

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn ms(since: Instant) -> u128 {
    since.elapsed().as_millis()
}

fn sleep_ms(n: u64) {
    std::thread::sleep(Duration::from_millis(n));
}

// ---------------------------------------------------------------- JSON output

fn js(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `obj(&[("key", raw_json_value)])`
fn obj(fields: &[(&str, String)]) -> String {
    let body: Vec<String> = fields.iter().map(|(k, v)| format!("{}:{}", js(k), v)).collect();
    format!("{{{}}}", body.join(","))
}

fn arr(items: &[String]) -> String {
    format!("[{}]", items.join(","))
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or("null".to_string(), |v| v.to_string())
}

fn detail(name: &str, fields: &[(&str, String)]) {
    let mut all = vec![("detail", js(name))];
    all.extend(fields.iter().map(|(k, v)| (*k, v.clone())));
    println!("{}", obj(&all));
}

// ---------------------------------------------------------------- judging

#[derive(Clone, Copy, PartialEq, Debug)]
enum Verdict {
    Yes,
    No,
    Unmeasured,
}

impl Verdict {
    fn word(self) -> &'static str {
        match self {
            Verdict::Yes => "yes",
            Verdict::No => "no",
            Verdict::Unmeasured => "not measured",
        }
    }
}

/// One contradiction decides "no"; otherwise one thing not measured decides "not measured".
fn combine(parts: &[Verdict]) -> Verdict {
    if parts.contains(&Verdict::No) {
        Verdict::No
    } else if parts.contains(&Verdict::Unmeasured) {
        Verdict::Unmeasured
    } else {
        Verdict::Yes
    }
}

/// 1 wins because something was contradicted; 2 wins over 0 always.
fn exit_status(failed: bool, unmeasured: bool) -> i32 {
    if failed {
        1
    } else if unmeasured {
        2
    } else {
        0
    }
}

/// A result against what README.md states. No result is not an agreement.
fn expect(result: Option<bool>, stated: bool) -> Verdict {
    match result {
        None => Verdict::Unmeasured,
        Some(r) if r == stated => Verdict::Yes,
        Some(_) => Verdict::No,
    }
}

/// `(exited while the second child was alive, exited by the end)` against what README.md states.
fn expect_exit(result: Option<(bool, bool)>, stated: bool) -> Verdict {
    match result {
        None => Verdict::Unmeasured,
        Some((exited, _)) if exited != stated => Verdict::No,
        // "it keeps running as long as the other child lives" also needs it to exit once that child is gone
        Some((false, false)) => Verdict::No,
        Some(_) => Verdict::Yes,
    }
}

/// A browser that must not answer: only a running browser that was silent until the deadline is a measured silence.
fn control_answer(result: &Result<String, String>, exited: bool) -> Option<bool> {
    match result {
        Ok(_) => Some(true),
        Err(e) if !exited && e.contains("no answer within") => Some(false),
        Err(_) => None,
    }
}

/// What the second child of check 8 did.
#[derive(Clone)]
struct Second {
    /// The sleeper's own line; empty when it never said anything.
    said: String,
    /// Still running after the parent had looked for end of file.
    alive: bool,
    marker: bool,
    killed: bool,
    eof: bool,
    eof_ms: Option<u128>,
}

/// The second child without a handle list: its write succeeded, its bytes arrived, and the parent saw no end of file.
fn judge_unlisted(s: Option<&Second>) -> Verdict {
    let Some(s) = s else { return Verdict::Unmeasured };
    if !s.killed || !s.alive {
        Verdict::Unmeasured
    } else if s.said.starts_with("write ok=false") {
        Verdict::No
    } else if !s.said.starts_with("write ok=true") || !s.marker {
        Verdict::Unmeasured
    } else if s.eof {
        Verdict::No
    } else {
        Verdict::Yes
    }
}

/// The second child with a handle list: it tried the write and failed, and the parent saw end of file.
fn judge_listed(s: Option<&Second>) -> Verdict {
    let Some(s) = s else { return Verdict::Unmeasured };
    if !s.killed || !s.alive {
        Verdict::Unmeasured
    } else if s.marker {
        Verdict::No
    } else if !s.said.starts_with("write ok=false") {
        Verdict::Unmeasured
    } else if !s.eof {
        Verdict::No
    } else {
        Verdict::Yes
    }
}

/// FNV-1a over bytes; the page computes the same over the same ASCII text.
fn fnv(text: &str) -> u32 {
    text.bytes().fold(2_166_136_261u32, |h, b| (h ^ u32::from(b)).wrapping_mul(16_777_619))
}

const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789";

/// A text with no short period, ASCII and free of anything JSON escapes, so bytes and characters are the same count.
fn pattern(n: usize) -> String {
    (0..n).map(|i| ALPHABET.as_bytes()[(i * 31 + (i >> 10)) % 36] as char).collect()
}

// ---------------------------------------------------------------- jobs

fn new_job(kill_on_close: bool) -> H {
    let job = unsafe { CreateJobObjectW(null(), null()) };
    assert!(job != 0, "CreateJobObjectW {}", last_error());
    if kill_on_close {
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64, LimitFlags at byte 16.
        let mut info = [0u64; 18];
        info[2] = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        let ok = unsafe { SetInformationJobObject(job, 9, info.as_ptr().cast(), 144) };
        assert!(ok != 0, "SetInformationJobObject {}", last_error());
    }
    job
}

fn job_active(job: H) -> u32 {
    let mut info = [0u64; 6]; // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, ActiveProcesses at byte 40
    let ok = unsafe { QueryInformationJobObject(job, 1, info.as_mut_ptr().cast(), 48, null_mut()) };
    assert!(ok != 0, "QueryInformationJobObject {}", last_error());
    info[5] as u32
}

fn job_pids(job: H) -> Vec<u32> {
    let mut buf = [0u64; 257];
    let ok = unsafe { QueryInformationJobObject(job, 3, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, null_mut()) };
    if ok == 0 {
        return Vec::new();
    }
    let count = (buf[0] >> 32) as usize;
    buf[1..1 + count.min(256)].iter().map(|&p| p as u32).collect()
}

// ---------------------------------------------------------------- reading a process (checks 6 and 7)

fn image_path(process: H) -> Result<String, u32> {
    let mut name = [0u16; 1024];
    let mut size = name.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut size) } == 0 {
        return Err(last_error());
    }
    Ok(String::from_utf16_lossy(&name[..size as usize]))
}

fn creation_time(process: H) -> Result<u64, u32> {
    let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
    if unsafe { GetProcessTimes(process, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return Err(last_error());
    }
    Ok(c)
}

/// NtQueryInformationProcess(ProcessCommandLineInformation = 60): a UNICODE_STRING whose text follows it in the buffer.
fn command_line(process: H) -> Result<String, String> {
    let mut buf = vec![0u64; 8192];
    let status = unsafe { NtQueryInformationProcess(process, 60, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, null_mut()) };
    if status < 0 {
        return Err(format!("NTSTATUS 0x{:08x}", status as u32));
    }
    let bytes = (buf[0] & 0xffff) as usize;
    let text = buf[1] as *const u16;
    let text = unsafe { std::slice::from_raw_parts(text, bytes / 2) };
    Ok(String::from_utf16_lossy(text))
}

struct Seen {
    pid: u32,
    image: String,
    kind: String,
    integrity: Option<u32>,
    restricted: Option<bool>,
    appcontainer: Option<bool>,
    no_sandbox: Option<bool>,
}

impl Seen {
    fn json(&self) -> String {
        obj(&[
            ("pid", self.pid.to_string()),
            ("image", js(&self.image)),
            ("type", js(&self.kind)),
            ("integrity_rid", self.integrity.map_or("null".into(), |v| js(&format!("0x{v:04x}")))),
            ("restricted_token", opt(self.restricted)),
            ("appcontainer", opt(self.appcontainer)),
            ("has_no_sandbox_flag", opt(self.no_sandbox)),
        ])
    }
}

fn token_u32(token: H, class: i32) -> Option<u32> {
    let mut v = 0u32;
    let mut got = 0u32;
    (unsafe { GetTokenInformation(token, class, (&mut v as *mut u32).cast(), 4, &mut got) } != 0).then_some(v)
}

fn describe(pid: u32) -> Seen {
    let mut seen = Seen { pid, image: "unreadable".into(), kind: "unreadable".into(), integrity: None, restricted: None, appcontainer: None, no_sandbox: None };
    let process = unsafe { OpenProcess(QUERY_LIMITED, 0, pid) };
    if process == 0 {
        return seen;
    }
    if let Ok(path) = image_path(process) {
        seen.image = path.rsplit('\\').next().unwrap_or_default().to_string();
    }
    if let Ok(line) = command_line(process) {
        let kind = line.split_whitespace().find_map(|a| a.strip_prefix("--type=")).unwrap_or("browser");
        let sub = line.split_whitespace().find_map(|a| a.strip_prefix("--utility-sub-type="));
        seen.kind = sub.map_or(kind.to_string(), |s| format!("{kind}:{s}"));
        seen.no_sandbox = Some(line.split_whitespace().any(|a| a == "--no-sandbox"));
        if seen.image != "chrome-headless-shell.exe" {
            seen.kind = "not-chrome".into();
        }
    }
    let mut token = 0;
    if unsafe { OpenProcessToken(process, 8, &mut token) } != 0 {
        let mut label = [0u64; 16]; // TOKEN_MANDATORY_LABEL: SID pointer first
        let mut got = 0u32;
        if unsafe { GetTokenInformation(token, 25, label.as_mut_ptr().cast(), 128, &mut got) } != 0 {
            let sid = label[0] as *const c_void;
            unsafe {
                let count = *GetSidSubAuthorityCount(sid) as u32;
                seen.integrity = Some(*GetSidSubAuthority(sid, count - 1));
            }
        }
        seen.restricted = Some(unsafe { IsTokenRestricted(token) } != 0);
        seen.appcontainer = token_u32(token, 29).map(|v| v != 0);
        unsafe { CloseHandle(token) };
    }
    unsafe { CloseHandle(process) };
    seen
}

/// Every process on the box whose image is under `dir`: ours by construction, since `dir` is this run's own copy.
/// This only reads. Nothing is ever terminated from this list.
fn running_under(dir: &str) -> Vec<(u32, String)> {
    let dir = dir.to_lowercase();
    let snapshot = unsafe { CreateToolhelp32Snapshot(2, 0) };
    assert!(snapshot != INVALID_HANDLE, "CreateToolhelp32Snapshot {}", last_error());
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry32W>() as u32;
    let mut found = Vec::new();
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let process = unsafe { OpenProcess(QUERY_LIMITED, 0, entry.pid) };
        if process != 0 {
            if let Ok(path) = image_path(process) {
                if path.to_lowercase().starts_with(&dir) {
                    found.push((entry.pid, path));
                }
            }
            unsafe { CloseHandle(process) };
        }
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    found
}

/// Listening TCP sockets (IPv4 and IPv6) owned by any of `pids`.
fn listeners(pids: &[u32]) -> Result<Vec<String>, u32> {
    let mut found = Vec::new();
    // family, row size, offset of the local port, offset of the owning pid
    for (family, row, port_at, pid_at) in [(2u32, 24usize, 8usize, 20usize), (23, 56, 20, 52)] {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(null_mut(), &mut size, 0, family, 3, 0) };
        let mut buf = vec![0u8; size as usize + 65536];
        size = buf.len() as u32;
        let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family, 3, 0) };
        if rc != 0 {
            return Err(rc);
        }
        let word = |at: usize| u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        for i in 0..word(0) as usize {
            let at = 4 + i * row;
            let pid = word(at + pid_at);
            if pids.contains(&pid) {
                let port = u16::from_be_bytes([buf[at + port_at], buf[at + port_at + 1]]);
                found.push(format!("pid {pid} port {port} family {family}"));
            }
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------- spawning

struct Child {
    process: H,
    pid: u32,
}

impl Child {
    fn wait(&self, limit: u32) -> bool {
        unsafe { WaitForSingleObject(self.process, limit) == WAIT_OBJECT_0 }
    }
    fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        (self.wait(0) && unsafe { GetExitCodeProcess(self.process, &mut code) } != 0).then_some(code)
    }
}

/// An inheritable handle on NUL or on a log file.
fn inheritable_file(path: &str, write: bool) -> H {
    let sa = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: null_mut(), inherit: 1 };
    let (access, disposition) = if write { (0x4000_0000, 2) } else { (0x8000_0000, 3) };
    let handle = unsafe { CreateFileW(wide(path).as_ptr(), access, 3, &sa, disposition, 0x80, 0) };
    assert!(handle != INVALID_HANDLE, "CreateFileW {path} {}", last_error());
    handle
}

/// One CreateProcessW. `jobs` go in the attribute list, so the child is in them from its first instruction.
/// `list` = false leaves PROC_THREAD_ATTRIBUTE_HANDLE_LIST out, so every inheritable handle of this process goes in.
fn spawn(command: &str, std: [H; 3], extra: &[H], list: bool, jobs: &[H], reserved2: Option<&mut Vec<u8>>) -> Result<Child, u32> {
    let mut handles: Vec<H> = std.to_vec();
    handles.extend_from_slice(extra);
    let count = u32::from(list) + u32::from(!jobs.is_empty());
    let mut size = 0usize;
    unsafe { InitializeProcThreadAttributeList(null_mut(), count.max(1), 0, &mut size) };
    let mut storage = vec![0u64; size / 8 + 1];
    let attributes: *mut c_void = storage.as_mut_ptr().cast();
    if unsafe { InitializeProcThreadAttributeList(attributes, count.max(1), 0, &mut size) } == 0 {
        return Err(last_error());
    }
    let mut ok = 1;
    if list {
        ok &= unsafe { UpdateProcThreadAttribute(attributes, 0, ATTRIBUTE_HANDLE_LIST, handles.as_ptr().cast(), handles.len() * 8, null_mut(), null_mut()) };
    }
    if !jobs.is_empty() {
        ok &= unsafe { UpdateProcThreadAttribute(attributes, 0, ATTRIBUTE_JOB_LIST, jobs.as_ptr().cast(), jobs.len() * 8, null_mut(), null_mut()) };
    }
    if ok == 0 {
        return Err(last_error());
    }
    let mut startup: StartupInfoExW = unsafe { std::mem::zeroed() };
    startup.info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
    startup.info.dwFlags = STARTF_USESTDHANDLES;
    startup.info.hStdInput = std[0];
    startup.info.hStdOutput = std[1];
    startup.info.hStdError = std[2];
    if let Some(block) = reserved2 {
        startup.info.cbReserved2 = block.len() as u16;
        startup.info.lpReserved2 = block.as_mut_ptr();
    }
    startup.attributes = attributes;
    let mut info: ProcessInformation = unsafe { std::mem::zeroed() };
    let mut line = wide(command);
    let ok = unsafe { CreateProcessW(null(), line.as_mut_ptr(), null(), null(), 1, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, null(), null(), &startup, &mut info) };
    let error = last_error();
    unsafe { DeleteProcThreadAttributeList(attributes) };
    if ok == 0 {
        return Err(error);
    }
    unsafe { CloseHandle(info.thread) };
    Ok(Child { process: info.process, pid: info.pid })
}

/// The C runtime's inherited-descriptor block (what libuv builds): int count, a flag byte per descriptor, then a
/// HANDLE per descriptor. Descriptors 0 to 4: the browser reads commands on 3 and writes answers on 4.
fn crt_block(handles: [H; 5]) -> Vec<u8> {
    const FOPEN: u8 = 0x01;
    const FPIPE: u8 = 0x08;
    const FDEV: u8 = 0x40;
    let mut block = 5i32.to_le_bytes().to_vec();
    block.extend([FOPEN | FDEV, FOPEN | FDEV, FOPEN, FOPEN | FPIPE, FOPEN | FPIPE]);
    for h in handles {
        block.extend((h as u64).to_le_bytes());
    }
    block
}

fn pipe() -> (H, H) {
    let (mut read, mut write) = (0, 0);
    // null SECURITY_ATTRIBUTES: neither end is inheritable until it is marked so
    assert!(unsafe { CreatePipe(&mut read, &mut write, null(), 1 << 16) } != 0, "CreatePipe {}", last_error());
    (read, write)
}

fn inherit(handle: H) {
    assert!(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } != 0, "SetHandleInformation {}", last_error());
}

fn close(handle: &mut H) {
    if *handle != 0 {
        unsafe { CloseHandle(*handle) };
        *handle = 0;
    }
}

// ---------------------------------------------------------------- pipe reading with a deadline, and CDP

#[derive(Debug)]
enum Stop {
    Timeout,
    Eof(u32),
}

/// Append whatever is in the pipe to `buf`, waiting until `deadline` for the first byte.
fn read_some(pipe: H, buf: &mut Vec<u8>, deadline: Instant) -> Result<(), Stop> {
    loop {
        let mut available = 0u32;
        if unsafe { PeekNamedPipe(pipe, null_mut(), 0, null_mut(), &mut available, null_mut()) } == 0 {
            return Err(Stop::Eof(last_error()));
        }
        if available > 0 {
            let start = buf.len();
            buf.resize(start + available as usize, 0);
            let mut got = 0u32;
            let ok = unsafe { ReadFile(pipe, buf[start..].as_mut_ptr(), available, &mut got, null_mut()) };
            buf.truncate(start + got as usize);
            return if ok == 0 { Err(Stop::Eof(last_error())) } else { Ok(()) };
        }
        if Instant::now() >= deadline {
            return Err(Stop::Timeout);
        }
        sleep_ms(2);
    }
}

/// One `delimiter`-terminated message.
fn read_message(pipe: H, buf: &mut Vec<u8>, delimiter: u8, deadline: Instant) -> Result<String, Stop> {
    loop {
        if let Some(end) = buf.iter().position(|&b| b == delimiter) {
            let message = String::from_utf8_lossy(&buf[..end]).trim_end().to_string();
            buf.drain(..=end);
            return Ok(message);
        }
        read_some(pipe, buf, deadline)?;
    }
}

fn field(message: &str, key: &str) -> Option<String> {
    let start = message.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut out = String::new();
    let mut chars = message[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
    None
}

// ---------------------------------------------------------------- the browser

#[derive(Clone, Copy, PartialEq)]
enum Route {
    /// `--remote-debugging-io-pipes=<read>,<write>` with two inherited handles
    A,
    /// C runtime descriptors 3 and 4 through STARTUPINFO.lpReserved2
    B,
    /// the handles are inherited and `--remote-debugging-pipe` is given, but nothing says where they are
    FlagOnly,
}

#[derive(Clone, Copy)]
struct Config {
    name: &'static str,
    route: Route,
    flags: bool,
    sandbox: bool,
    /// Mistake under test (check 8): the parent's ends are inheritable too.
    parent_ends_inheritable: bool,
}

const fn config(name: &'static str, route: Route) -> Config {
    Config { name, route, flags: true, sandbox: true, parent_ends_inheritable: false }
}

struct Browser {
    child: Child,
    job: H,
    command: String,
    profile: PathBuf,
    log: PathBuf,
    // the browser's ends: still open in this process until `drop_child_ends`
    chrome_read: H,
    chrome_write: H,
    // ours
    to: H,
    from: H,
    buf: Vec<u8>,
    id: u32,
    /// Of the last `call`: how long the write took, and the bytes written and answered.
    write_ms: u128,
    command_bytes: usize,
}

impl Browser {
    /// Start the browser. Its ends of the two pipes stay open here until `drop_child_ends`.
    fn launch(exe: &str, work: &Path, config: Config, jobs: &[H]) -> Result<Browser, u32> {
        let profile = work.join(format!("profile-{}", config.name));
        let log = work.join(format!("stderr-{}.log", config.name));
        std::fs::create_dir_all(&profile).expect("profile dir");
        let (chrome_read, to) = pipe();
        let (from, chrome_write) = pipe();
        inherit(chrome_read);
        inherit(chrome_write);
        if config.parent_ends_inheritable {
            inherit(to);
            inherit(from);
        }
        let mut args = vec![
            "--headless".to_string(),
            "--disable-gpu".to_string(),
            format!("--user-data-dir={}", profile.display()),
            "--force-device-scale-factor=1".to_string(),
            "--window-size=800,600".to_string(),
            "--enable-unsafe-swiftshader".to_string(),
            "--use-gl=angle".to_string(),
            "--use-angle=swiftshader".to_string(),
            BLINK.to_string(),
        ];
        if !config.sandbox {
            args.push("--no-sandbox".into());
        }
        if config.flags {
            args.push("--remote-debugging-pipe".into());
            if config.route == Route::A {
                args.push(format!("--remote-debugging-io-pipes={},{}", chrome_read as u32, chrome_write as u32));
            }
        }
        args.push("about:blank".into());
        let command = format!("\"{exe}\" {}", args.join(" "));
        let std = [inheritable_file("NUL", false), inheritable_file("NUL", true), inheritable_file(&log.display().to_string(), true)];
        let mut block = (config.route == Route::B).then(|| crt_block([std[0], std[1], std[2], chrome_read, chrome_write]));
        let job = new_job(false);
        let mut all_jobs = jobs.to_vec();
        all_jobs.push(job);
        let child = spawn(&command, std, &[chrome_read, chrome_write], true, &all_jobs, block.as_mut());
        for mut h in std {
            close(&mut h);
        }
        Ok(Browser { child: child?, job, command, profile, log, chrome_read, chrome_write, to, from, buf: Vec::new(), id: 0, write_ms: 0, command_bytes: 0 })
    }

    fn drop_child_ends(&mut self) {
        close(&mut self.chrome_read);
        close(&mut self.chrome_write);
    }

    /// A blocking WriteFile on its own thread, so that a browser that stops reading is reported and does not hang us.
    /// On a stall our own job is terminated, which closes the reading end and releases the thread.
    fn send(&mut self, message: Vec<u8>, limit: u64) -> Result<(), String> {
        let (pipe, start) = (self.to, Instant::now());
        self.command_bytes = message.len();
        let (report, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut written = 0u32;
            let ok = unsafe { WriteFile(pipe, message.as_ptr(), message.len() as u32, &mut written, null_mut()) } != 0;
            let error = if ok { 0 } else { last_error() };
            report.send((ok, written as usize == message.len(), error)).ok();
        });
        let result = outcome.recv_timeout(Duration::from_millis(limit));
        self.write_ms = ms(start);
        match result {
            Ok((true, true, _)) => Ok(()),
            Ok((true, false, _)) => Err("short write".into()),
            Ok((false, _, error)) => Err(format!("write failed, error {error}")),
            Err(_) => {
                unsafe { TerminateJobObject(self.job, 9) };
                let released = outcome.recv_timeout(Duration::from_millis(5000)).is_ok();
                Err(format!("write stalled: not finished within {limit} ms, released by terminating the job: {released}"))
            }
        }
    }

    fn call(&mut self, method: &str, params: &str, session: Option<&str>, limit: u64) -> Result<String, String> {
        self.id += 1;
        let session = session.map_or(String::new(), |s| format!(",\"sessionId\":{}", js(s)));
        let mut message = format!("{{\"id\":{},\"method\":\"{method}\",\"params\":{params}{session}}}", self.id).into_bytes();
        message.push(0);
        self.send(message, limit).map_err(|e| format!("{method}: {e}"))?;
        let deadline = Instant::now() + Duration::from_millis(limit);
        let wanted = format!("{{\"id\":{},", self.id);
        loop {
            match read_message(self.from, &mut self.buf, 0, deadline) {
                Ok(m) if m.starts_with(&wanted) => {
                    return if m.starts_with(&format!("{wanted}\"error\"")) { Err(format!("{method}: {m}")) } else { Ok(m) };
                }
                Ok(_) => {}
                Err(Stop::Timeout) => return Err(format!("{method}: no answer within {limit} ms")),
                Err(Stop::Eof(code)) => return Err(format!("{method}: pipe ended, error {code}")),
            }
        }
    }

    fn page(&mut self, url: &str) -> Result<String, String> {
        let made = self.call("Target.createTarget", &format!("{{\"url\":{}}}", js(url)), None, 10_000)?;
        let target = field(&made, "targetId").ok_or("no targetId")?;
        let attached = self.call("Target.attachToTarget", &format!("{{\"targetId\":{},\"flatten\":true}}", js(&target)), None, 10_000)?;
        field(&attached, "sessionId").ok_or_else(|| "no sessionId".into())
    }

    fn evaluate(&mut self, session: &str, expression: &str) -> Result<String, String> {
        let answer = self.call("Runtime.evaluate", &format!("{{\"expression\":{},\"returnByValue\":true}}", js(expression)), Some(session), 10_000)?;
        field(&answer, "value").ok_or_else(|| format!("no string value in {answer}"))
    }

    fn screenshot(&mut self, session: &str, save: &Path) -> Result<Image, String> {
        let answer = self.call("Page.captureScreenshot", "{\"format\":\"png\"}", Some(session), 20_000)?;
        let png = base64(&field(&answer, "data").ok_or("no screenshot data")?)?;
        std::fs::write(save, &png).map_err(|e| e.to_string())?;
        Image::decode(&png)
    }

    fn pids(&self) -> Vec<u32> {
        job_pids(self.job)
    }

    /// Kill what is left through our own job, and wait until the job is empty.
    fn kill(&mut self) -> bool {
        unsafe { TerminateJobObject(self.job, 9) };
        let start = Instant::now();
        while job_active(self.job) > 0 && ms(start) < 8000 {
            sleep_ms(5);
        }
        job_active(self.job) == 0
    }

    fn close_all(&mut self) {
        self.drop_child_ends();
        close(&mut self.to);
        close(&mut self.from);
    }

    fn log_lines(&self) -> Vec<String> {
        let text = std::fs::read(&self.log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        text.lines().filter(|l| !l.trim().is_empty()).take(6).map(|l| l.chars().take(300).collect()).collect()
    }
}

// ---------------------------------------------------------------- deleting a profile (check 5)

/// Recursive delete that goes on past a failure and names every entry it could not remove, relative to `root`.
/// An entry that is already gone is not a failure, and a directory is only tried once everything in it is gone.
fn remove_tree(root: &Path, dir: &Path, failures: &mut Vec<String>) {
    let before = failures.len();
    let fail = |p: &Path, e: std::io::Error, failures: &mut Vec<String>| {
        if e.kind() != std::io::ErrorKind::NotFound || p == root {
            let name = p.strip_prefix(root).map(|r| r.display().to_string()).unwrap_or_default();
            let name = if name.is_empty() { "the directory itself".to_string() } else { name };
            failures.push(format!("{name}: os error {}", e.raw_os_error().unwrap_or(-1)));
        }
    };
    match std::fs::read_dir(dir) {
        Err(e) => return fail(dir, e, failures),
        Ok(entries) => {
            for entry in entries {
                match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                    Err(e) => fail(dir, e, failures),
                    Ok((path, kind)) if kind.is_dir() => remove_tree(root, &path, failures),
                    Ok((path, _)) => {
                        if let Err(e) = std::fs::remove_file(&path) {
                            fail(&path, e, failures);
                        }
                    }
                }
            }
        }
    }
    if failures.len() == before {
        if let Err(e) = std::fs::remove_dir(dir) {
            fail(dir, e, failures);
        }
    }
}

struct Delete {
    scenario: String,
    /// What the clock of `after_exit_ms` starts at.
    from: &'static str,
    after_exit_ms: Option<u128>,
    /// Every entry that any attempt could not remove, once each.
    errors: Vec<String>,
    failed_attempts: u32,
}

impl Delete {
    fn json(&self) -> String {
        obj(&[
            ("scenario", js(&self.scenario)),
            ("clock_starts_at", js(self.from)),
            ("deletable_ms", opt(self.after_exit_ms)),
            ("could_not_remove", arr(&self.errors.iter().map(|e| js(e)).collect::<Vec<_>>())),
            ("failed_attempts", self.failed_attempts.to_string()),
        ])
    }
}

/// Call repeatedly once the exit has happened; returns true when the directory is gone.
fn try_delete(profile: &Path, since: Instant, record: &mut Delete) -> bool {
    if record.after_exit_ms.is_some() {
        return true;
    }
    let mut failures = Vec::new();
    remove_tree(profile, profile, &mut failures);
    if failures.is_empty() {
        record.after_exit_ms = Some(ms(since));
        return true;
    }
    record.failed_attempts += 1;
    for f in failures {
        if !record.errors.contains(&f) {
            record.errors.push(f);
        }
    }
    false
}

// ---------------------------------------------------------------- teardown by closing pipes (check 3)

#[derive(Clone, Copy)]
enum Cut {
    Both,
    CommandOnly,
    AnswerOnly,
}

struct Teardown {
    scenario: String,
    procs_before: u32,
    main_exit_ms: Option<u128>,
    tree_gone_ms: Option<u128>,
    exit_code: Option<u32>,
    delete: Delete,
}

impl Teardown {
    fn json(&self) -> String {
        obj(&[
            ("scenario", js(&self.scenario)),
            ("processes_before", self.procs_before.to_string()),
            ("main_exit_ms", opt(self.main_exit_ms)),
            ("tree_gone_ms", opt(self.tree_gone_ms)),
            ("exit_code", opt(self.exit_code)),
        ])
    }
}

fn close_and_watch(browser: &mut Browser, cut: Cut, scenario: &str, limit: u128) -> Teardown {
    let procs_before = job_active(browser.job);
    let mut t = Teardown { scenario: scenario.into(), procs_before, main_exit_ms: None, tree_gone_ms: None, exit_code: None, delete: Delete { scenario: scenario.into(), from: "browser main process exit", after_exit_ms: None, errors: Vec::new(), failed_attempts: 0 } };
    browser.drop_child_ends();
    let start = Instant::now();
    if !matches!(cut, Cut::AnswerOnly) {
        close(&mut browser.to);
    }
    if !matches!(cut, Cut::CommandOnly) {
        close(&mut browser.from);
    }
    let mut exited = None;
    while ms(start) < limit {
        if exited.is_none() && browser.child.wait(0) {
            exited = Some(Instant::now());
            t.main_exit_ms = Some(ms(start));
            t.exit_code = browser.child.exit_code();
        }
        if t.tree_gone_ms.is_none() && job_active(browser.job) == 0 {
            t.tree_gone_ms = Some(ms(start));
        }
        if let Some(at) = exited {
            if try_delete(&browser.profile, at, &mut t.delete) && t.tree_gone_ms.is_some() {
                break;
            }
        }
        sleep_ms(2);
    }
    t
}

// ---------------------------------------------------------------- PNG

struct Image {
    width: usize,
    height: usize,
    channels: usize,
    pixels: Vec<u8>,
}

impl Image {
    fn at(&self, x: usize, y: usize) -> [u8; 3] {
        let i = (y * self.width + x) * self.channels;
        [self.pixels[i], self.pixels[i + 1], self.pixels[i + 2]]
    }

    fn decode(png: &[u8]) -> Result<Image, String> {
        if !png.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("not a PNG".into());
        }
        let (mut at, mut width, mut height, mut channels) = (8, 0, 0, 0);
        let mut data = Vec::new();
        while at + 8 <= png.len() {
            let size = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let body = png.get(at + 8..at + 8 + size).ok_or("truncated chunk")?;
            match &png[at + 4..at + 8] {
                b"IHDR" => {
                    width = u32::from_be_bytes(body[0..4].try_into().unwrap()) as usize;
                    height = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                    channels = match (body[8], body[9], body[12]) {
                        (8, 2, 0) => 3,
                        (8, 6, 0) => 4,
                        other => return Err(format!("unsupported PNG form {other:?}")),
                    };
                }
                b"IDAT" => data.extend_from_slice(body),
                _ => {}
            }
            at += size + 12;
        }
        let raw = inflate(data.get(2..).ok_or("no IDAT")?)?;
        let stride = width * channels;
        if raw.len() != (stride + 1) * height {
            return Err(format!("inflated {} bytes, expected {}", raw.len(), (stride + 1) * height));
        }
        let mut pixels = vec![0u8; stride * height];
        for y in 0..height {
            let filter = raw[y * (stride + 1)];
            for x in 0..stride {
                let value = raw[y * (stride + 1) + 1 + x];
                let a = if x >= channels { pixels[y * stride + x - channels] as i32 } else { 0 };
                let b = if y > 0 { pixels[(y - 1) * stride + x] as i32 } else { 0 };
                let c = if x >= channels && y > 0 { pixels[(y - 1) * stride + x - channels] as i32 } else { 0 };
                let predicted = match filter {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => (a + b) / 2,
                    4 => {
                        let p = a + b - c;
                        let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                        if pa <= pb && pa <= pc {
                            a
                        } else if pb <= pc {
                            b
                        } else {
                            c
                        }
                    }
                    f => return Err(format!("filter {f}")),
                };
                pixels[y * stride + x] = value.wrapping_add(predicted as u8);
            }
        }
        Ok(Image { width, height, channels, pixels })
    }
}

/// DEFLATE, after the zlib header. The shape is zlib's puff.c.
fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    struct Bits<'a> {
        data: &'a [u8],
        at: usize,
    }
    impl Bits<'_> {
        fn take(&mut self, n: u32) -> Result<usize, String> {
            let mut v = 0;
            for i in 0..n {
                let byte = *self.data.get(self.at / 8).ok_or("deflate ran out")?;
                v |= (((byte >> (self.at % 8)) & 1) as usize) << i;
                self.at += 1;
            }
            Ok(v)
        }
        fn symbol(&mut self, table: &(Vec<usize>, Vec<usize>)) -> Result<usize, String> {
            let (mut code, mut first, mut index) = (0, 0, 0);
            for len in 1..16 {
                code |= self.take(1)?;
                let count = table.0[len];
                if code < first + count {
                    return Ok(table.1[index + code - first]);
                }
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            Err("bad huffman code".into())
        }
    }
    fn table(lengths: &[usize]) -> (Vec<usize>, Vec<usize>) {
        let mut count = vec![0; 16];
        for &l in lengths {
            count[l] += 1;
        }
        count[0] = 0;
        let mut symbols = Vec::new();
        for len in 1..16 {
            symbols.extend((0..lengths.len()).filter(|&s| lengths[s] == len));
        }
        (count, symbols)
    }
    const LBASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEXTRA: [u32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DBASE: [usize; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DEXTRA: [u32; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let mut bits = Bits { data, at: 0 };
    let mut out = Vec::new();
    loop {
        let last = bits.take(1)?;
        let kind = bits.take(2)?;
        if kind == 0 {
            bits.at = (bits.at + 7) / 8 * 8;
            let len = bits.take(16)?;
            bits.take(16)?;
            for _ in 0..len {
                out.push(bits.take(8)? as u8);
            }
        } else {
            let (lit, dist) = if kind == 1 {
                let mut l = vec![8; 288];
                l[144..256].iter_mut().for_each(|v| *v = 9);
                l[256..280].iter_mut().for_each(|v| *v = 7);
                (table(&l), table(&[5; 30]))
            } else {
                let (nl, nd, nc) = (bits.take(5)? + 257, bits.take(5)? + 1, bits.take(4)? + 4);
                let mut code = [0; 19];
                for &i in ORDER.iter().take(nc) {
                    code[i] = bits.take(3)?;
                }
                let code = table(&code);
                let mut lengths = Vec::new();
                while lengths.len() < nl + nd {
                    let s = bits.symbol(&code)?;
                    let (value, times) = match s {
                        0..=15 => (s, 1),
                        16 => (*lengths.last().ok_or("repeat of nothing")?, 3 + bits.take(2)?),
                        17 => (0, 3 + bits.take(3)?),
                        _ => (0, 11 + bits.take(7)?),
                    };
                    lengths.extend(std::iter::repeat(value).take(times));
                }
                (table(&lengths[..nl]), table(&lengths[nl..]))
            };
            loop {
                let s = bits.symbol(&lit)?;
                if s < 256 {
                    out.push(s as u8);
                } else if s == 256 {
                    break;
                } else {
                    let len = LBASE[s - 257] + bits.take(LEXTRA[s - 257])?;
                    let d = bits.symbol(&dist)?;
                    let back = DBASE[d] + bits.take(DEXTRA[d])?;
                    let from = out.len().checked_sub(back).ok_or("distance too far")?;
                    for i in 0..len {
                        out.push(out[from + i]);
                    }
                }
            }
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn base64(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let (mut acc, mut n) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err("bad base64".into()),
        };
        acc = (acc << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    Ok(out)
}

fn near(a: [u8; 3], b: [u8; 3]) -> bool {
    a.iter().zip(b).all(|(x, y)| x.abs_diff(y) <= 2)
}

// ---------------------------------------------------------------- our own child modes

/// A copy of this program with its stdout on a pipe we read, inside `jobs`.
struct Helper {
    child: Child,
    out: H,
    buf: Vec<u8>,
}

impl Helper {
    fn start(args: &str, jobs: &[H], list: bool) -> Result<Helper, u32> {
        let me = std::env::current_exe().expect("current exe");
        let (out, mut write) = pipe();
        inherit(write);
        let std = [inheritable_file("NUL", false), write, inheritable_file("NUL", true)];
        let child = spawn(&format!("\"{}\" {args}", me.display()), std, &[], list, jobs, None);
        let [mut input, _, mut error] = std;
        close(&mut input);
        close(&mut error);
        close(&mut write);
        Ok(Helper { child: child?, out, buf: Vec::new() })
    }

    fn line(&mut self, limit: u64) -> Option<String> {
        read_message(self.out, &mut self.buf, b'\n', Instant::now() + Duration::from_millis(limit)).ok()
    }

    fn stop(mut self) {
        unsafe { TerminateProcess(self.child.process, 0) };
        self.child.wait(3000);
        close(&mut self.out);
        close(&mut self.child.process);
    }
}

/// `inspect <pid>`: read another process's image path, creation time and command line.
fn mode_inspect(pid: u32) {
    let process = unsafe { OpenProcess(QUERY_LIMITED, 0, pid) };
    if process == 0 {
        println!("open_error={}", last_error());
        return;
    }
    println!("exe={}", image_path(process).unwrap_or_else(|e| format!("error {e}")));
    println!("ctime={}", creation_time(process).map(|t| t.to_string()).unwrap_or_else(|e| format!("error {e}")));
    println!("cmdline={}", command_line(process).unwrap_or_else(|e| format!("error {e}")));
}

/// `sleeper <handle>`: a second child. It tries the handle VALUE it was told, then waits to be terminated.
fn mode_sleeper(handle: H) {
    let marker = b"LEAK-MARKER\0";
    let kind = unsafe { GetFileType(handle) };
    let mut written = 0u32;
    let ok = unsafe { WriteFile(handle, marker.as_ptr(), marker.len() as u32, &mut written, null_mut()) };
    let error = if ok == 0 { last_error() } else { 0 };
    println!("write ok={} error={error} filetype={kind}", ok != 0);
    use std::io::Write;
    std::io::stdout().flush().ok();
    std::thread::sleep(Duration::from_secs(30));
}

/// `helper <browser> <work> <kill_on_close> <pipe flags>`: the parent that will die abruptly (check 4).
fn mode_helper(exe: &str, work: &Path, kill_on_close: bool, flags: bool) {
    let job = new_job(kill_on_close);
    let name: &'static str = Box::leak(format!("helper-{}{}", u8::from(kill_on_close), u8::from(flags)).into_boxed_str());
    let mut cfg = config(name, Route::A);
    cfg.flags = flags;
    let mut browser = match Browser::launch(exe, work, cfg, &[job]) {
        Ok(b) => b,
        Err(e) => {
            println!("failed CreateProcessW {e}");
            return;
        }
    };
    browser.drop_child_ends();
    let answered = flags && browser.call("Browser.getVersion", "{}", None, 30_000).is_ok();
    if answered {
        // a page, so there is a renderer in the tree when the parent dies
        let _ = browser.page(PAGE);
    }
    let start = Instant::now();
    while job_active(browser.job) < 3 && ms(start) < 3000 {
        sleep_ms(20);
    }
    sleep_ms(500);
    println!("up pid={} procs={} answered={answered}", browser.child.pid, job_active(browser.job));
    use std::io::Write;
    std::io::stdout().flush().ok();
    std::thread::sleep(Duration::from_secs(40));
}

// ---------------------------------------------------------------- the run

struct Run {
    exe: String,
    browser_dir: String,
    work: PathBuf,
    /// Holds every process this run starts. KILL_ON_JOB_CLOSE: if the probe dies, they die.
    outer: H,
    answers: Vec<(u32, String)>,
    teardowns: Vec<Teardown>,
    deletes: Vec<Delete>,
    /// Per scenario: what each process of the live browser looked like (check 6) and what it listened on (check 9).
    trees: Vec<(&'static str, Vec<Seen>, Result<Vec<String>, u32>)>,
    /// The negative controls, run first: did a browser without the pipe flags answer on route A, on route B?
    control_answered: [Option<bool>; 2],
    /// Did that browser stay up when the pipes were closed on it (check 3), and refuse a delete while running (check 5)?
    control_survived_close: Option<bool>,
    control_delete_while_running: Option<String>,
    failed: bool,
    unmeasured: bool,
}

impl Run {
    /// `favourable` is the answer that lets the port go ahead.
    fn answer(&mut self, check: u32, question: &str, answer: &str, favourable: &str, evidence: &[(&str, String)]) {
        if answer == "not measured" {
            self.unmeasured = true;
        } else if answer != favourable {
            self.failed = true;
        }
        let line = obj(&[("check", check.to_string()), ("question", js(question)), ("answer", js(answer)), ("evidence", obj(evidence))]);
        self.answers.push((check, line));
    }

    fn launch(&self, config: Config) -> Result<Browser, u32> {
        Browser::launch(&self.exe, &self.work, config, &[self.outer])
    }

    fn finish(&mut self, mut browser: Browser) {
        browser.kill();
        browser.close_all();
        close(&mut browser.child.process);
        close(&mut browser.job);
    }

    /// Checks 1, 2 (and 6, 7, 9 while the browser is alive), then check 3 by closing the pipes.
    fn route(&mut self, check: u32, config: Config, question: &str) {
        let label = config.name;
        let mut browser = match self.launch(config) {
            Ok(b) => b,
            Err(e) => {
                self.answer(check, question, "no", "yes", &[("create_process_error", e.to_string())]);
                return;
            }
        };
        browser.drop_child_ends();
        let started = Instant::now();
        let mut evidence: Vec<(&str, String)> = Vec::new();
        let outcome = (|| -> Result<bool, String> {
            let version = browser.call("Browser.getVersion", "{}", None, 30_000)?;
            evidence.push(("get_version_ms", ms(started).to_string()));
            evidence.push(("product", js(&field(&version, "product").unwrap_or_default())));
            let blank = browser.page("about:blank")?;
            let white = browser.screenshot(&blank, &self.work.join(format!("blank-{label}.png")))?;
            evidence.push(("negative_control_blank_page_pixel", format!("{:?}", white.at(400, 300))));
            evidence.push(("negative_control_blank_page_matches", near(white.at(400, 300), GROUND).to_string()));
            let session = browser.page(PAGE)?;
            let wait = Instant::now();
            while browser.evaluate(&session, "document.readyState+':'+document.title")? != "complete:iris-probe" && ms(wait) < 10_000 {
                sleep_ms(20);
            }
            let value = browser.evaluate(&session, "document.title+'|'+(6*7)+'|'+innerWidth+'x'+innerHeight")?;
            let image = browser.screenshot(&session, &self.work.join(format!("shot-{label}.png")))?;
            let (ground, square) = (image.at(400, 300), image.at(50, 50));
            evidence.push(("evaluate", js(&value)));
            evidence.push(("png_size", js(&format!("{}x{}", image.width, image.height))));
            evidence.push(("pixel_400_300", format!("{ground:?}")));
            evidence.push(("pixel_50_50", format!("{square:?}")));
            Ok(value.starts_with("iris-probe|42|") && near(ground, GROUND) && near(square, SQUARE) && !near(white.at(400, 300), GROUND))
        })();
        let worked = match outcome {
            Ok(worked) => worked,
            Err(e) => {
                evidence.push(("error", js(&e)));
                false
            }
        };
        evidence.push(("command_line", js(&browser.command.replace(&self.work.display().to_string(), "<work>"))));
        evidence.push(("stderr", arr(&browser.log_lines().iter().map(|l| js(l)).collect::<Vec<_>>())));
        let control = self.control_answered[(check - 1) as usize];
        evidence.push(("negative_control_without_pipe_flags_got_an_answer", opt(control)));
        let answer = if worked { expect(control, false) } else { Verdict::No };
        self.answer(check, question, answer.word(), "yes", &evidence);

        let pids = browser.pids();
        self.sandbox_and_ports(label, &pids);
        if config.route == Route::A {
            self.inspect(&browser);
        }

        // check 3: alive while the pipes are open (control), then close them
        sleep_ms(1000);
        detail("alive_with_pipes_open", &[("scenario", js(label)), ("main_exited", browser.child.wait(0).to_string()), ("processes", job_active(browser.job).to_string())]);
        let t = close_and_watch(&mut browser, Cut::Both, &format!("{label}: parent closes both ends"), 15_000);
        detail("teardown", &[("result", t.json()), ("delete", t.delete.json())]);
        self.teardowns.push(t);
        self.finish(browser);
    }

    fn sandbox_and_ports(&mut self, label: &'static str, pids: &[u32]) {
        let seen: Vec<Seen> = pids.iter().map(|&p| describe(p)).collect();
        detail("processes", &[("scenario", js(label)), ("list", arr(&seen.iter().map(Seen::json).collect::<Vec<_>>()))]);
        let found = listeners(pids);
        match &found {
            Ok(found) => detail("listening_tcp", &[("scenario", js(label)), ("pids", pids.len().to_string()), ("found", arr(&found.iter().map(|f| js(f)).collect::<Vec<_>>()))]),
            Err(e) => detail("listening_tcp", &[("scenario", js(label)), ("table_error", e.to_string())]),
        }
        self.trees.push((label, seen, found));
    }

    /// Checks 6 and 9, from the two routes' live process trees.
    fn sandbox_and_port_answers(&mut self, own_listener_seen: bool) {
        let renderers = |label: &str| -> Vec<&Seen> { self.trees.iter().filter(|t| t.0 == label).flat_map(|t| t.1.iter()).filter(|p| p.kind == "renderer").collect() };
        let confined = |p: &&Seen| p.integrity.is_some_and(|i| i < 0x2000) && p.restricted == Some(true);
        let readable = |p: &&Seen| p.integrity.is_some() && p.restricted.is_some() && p.no_sandbox.is_some();
        let (a, b, off) = (renderers("route-A"), renderers("route-B"), renderers("control-no-sandbox"));
        let flagged = self.trees.iter().filter(|t| t.0.starts_with("route-")).flat_map(|t| t.1.iter()).any(|p| p.no_sandbox == Some(true));
        let answer = if a.is_empty() || b.is_empty() || off.is_empty() || !a.iter().chain(&b).chain(&off).all(readable) {
            "not measured"
        } else if !flagged && a.iter().chain(&b).all(confined) && !off.iter().any(confined) {
            "yes"
        } else {
            "no"
        };
        let show = |list: &[&Seen]| arr(&list.iter().map(|p| p.json()).collect::<Vec<_>>());
        let evidence = [("renderers_route_A", show(&a)), ("renderers_route_B", show(&b)), ("negative_control_renderers_with_no_sandbox_flag", show(&off)), ("any_sandboxed_run_process_had_no_sandbox_flag", flagged.to_string())];
        self.answer(6, "Does it run with Chrome's sandbox on (no --no-sandbox), renderers confined?", answer, "yes", &evidence);

        let routes: Vec<_> = self.trees.iter().filter(|t| t.0.starts_with("route-")).collect();
        let found: Vec<String> = routes.iter().filter_map(|t| t.2.as_ref().ok()).flatten().cloned().collect();
        let answer = if routes.len() < 2 || routes.iter().any(|t| t.2.is_err() || t.1.is_empty()) || !own_listener_seen {
            "not measured"
        } else if found.is_empty() {
            "no"
        } else {
            "yes"
        };
        let counts = arr(&routes.iter().map(|t| obj(&[("scenario", js(t.0)), ("processes_checked", t.1.len().to_string())])).collect::<Vec<_>>());
        let evidence = [("api", js("GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER), IPv4 and IPv6, filtered by the job's pids")), ("trees", counts), ("listening", arr(&found.iter().map(|f| js(f)).collect::<Vec<_>>())), ("positive_control_own_loopback_listener_seen", own_listener_seen.to_string())];
        self.answer(9, "Does Chrome open any listening TCP port in either route?", answer, "no", &evidence);
    }

    /// Check 7: a second process of ours reads the browser.
    fn inspect(&mut self, browser: &Browser) {
        let question = "Can another process of the same user read the child's exe path, creation time and command line?";
        let read = |pid: u32| -> Vec<String> {
            match Helper::start(&format!("inspect {pid}"), &[self.outer], true) {
                Ok(mut h) => {
                    let lines = std::iter::from_fn(|| h.line(5000)).collect();
                    h.stop();
                    lines
                }
                Err(e) => vec![format!("start_error={e}")],
            }
        };
        let lines = read(browser.child.pid);
        let get = |key: &str| lines.iter().find_map(|l| l.strip_prefix(key)).unwrap_or("").to_string();
        let (exe, ctime, cmdline) = (get("exe="), get("ctime="), get("cmdline="));
        let same_exe = exe.eq_ignore_ascii_case(&self.exe);
        let same_time = creation_time(browser.child.process).map(|t| t.to_string() == ctime).unwrap_or(false);
        let same_line = cmdline == browser.command;
        // control: a pid that cannot exist
        let bogus = read(0xFFFF_FFF0);
        let control_failed = bogus.iter().any(|l| l.starts_with("open_error="));
        let all = same_exe && same_time && same_line && control_failed;
        self.answer(7, question, if all { "yes" } else { "no" }, "yes", &[
            ("exe_api", js("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageNameW")),
            ("exe_equals_launched", same_exe.to_string()),
            ("creation_time_api", js("GetProcessTimes")),
            ("creation_time_filetime", js(&ctime)),
            ("creation_time_equals_parents_reading", same_time.to_string()),
            ("command_line_api", js("NtQueryInformationProcess(ProcessCommandLineInformation=60), not a documented contract")),
            ("command_line_equals_what_was_passed", same_line.to_string()),
            ("command_line_read", js(&cmdline.replace(&self.work.display().to_string(), "<work>"))),
            ("negative_control_bogus_pid", js(&bogus.join(" "))),
        ]);
    }

    /// The controls for 1 and 2: these must NOT answer.
    fn control(&mut self, config: Config) {
        let mut browser = match self.launch(config) {
            Ok(b) => b,
            Err(e) => {
                self.unmeasured = true;
                detail("negative_control", &[("scenario", js(config.name)), ("create_process_error", e.to_string())]);
                return;
            }
        };
        browser.drop_child_ends();
        let answer = browser.call("Browser.getVersion", "{}", None, 5000);
        if answer.is_ok() {
            self.failed = true;
        }
        // an ended pipe can be seen a moment before the process object is signalled
        let exited = browser.child.wait(if config.route == Route::FlagOnly { 2000 } else { 0 });
        if config.name.starts_with("control-no-flags") {
            let measured = control_answer(&answer, exited);
            self.unmeasured |= measured.is_none();
            self.control_answered[usize::from(config.route == Route::B)] = measured;
        } else {
            // the stated result: Chrome says the descriptors are not open and exits 1
            let as_stated = browser.child.exit_code() == Some(1) && browser.log_lines().iter().any(|l| l.contains("file descriptors are not open"));
            self.unmeasured |= !as_stated;
        }
        detail("negative_control", &[
            ("scenario", js(config.name)),
            ("got_an_answer", answer.is_ok().to_string()),
            ("result", js(&answer.unwrap_or_else(|e| e))),
            ("browser_exited", exited.to_string()),
            ("exit_code", opt(browser.child.exit_code())),
            ("stderr", arr(&browser.log_lines().iter().map(|l| js(l)).collect::<Vec<_>>())),
        ]);
        if config.name == "control-no-flags-A" && !exited {
            // control for 5: deleting a live profile must fail
            let mut failures = Vec::new();
            remove_tree(&browser.profile, &browser.profile, &mut failures);
            let text = arr(&failures.iter().map(|f| js(f)).collect::<Vec<_>>());
            detail("negative_control_delete_while_running", &[("could_not_remove", text.clone())]);
            if failures.is_empty() {
                self.failed = true;
            } else {
                self.control_delete_while_running = Some(text);
            }
            // control for 3: without the pipe flags, closing the pipes must not stop the browser
            std::fs::create_dir_all(&browser.profile).ok();
            let t = close_and_watch(&mut browser, Cut::Both, "control: no pipe flags, pipes closed", 3000);
            detail("negative_control_pipe_close", &[("result", t.json())]);
            self.control_survived_close = Some(t.main_exit_ms.is_none() && t.procs_before > 0);
            if t.main_exit_ms.is_some() {
                self.failed = true;
            }
        }
        self.finish(browser);
    }

    /// Check 3, one end at a time. `Some(exited)` only when a browser that had answered was watched.
    fn one_end(&mut self, name: &'static str, cut: Cut, scenario: &str) -> Option<bool> {
        let mut browser = match self.launch(config(name, Route::A)) {
            Ok(b) => b,
            Err(e) => {
                detail("one_end", &[("scenario", js(scenario)), ("result", js(&format!("not measured: launch error {e}")))]);
                return None;
            }
        };
        browser.drop_child_ends();
        let exited = if let Err(e) = browser.call("Browser.getVersion", "{}", None, 30_000) {
            detail("one_end", &[("scenario", js(scenario)), ("result", js(&format!("not measured: {e}")))]);
            None
        } else {
            let t = close_and_watch(&mut browser, cut, scenario, 5000);
            detail("one_end", &[("result", t.json())]);
            (t.procs_before > 0).then_some(t.main_exit_ms.is_some())
        };
        self.finish(browser);
        exited
    }

    /// Check 6 control: the same observation with the sandbox off.
    fn unsandboxed(&mut self) {
        let mut cfg = config("control-no-sandbox", Route::A);
        cfg.sandbox = false;
        let Ok(mut browser) = self.launch(cfg) else {
            return;
        };
        browser.drop_child_ends();
        let page = browser.page(PAGE);
        sleep_ms(300);
        let pids = browser.pids();
        detail("no_sandbox_control_page", &[("opened", page.is_ok().to_string())]);
        self.sandbox_and_ports("control-no-sandbox", &pids);
        self.finish(browser);
    }

    /// Check 4: a helper is the browser's parent and is terminated with no chance to clean up.
    fn abrupt(&mut self, kill_on_close: bool, flags: bool) -> Option<(u32, u32, Option<u128>)> {
        let scenario = format!("parent killed, job kill-on-close={kill_on_close}, pipe flags={flags}");
        // our own job around the helper and everything it starts: how the survivors of the control are removed
        let mut mine = new_job(false);
        let args = format!("helper \"{}\" \"{}\" {} {}", self.exe, self.work.display(), u8::from(kill_on_close), u8::from(flags));
        let mut helper = Helper::start(&args, &[self.outer, mine], true).ok()?;
        let up = helper.line(45_000).unwrap_or_default();
        // with the pipe flags, a browser that never answered would not be the thing this run claims to kill
        if !up.starts_with("up ") || (flags && !up.ends_with("answered=true")) {
            detail("abrupt", &[("scenario", js(&scenario)), ("helper_said", js(&up))]);
            unsafe { TerminateJobObject(mine, 9) };
            return None;
        }
        let before = running_under(&self.browser_dir).len() as u32;
        let job_before = job_active(mine);
        let profile = self.work.join(format!("profile-helper-{}{}", u8::from(kill_on_close), u8::from(flags)));
        // where the tree is expected to die, delete from the instant of the kill, so the errors on the way are seen
        let expected_to_die = kill_on_close || flags;
        let from = if expected_to_die { "TerminateProcess of the parent" } else { "after the survivors were removed" };
        let mut record = Delete { scenario: scenario.clone(), from, after_exit_ms: None, errors: Vec::new(), failed_attempts: 0 };
        let start = Instant::now();
        unsafe { TerminateProcess(helper.child.process, 1) };
        let mut gone = None;
        while ms(start) < 4000 {
            if gone.is_none() && job_active(mine) == 0 && running_under(&self.browser_dir).is_empty() {
                gone = Some(ms(start));
            }
            let deleted = !expected_to_die || try_delete(&profile, start, &mut record);
            if gone.is_some() && deleted {
                break;
            }
            sleep_ms(2);
        }
        let survivors = running_under(&self.browser_dir).len() as u32;
        detail("abrupt", &[
            ("scenario", js(&scenario)),
            ("helper_said", js(&up)),
            ("browser_processes_before", before.to_string()),
            ("job_processes_before_including_parent_and_conhost", job_before.to_string()),
            ("browser_survivors", survivors.to_string()),
            ("job_survivors", job_active(mine).to_string()),
            ("all_gone_ms", opt(gone)),
        ]);
        unsafe { TerminateJobObject(mine, 9) };
        let cleanup = Instant::now();
        while (job_active(mine) > 0 || !running_under(&self.browser_dir).is_empty()) && ms(cleanup) < 8000 {
            sleep_ms(10);
        }
        let exit = if expected_to_die { start } else { Instant::now() };
        while !try_delete(&profile, exit, &mut record) && ms(exit) < 10_000 {
            sleep_ms(5);
        }
        detail("abrupt_delete", &[("delete", record.json()), ("directory_exists_at_end", profile.exists().to_string())]);
        self.deletes.push(record);
        helper.child.wait(1000);
        close(&mut helper.out);
        close(&mut helper.child.process);
        close(&mut mine);
        Some((before, survivors, gone))
    }

    /// Check 8 with a live browser. A second child is started while the pipe ends are still open and inheritable
    /// here. `listed` says whether that second child has a handle list. None when the experiment could not be set up.
    fn second_child(&mut self, name: &'static str, listed: bool) -> Option<Second> {
        let mut browser = self.launch(config(name, Route::A)).ok()?;
        let value = browser.chrome_write;
        let mut other = OtherChild::start(self.outer, value, listed, true)?;
        let said = other.line(5000);
        browser.drop_child_ends();
        // did the second child's bytes come out of the browser's answer pipe?
        let marker = read_message(browser.from, &mut browser.buf, 0, Instant::now() + Duration::from_millis(1500)).map(|m| m == "LEAK-MARKER").unwrap_or(false);
        // now the browser dies: does the parent see end of file?
        let killed = browser.kill();
        let eof = |b: &mut Browser, limit: u64| {
            let deadline = Instant::now() + Duration::from_millis(limit);
            loop {
                match read_some(b.from, &mut b.buf, deadline) {
                    Ok(()) => b.buf.clear(),
                    Err(Stop::Eof(code)) => return Some(code),
                    Err(Stop::Timeout) => return None,
                }
            }
        };
        let start = Instant::now();
        let first = eof(&mut browser, 3000);
        let waited = first.map(|_| ms(start));
        let alive = other.alive();
        other.stop();
        let after = eof(&mut browser, 3000);
        detail("second_child", &[
            ("scenario", js(name)),
            ("second_child_has_handle_list", listed.to_string()),
            ("second_child_said", js(&said)),
            ("second_child_alive_after_the_eof_wait", alive.to_string()),
            ("parent_read_the_second_childs_marker", marker.to_string()),
            ("browser_killed", killed.to_string()),
            ("eof_while_second_child_alive", first.map_or("null".into(), |c| js(&format!("yes, error {c}")))),
            ("eof_after_second_child_gone", after.map_or("null".into(), |c| js(&format!("yes, error {c}")))),
        ]);
        self.finish(browser);
        Some(Second { said, alive, marker, killed, eof: first.is_some(), eof_ms: waited })
    }

    /// Check 8, the other direction: the parent closes its ends while a second child is alive. Does the browser exit?
    /// Some((exited while the child was alive, exited by the end)), None when that could not be measured.
    fn second_child_and_exit(&mut self, name: &'static str, listed: bool, parent_ends_inheritable: bool) -> Option<(bool, bool)> {
        let mut cfg = config(name, Route::A);
        cfg.parent_ends_inheritable = parent_ends_inheritable;
        let mut browser = self.launch(cfg).ok()?;
        let mut other = OtherChild::start(self.outer, 0, listed, false)?;
        browser.drop_child_ends();
        browser.call("Browser.getVersion", "{}", None, 30_000).ok()?;
        let t = close_and_watch(&mut browser, Cut::Both, name, 4000);
        let exited = t.main_exit_ms.is_some();
        let alive = other.alive();
        other.stop();
        let after = Instant::now();
        let then = browser.child.wait(4000);
        detail("second_child_exit", &[
            ("scenario", js(name)),
            ("second_child_has_handle_list", listed.to_string()),
            ("parent_ends_inheritable", parent_ends_inheritable.to_string()),
            ("second_child_alive_after_the_watch", alive.to_string()),
            ("browser_exited_while_second_child_alive", exited.to_string()),
            ("main_exit_ms", opt(t.main_exit_ms)),
            ("browser_exited_after_second_child_gone", then.to_string()),
            ("ms_after_second_child_gone", if exited { "null".into() } else { ms(after).to_string() }),
        ]);
        self.finish(browser);
        (alive && t.procs_before > 0).then_some((exited, then))
    }

    /// Check 10: one answer and one command, each far larger than the 64 KB pipe buffer, on route A.
    fn large_messages(&mut self) {
        const N: usize = 1 << 20;
        let question = "Route A: does a message of about 1 MB cross the 64 KB pipes intact, in each direction?";
        let want = pattern(N);
        let sum = fnv(&want);
        let mut evidence: Vec<(&str, String)> = vec![("pipe_buffer_bytes", (1 << 16).to_string()), ("payload_bytes", N.to_string()), ("payload_fnv1a", sum.to_string())];
        let mut answer_direction = Verdict::Unmeasured;
        let mut command_direction = Verdict::Unmeasured;
        match self.launch(config("large", Route::A)) {
            Err(e) => evidence.push(("launch_error", e.to_string())),
            Ok(mut browser) => {
                browser.drop_child_ends();
                match browser.page("about:blank") {
                    Err(e) => evidence.push(("setup_error", js(&e))),
                    Ok(session) => {
                        // browser to parent: the page builds the same text
                        let build = format!("(()=>{{let a='{ALPHABET}',o=[];for(let i=0;i<{N};i++)o.push(a[(i*31+(i>>10))%36]);return o.join('')}})()");
                        let params = format!("{{\"expression\":{},\"returnByValue\":true}}", js(&build));
                        let start = Instant::now();
                        answer_direction = match browser.call("Runtime.evaluate", &params, Some(&session), 20_000) {
                            Ok(m) => {
                                let got = field(&m, "value").unwrap_or_default();
                                evidence.push(("answer_message_bytes", m.len().to_string()));
                                evidence.push(("answer_ms", ms(start).to_string()));
                                evidence.push(("answer_value_bytes", got.len().to_string()));
                                evidence.push(("answer_value_fnv1a", fnv(&got).to_string()));
                                evidence.push(("answer_value_equals_expected", (got == want).to_string()));
                                expect(Some(got == want && fnv(&got) == sum), true)
                            }
                            Err(e) => {
                                evidence.push(("answer_error", js(&e.chars().take(300).collect::<String>())));
                                Verdict::No
                            }
                        };
                        // parent to browser: the text travels inside the command, the page sums what it received
                        let check = format!("(s=>{{let h=2166136261;for(let i=0;i<s.length;i++)h=Math.imul(h^s.charCodeAt(i),16777619)>>>0;return s.length+':'+h}})('{want}')");
                        let params = format!("{{\"expression\":{},\"returnByValue\":true}}", js(&check));
                        let start = Instant::now();
                        command_direction = match browser.call("Runtime.evaluate", &params, Some(&session), 20_000) {
                            Ok(m) => {
                                let got = field(&m, "value").unwrap_or_default();
                                evidence.push(("command_message_bytes", browser.command_bytes.to_string()));
                                evidence.push(("command_write_ms", browser.write_ms.to_string()));
                                evidence.push(("command_round_trip_ms", ms(start).to_string()));
                                evidence.push(("page_read_length_and_fnv1a", js(&got)));
                                expect(Some(got == format!("{N}:{sum}")), true)
                            }
                            Err(e) => {
                                evidence.push(("command_error", js(&e.chars().take(300).collect::<String>())));
                                Verdict::No
                            }
                        };
                    }
                }
                self.finish(browser);
            }
        }
        // control for the write deadline: a browser without the pipe flags never reads, so the same size must stall
        let mut cfg = config("large-control-not-read", Route::A);
        cfg.flags = false;
        let mut stalled = Verdict::Unmeasured;
        if let Ok(mut browser) = self.launch(cfg) {
            browser.drop_child_ends();
            sleep_ms(500);
            if !browser.child.wait(0) {
                let mut message = want.clone().into_bytes();
                message.push(0);
                let result = browser.send(message, 3000);
                if matches!(&result, Err(e) if e.starts_with("write stalled") && e.ends_with("true")) {
                    stalled = Verdict::Yes;
                }
                evidence.push(("negative_control_write_to_a_browser_that_does_not_read", js(&result.err().unwrap_or_else(|| "the write finished".into()))));
                evidence.push(("negative_control_write_waited_ms", browser.write_ms.to_string()));
            }
            self.finish(browser);
        }
        let verdict = combine(&[answer_direction, command_direction, stalled]);
        self.answer(10, question, verdict.word(), "yes", &evidence);
    }
}

/// The second child of check 8: ours with a handle list, or a plain `std::process::Command`, the way any other code in a
/// Rust program starts one.
enum OtherChild {
    Listed(Helper),
    Unlisted(std::process::Child),
}

impl OtherChild {
    /// None when it could not be started or could not be put in the run's job (it is ended first).
    fn start(job: H, handle: H, listed: bool, speaks: bool) -> Option<OtherChild> {
        if listed {
            return Helper::start(&format!("sleeper {handle}"), &[job], true).ok().map(OtherChild::Listed);
        }
        let out = if speaks { Stdio::piped() } else { Stdio::null() };
        let mut child = Command::new(std::env::current_exe().ok()?).arg("sleeper").arg(handle.to_string()).stdin(Stdio::null()).stdout(out).stderr(Stdio::null()).spawn().ok()?;
        if unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as H) } == 0 {
            detail("second_child", &[("assign_to_job_error", last_error().to_string())]);
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        Some(OtherChild::Unlisted(child))
    }

    /// Its first line, or empty.
    fn line(&mut self, limit: u64) -> String {
        match self {
            OtherChild::Listed(h) => h.line(limit).unwrap_or_default(),
            OtherChild::Unlisted(c) => c.stdout.as_ref().and_then(|out| read_message(out.as_raw_handle() as H, &mut Vec::new(), b'\n', Instant::now() + Duration::from_millis(limit)).ok()).unwrap_or_default(),
        }
    }

    fn alive(&mut self) -> bool {
        match self {
            OtherChild::Listed(h) => !h.child.wait(0),
            OtherChild::Unlisted(c) => matches!(c.try_wait(), Ok(None)),
        }
    }

    fn stop(self) {
        match self {
            OtherChild::Listed(h) => h.stop(),
            OtherChild::Unlisted(mut c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

fn mode_run(exe: &str, work: &Path) -> i32 {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(200));
        println!("{{\"detail\":\"watchdog\",\"result\":\"the probe overran 200 s and stopped itself\"}}");
        std::process::exit(3);
    });
    let started = Instant::now();
    let browser_dir = Path::new(exe).parent().expect("browser dir").display().to_string() + "\\";
    let mut run = Run { exe: exe.into(), browser_dir, work: work.into(), outer: new_job(true), answers: Vec::new(), teardowns: Vec::new(), deletes: Vec::new(), trees: Vec::new(), control_answered: [None, None], control_survived_close: None, control_delete_while_running: None, failed: false, unmeasured: false };
    let mut token = 0;
    let elevated = (unsafe { OpenProcessToken(GetCurrentProcess(), 8, &mut token) } != 0).then(|| token_u32(token, 20)).flatten();
    let already = running_under(&run.browser_dir).len();
    detail("start", &[("elevated_token", opt(elevated.map(|v| v != 0))), ("browser_processes_already_running", already.to_string())]);

    // positive control for check 9: the table lookup does see a listener (loopback, so no firewall prompt)
    let socket = std::net::TcpListener::bind("127.0.0.1:0");
    let seen_own = socket.as_ref().ok().and_then(|_| listeners(&[std::process::id()]).ok()).unwrap_or_default();
    detail("positive_control_listener", &[("found", arr(&seen_own.iter().map(|f| js(f)).collect::<Vec<_>>()))]);
    drop(socket);

    let mut a = config("control-no-flags-A", Route::A);
    a.flags = false;
    run.control(a);
    let mut b = config("control-no-flags-B", Route::B);
    b.flags = false;
    run.control(b);
    run.control(config("control-flag-without-handles-named", Route::FlagOnly));

    run.route(1, config("route-A", Route::A), "Route A: --remote-debugging-io-pipes with a handle list: getVersion, page, evaluate, screenshot?");
    run.route(2, config("route-B", Route::B), "Route B: C runtime descriptors 3 and 4 through lpReserved2: getVersion, page, evaluate, screenshot?");

    run.large_messages();

    let command_cut = run.one_end("cut-command", Cut::CommandOnly, "parent closes only the command pipe (its write end)");
    let answer_cut = run.one_end("cut-answer", Cut::AnswerOnly, "parent closes only the answer pipe (its read end)");
    run.unsandboxed();

    let job_and_pipe = run.abrupt(true, true);
    let job_alone = run.abrupt(true, false);
    let neither = run.abrupt(false, false);
    let pipe_alone = run.abrupt(false, true);

    // check 8
    let leak = run.second_child("leak-unlisted", false);
    let held = run.second_child("leak-listed", true);
    let child_ends = run.second_child_and_exit("exit-unlisted-child-ends", false, false);
    let bad_unlisted = run.second_child_and_exit("exit-unlisted-parent-ends-inheritable", false, true);
    let bad_listed = run.second_child_and_exit("exit-listed-parent-ends-inheritable", true, true);

    // ---- answers built from several scenarios
    let q3 = "When the parent closes its pipe ends, do the browser and its whole tree exit?";
    let routes: Vec<&Teardown> = run.teardowns.iter().collect();
    let all_gone = routes.len() == 2 && routes.iter().all(|t| t.tree_gone_ms.is_some() && t.procs_before > 0);
    let results = arr(&routes.iter().map(|t| t.json()).collect::<Vec<_>>());
    let survived = run.control_survived_close;
    let both = if routes.len() < 2 || survived != Some(true) { Verdict::Unmeasured } else { expect(Some(all_gone), true) };
    let answer = combine(&[both, expect(command_cut, true), expect(answer_cut, false)]);
    run.answer(3, q3, answer.word(), "yes", &[("scenarios", results), ("negative_control_browser_without_pipe_flags_stayed_up_after_close", opt(survived)), ("only_the_command_pipe_closed_browser_exited", opt(command_cut)), ("only_the_answer_pipe_closed_browser_exited", opt(answer_cut))]);

    let q4 = "Does a KILL_ON_JOB_CLOSE job leave no browser process when the parent dies abruptly?";
    let show = |r: &Option<(u32, u32, Option<u128>)>| r.map_or("null".to_string(), |(before, left, gone)| obj(&[("before", before.to_string()), ("survivors", left.to_string()), ("all_gone_ms", opt(gone))]));
    let jobs = match (&job_and_pipe, &job_alone, &neither) {
        (Some(x), Some(y), Some(z)) if x.0 > 0 && y.0 > 0 && z.0 > 0 => {
            if x.1 != 0 || y.1 != 0 {
                Verdict::No
            } else if z.1 > 0 {
                Verdict::Yes
            } else {
                Verdict::Unmeasured
            }
        }
        _ => Verdict::Unmeasured,
    };
    let alone = expect(pipe_alone.and_then(|(before, left, _)| (before > 0).then_some(left == 0)), true);
    let answer = combine(&[jobs, alone]).word();
    run.answer(4, q4, answer, "yes", &[("job_and_pipe", show(&job_and_pipe)), ("job_alone", show(&job_alone)), ("negative_control_no_job_kill_no_pipe", show(&neither)), ("pipe_eof_alone", show(&pipe_alone))]);

    let q5 = "Can the profile directory be deleted after exit?";
    let records: Vec<String> = run.teardowns.iter().map(|t| t.delete.json()).chain(run.deletes.iter().map(Delete::json)).collect();
    let all: Vec<&Delete> = run.teardowns.iter().map(|t| &t.delete).chain(run.deletes.iter()).collect();
    // two clean exits and four parent kills
    let answer = if all.len() != 6 || run.control_delete_while_running.is_none() { "not measured" } else if all.iter().all(|d| d.after_exit_ms.is_some()) { "yes" } else { "no" };
    let control = run.control_delete_while_running.clone().unwrap_or_else(|| "null".into());
    run.answer(5, q5, answer, "yes", &[("runs", arr(&records)), ("negative_control_delete_while_running", control)]);

    let q8 = "Does a second child started without a handle list inherit a pipe end, and does a list on it prevent that?";
    let answer = combine(&[judge_unlisted(leak.as_ref()), judge_listed(held.as_ref()), expect_exit(child_ends, true), expect_exit(bad_unlisted, false), expect_exit(bad_listed, true)]);
    let pair = |r: &Option<Second>| r.as_ref().map_or("null".to_string(), |s| obj(&[("second_child_said", js(&s.said)), ("second_child_wrote_into_the_pipe", s.marker.to_string()), ("parent_saw_eof_when_browser_died", s.eof.to_string()), ("eof_ms", opt(s.eof_ms))]));
    let exited = |r: Option<(bool, bool)>| opt(r.map(|r| r.0));
    run.answer(8, q8, answer.word(), "yes", &[
        ("unlisted_second_child", pair(&leak)),
        ("negative_control_listed_second_child", pair(&held)),
        ("browser_exits_on_close_despite_unlisted_child_holding_its_ends", exited(child_ends)),
        ("browser_exits_on_close_if_parent_ends_were_inheritable_unlisted_child", exited(bad_unlisted)),
        ("browser_exits_on_close_if_parent_ends_were_inheritable_listed_child", exited(bad_listed)),
    ]);

    run.sandbox_and_port_answers(!seen_own.is_empty());
    let left = running_under(&run.browser_dir);
    detail("end", &[("browser_processes_left", left.len().to_string()), ("ms", ms(started).to_string())]);
    if !left.is_empty() {
        run.failed = true;
    }
    run.answers.sort_by_key(|a| a.0);
    for (_, line) in &run.answers {
        println!("{line}");
    }
    exit_status(run.failed, run.unmeasured)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") if args.len() == 3 => mode_run(&args[1], Path::new(&args[2])),
        Some("inspect") => {
            mode_inspect(args[1].parse().unwrap_or(0));
            0
        }
        Some("sleeper") => {
            mode_sleeper(args[1].parse().unwrap_or(0));
            0
        }
        Some("helper") if args.len() == 5 => {
            mode_helper(&args[1], Path::new(&args[2]), args[3] == "1", args[4] == "1");
            0
        }
        _ => {
            eprintln!("usage: probe.exe run <chrome-headless-shell.exe> <work dir>");
            64
        }
    };
    if args.first().map(String::as_str) == Some("run") {
        println!("{{\"exit_code\":{code}}}");
    }
    std::process::exit(code);
}

// ---------------------------------------------------------------- tests of the judging

#[cfg(test)]
mod tests {
    use super::*;
    use Verdict::{No, Unmeasured, Yes};

    fn second(said: &str, alive: bool, marker: bool, eof: bool) -> Second {
        Second { said: said.into(), alive, marker, killed: true, eof, eof_ms: None }
    }

    const WROTE: &str = "write ok=true error=0 filetype=3";
    const REFUSED: &str = "write ok=false error=6 filetype=0";

    #[test]
    fn a_listed_sleeper_that_never_wrote_or_died_is_not_a_yes() {
        assert_eq!(judge_listed(Some(&second(REFUSED, true, false, true))), Yes);
        assert_eq!(judge_listed(Some(&second("", true, false, true))), Unmeasured);
        assert_eq!(judge_listed(Some(&second(REFUSED, false, false, true))), Unmeasured);
        assert_eq!(judge_listed(Some(&second(WROTE, true, false, true))), Unmeasured);
        assert_eq!(judge_listed(Some(&second(WROTE, true, true, true))), No);
        assert_eq!(judge_listed(Some(&second(REFUSED, true, false, false))), No);
        assert_eq!(judge_listed(None), Unmeasured);
    }

    #[test]
    fn an_unlisted_sleeper_must_write_arrive_and_stay() {
        assert_eq!(judge_unlisted(Some(&second(WROTE, true, true, false))), Yes);
        assert_eq!(judge_unlisted(Some(&second("", true, false, false))), Unmeasured);
        assert_eq!(judge_unlisted(Some(&second(WROTE, false, true, false))), Unmeasured);
        assert_eq!(judge_unlisted(Some(&second(REFUSED, true, false, false))), No);
        assert_eq!(judge_unlisted(Some(&second(WROTE, true, true, true))), No);
        assert_eq!(judge_unlisted(None), Unmeasured);
    }

    #[test]
    fn a_null_or_contradicting_experiment_is_not_a_yes() {
        assert_eq!(expect(None, true), Unmeasured);
        assert_eq!(expect(Some(false), true), No);
        assert_eq!(expect_exit(None, false), Unmeasured);
        assert_eq!(expect_exit(Some((true, true)), false), No);
        assert_eq!(expect_exit(Some((false, false)), false), No);
        assert_eq!(expect_exit(Some((false, true)), false), Yes);
        assert_eq!(expect_exit(Some((false, true)), true), No);
    }

    #[test]
    fn a_control_that_crashed_is_not_silence() {
        assert_eq!(control_answer(&Err("x: no answer within 5000 ms".into()), false), Some(false));
        assert_eq!(control_answer(&Err("x: no answer within 5000 ms".into()), true), None);
        assert_eq!(control_answer(&Err("x: pipe ended, error 109".into()), false), None);
        assert_eq!(control_answer(&Ok("{}".into()), false), Some(true));
    }

    #[test]
    fn not_measured_never_exits_zero_and_no_outranks_it() {
        assert_eq!(combine(&[Yes, Unmeasured]), Unmeasured);
        assert_eq!(combine(&[Unmeasured, No]), No);
        assert_eq!(combine(&[Yes, Yes]), Yes);
        assert_eq!(exit_status(false, true), 2);
        assert_eq!(exit_status(true, true), 1);
        assert_eq!(exit_status(false, false), 0);
    }
}
