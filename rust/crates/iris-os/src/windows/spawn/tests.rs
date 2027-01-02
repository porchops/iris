//! Run on a real Windows host (`bin/windows-test iris-os`). The programs started here are `cmd.exe` by full path and copies of
//! this test program, which [`helper`] turns into the part it is asked to play. Every one of them ends by itself within a
//! minute, so a failed test leaves nothing behind for long.

use std::io::{BufRead, BufReader, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, GetHandleInformation, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl, InitializeSecurityDescriptor, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetKernelObjectSecurity, SetSecurityDescriptorDacl,
};
use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WriteFile};
use windows_sys::Win32::System::Console::GetConsoleProcessList;
use windows_sys::Win32::System::JobObjects::{JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, GetCurrentProcess};

use super::*;
use crate::pin::{EndFailure, Pinned, pin};
use crate::snapshot;
use crate::snapshot::tests::system32;

const ROLE: &str = "IRIS_SPAWN_ROLE";
const HELPER: &str = "windows::spawn::tests::helper";
const BOUND: Duration = Duration::from_secs(20);

fn this_program() -> OsString {
    std::env::current_exe().expect("this program").into_os_string()
}

/// The arguments that make a copy of this program run [`helper`] and nothing else.
const AS_HELPER: [&str; 4] = ["--exact", HELPER, "--nocapture", "-q"];

fn contained(program: &OsStr, lifetime: Lifetime) -> Containment<'_> {
    Containment { program, lifetime, keep_handles: &[], limits: None }
}

/// A copy of this program playing `role`, its stdout piped.
fn play(what: &Containment<'_>, role: &str, more: impl FnOnce(&mut Command)) -> Child {
    spawn(what, |c| {
        c.args(AS_HELPER).env(ROLE, role).stdout(Stdio::piped());
        more(c);
    })
    .expect("the helper starts")
}

/// The same started by `std`, from inside a helper: it joins the job its parent is in, as any program's child does.
fn plain(role: &str) -> std::process::Command {
    let mut command = std::process::Command::new(this_program());
    command.args(AS_HELPER).env(ROLE, role).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).creation_flags(CREATE_NO_WINDOW);
    command
}

/// The next `count` lines the helper marked with `@key `.
fn told(out: &mut impl BufRead, key: &str, count: usize) -> Vec<String> {
    let mark = format!("@{key} ");
    let mut got = Vec::new();
    let mut line = String::new();
    while got.len() < count {
        line.clear();
        assert!(out.read_line(&mut line).expect("the helper's output") > 0, "the helper ended before `{mark}`: {got:?}");
        if let Some(at) = line.find(&mark) {
            got.push(line[at + mark.len()..].trim_end().to_string());
        }
    }
    got
}

fn number(text: &str) -> u32 {
    text.parse().expect("a number")
}

fn sleep_a_while() {
    std::thread::sleep(Duration::from_secs(60));
}

fn units_hex(text: &OsStr) -> String {
    text.encode_wide().map(|u| format!("{u:04x}")).collect()
}

fn console_processes() -> Vec<u32> {
    let mut pids = vec![0u32; 256];
    // SAFETY: the buffer holds the count given.
    let n = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 256) };
    pids.truncate(n as usize);
    pids
}

/// Not a test: the part a copy of this program plays when [`ROLE`] is set.
#[test]
fn helper() {
    let Ok(role) = std::env::var(ROLE) else { return };
    let rest: Vec<OsString> = std::env::args_os().skip_while(|a| a != "--").skip(1).collect();
    let word = |n: usize| rest[n].to_str().expect("UTF-8").to_string();
    match role.as_str() {
        "sleep" => sleep_a_while(),
        // a supervising iris: starts a child through the door, which starts a grandchild, and then waits to be ended
        "parent" | "parent-detached" => {
            let lifetime = if role == "parent" { Lifetime::DiesWithParent } else { Lifetime::Detached };
            let program = this_program();
            let mut child = play(&contained(&program, lifetime), "middle", |_| {});
            let grandchild = told(&mut BufReader::new(child.stdout.take().expect("piped")), "grandchild", 1);
            println!("@child {}", child.id());
            println!("@grandchild {}", grandchild[0]);
            sleep_a_while();
        }
        "middle" => {
            let grandchild = plain("sleep").spawn().expect("a grandchild");
            println!("@grandchild {}", grandchild.id());
            sleep_a_while();
        }
        // leaves children of its own behind
        "orphaner" => {
            for _ in 0..3 {
                println!("@grandchild {}", plain("sleep").spawn().expect("a grandchild").id());
            }
        }
        "arguments" => {
            for arg in &rest {
                println!("@arg {}", units_hex(arg));
            }
            println!("@end .");
            sleep_a_while();
        }
        "environment" => {
            let mut names: Vec<String> = std::env::vars_os().map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).filter(|l| !l.starts_with('=')).collect();
            names.sort();
            for entry in names {
                println!("@env {entry}");
            }
            println!("@cwd {}", std::env::current_dir().expect("a directory").display());
            println!("@env .");
        }
        "write-to" => {
            let handle = word(0).parse::<usize>().expect("a handle value") as *mut std::ffi::c_void;
            let mut written = 0u32;
            // SAFETY: five bytes and a writable count; a value that is no handle of this process makes the call fail.
            let ok = unsafe { WriteFile(handle, b"hello".as_ptr(), 5, &raw mut written, ptr::null_mut()) };
            println!("@wrote {ok}");
        }
        "breakaway" => {
            for flags in [CREATE_NO_WINDOW, CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB] {
                match plain("sleep").creation_flags(flags).spawn() {
                    Ok(mut started) => {
                        let _ = started.kill();
                        println!("@start ok");
                    }
                    Err(e) => println!("@start {}", e.raw_os_error().unwrap_or(0)),
                }
            }
        }
        // starts a child when told to on stdin, and says whether it ran
        "starts-later" => {
            println!("@ready .");
            std::io::stdin().read_line(&mut String::new()).expect("told");
            let ran = plain("exit-7").status().map(|s| s.code() == Some(7));
            println!("@ran {}", matches!(ran, Ok(true)));
        }
        "exit-7" => std::process::exit(7),
        // starts a grandchild that shares its stdin and stdout, and stays
        "above-a-denier" => {
            let _denier = plain("denier").stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::inherit()).spawn().expect("a grandchild");
            sleep_a_while();
        }
        // when told to, lets nobody open it again: a handle taken before stays good
        "denier" => {
            println!("@grandchild {}", std::process::id());
            std::io::stdin().read_line(&mut String::new()).expect("told");
            deny_all_access();
            println!("@denied .");
            sleep_a_while();
        }
        "allocate" => {
            let mut held: Vec<Vec<u8>> = Vec::new();
            for _ in 0..16 {
                let mut block = Vec::new();
                if block.try_reserve_exact(16 << 20).is_err() {
                    break;
                }
                held.push(block);
            }
            println!("@blocks {}", held.len());
        }
        "console" => {
            let pids: Vec<String> = console_processes().iter().map(u32::to_string).collect();
            println!("@console {}", pids.join(","));
        }
        other => panic!("no such role: {other}"),
    }
    // leave at once: the test may stop reading after the last marked line, and libtest's summary would fail into the closed pipe
    std::process::exit(0);
}

/// Put an empty access list on this process.
fn deny_all_access() {
    let mut list = ACL::default();
    // SAFETY: a list of the size given.
    assert_ne!(unsafe { InitializeAcl(&raw mut list, size_of::<ACL>() as u32, ACL_REVISION) }, 0);
    // SAFETY: this process's pseudo-handle.
    set_access(unsafe { GetCurrentProcess() }, &raw const list);
}

/// Put `list` on a process. No list at all (null) lets everybody open it.
fn set_access(process: HANDLE, list: *const ACL) {
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let at = (&raw mut descriptor).cast();
    // SAFETY: a descriptor of the size given, which outlives the last call as the list does, and a live handle.
    unsafe {
        assert_ne!(InitializeSecurityDescriptor(at, 1), 0);
        assert_ne!(SetSecurityDescriptorDacl(at, 1, list, 0), 0);
        assert_ne!(SetKernelObjectSecurity(process, DACL_SECURITY_INFORMATION, at), 0, "{}", io::Error::last_os_error());
    }
}

/// The processes of a parent that started a child that started a grandchild, held before anything is ended.
fn family(role: &str) -> (Child, [Pinned; 2]) {
    let program = this_program();
    // Detached, so no job of this test's can be what ends the others
    let mut parent = play(&contained(&program, Lifetime::Detached), role, |_| {});
    let mut out = BufReader::new(parent.stdout.take().expect("piped"));
    let child = number(&told(&mut out, "child", 1)[0]);
    let grandchild = number(&told(&mut out, "grandchild", 1)[0]);
    let held = [pin(child).expect("the child runs"), pin(grandchild).expect("the grandchild runs")];
    (parent, held)
}

fn end(pinned: &Pinned) {
    let start = pinned.snapshot().expect("readable").expect("running").starttime;
    pinned.end(start).expect("ended");
    assert!(pinned.wait_exit(BOUND).expect("wait"));
}

#[test]
fn a_parent_ended_by_force_takes_its_whole_tree() {
    let (mut parent, held) = family("parent");
    for p in &held {
        assert!(!p.has_exited().expect("wait"));
    }
    parent.kill().expect("the parent is ended");
    for p in &held {
        assert!(p.wait_exit(BOUND).expect("wait"), "a process outlived the parent that was to take it along");
    }
}

#[test]
fn a_detached_tree_outlives_its_parent() {
    let (mut parent, held) = family("parent-detached");
    parent.kill().expect("the parent is ended");
    parent.wait().expect("reaped");
    std::thread::sleep(Duration::from_secs(2));
    for p in &held {
        assert!(!p.has_exited().expect("wait"), "a detached process ended with its parent");
    }
    held.iter().for_each(end);
}

// Windows takes a process off the job's count before it signals it, a few milliseconds that showed in one round of nine, so one
// round proves nothing.
#[test]
fn ending_the_job_takes_grandchildren_whose_parent_has_gone_and_they_read_as_gone_at_once() {
    let program = this_program();
    let mut early = Vec::new();
    for round in 0..100 {
        let mut child = play(&contained(&program, Lifetime::Detached), "orphaner", |_| {});
        let held = Held::new(&child).expect("held");
        let told = told(&mut BufReader::new(child.stdout.take().expect("piped")), "grandchild", 3);
        let left: Vec<Pinned> = told.iter().map(|pid| pin(number(pid)).expect("the grandchild runs")).collect();
        assert!(child.wait().expect("wait").success(), "their own parent has exited");
        assert!(left.iter().all(|p| !p.has_exited().expect("wait")));
        assert!(held.wait_exit(Duration::ZERO).expect("wait"), "the leader has exited");
        assert!(held.processes().expect("counted") >= 3, "the job is not empty when its leader is gone");
        held.kill_tree_and_wait(BOUND).expect("nothing left");
        if left.iter().any(|p| !p.has_exited().expect("wait")) {
            early.push(round);
        }
        assert_eq!(held.processes().expect("counted"), 0);
    }
    assert!(early.is_empty(), "`Ok` with a process still running in {} of 100 rounds: {early:?}", early.len());
}

#[test]
fn ending_an_exiting_process_again_is_not_a_refusal() {
    let program = this_program();
    let (mut kills, mut ends) = (Vec::new(), Vec::new());
    for _ in 0..40 {
        let mut child = play(&contained(&program, Lifetime::DiesWithParent), "sleep", |_| {});
        child.kill().expect("ended");
        if let Err(e) = child.kill() {
            kills.push(e.raw_os_error());
        }
        let child = play(&contained(&program, Lifetime::DiesWithParent), "sleep", |_| {});
        let pinned = pin(child.id()).expect("runs");
        let start = pinned.snapshot().expect("readable").expect("running").starttime;
        pinned.end(start).expect("ended");
        match pinned.end(start) {
            Err(EndFailure::Gone) => {}
            other => ends.push(format!("{other:?}")),
        }
    }
    assert!(kills.is_empty() && ends.is_empty(), "kill refused in {} of 40 ({:?}), end not `Gone` in {} of 40 ({:?})", kills.len(), kills.first(), ends.len(), ends.first());
}

#[test]
fn a_job_that_is_closed_to_new_processes_takes_none() {
    let program = this_program();
    for close in [false, true] {
        let mut child = play(&contained(&program, Lifetime::DiesWithParent), "starts-later", |c| {
            c.stdin(Stdio::piped());
        });
        let held = Held::new(&child).expect("held");
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        told(&mut out, "ready", 1);
        if close {
            held.0.job.close_to_new().expect("closed");
            let flags = held.limit_flags().expect("read");
            assert!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0, "the other limits stay: {flags:#x}");
        }
        std::io::Write::write_all(&mut child.stdin.take().expect("piped"), b"go\n").expect("written");
        assert_eq!(told(&mut out, "ran", 1), [(!close).to_string()], "closed: {close}");
        held.kill_tree_and_wait(Duration::MAX).expect("ended");
    }
}

#[test]
fn a_tree_that_is_not_gone_in_time_is_reported() {
    let program = this_program();
    let child = play(&contained(&program, Lifetime::DiesWithParent), "sleep", |_| {});
    let held = Held::new(&child).expect("held");
    // a handle that may count the job's processes and may not end them: what a tree that will not die looks like
    let deaf = held.without_the_right_to_end().expect("a second handle");
    let began = Instant::now();
    let left = deaf.kill_tree_and_wait(Duration::from_millis(300));
    assert!(matches!(left, Err(NotGone::Left(n)) if n >= 1), "{left:?}");
    assert!(began.elapsed() >= Duration::from_millis(300), "it waited its budget");
    assert!(!held.wait_exit(Duration::ZERO).expect("wait"));
    held.kill_tree_and_wait(BOUND).expect("the full handle ends it");
}

// Needs a run without `SeDebugPrivilege`, which opens a process whatever its access list says; the control below shows it.
#[test]
fn a_process_that_could_not_be_confirmed_is_still_not_gone_when_asked_again() {
    let program = this_program();
    let mut child = play(&contained(&program, Lifetime::Detached), "above-a-denier", |c| {
        c.stdin(Stdio::piped());
    });
    let held = Held::new(&child).expect("held");
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let pid = number(&told(&mut out, "grandchild", 1)[0]);
    // taken before, so that the test can see it go, so that the process object outlives its exit, and to let it be opened again
    let pinned = pin(pid).expect("the grandchild runs");
    let access = snapshot::open(pid, snapshot::READ | WRITE_DAC).expect("asked").expect("the grandchild runs");
    std::io::Write::write_all(child.stdin.as_mut().expect("piped"), b"go\n").expect("told");
    told(&mut out, "denied", 1);
    assert!(snapshot::read(pid).is_err(), "the control: it cannot be opened now");

    for call in 1..=2 {
        let got = held.kill_tree_and_wait(Duration::from_secs(1));
        assert!(matches!(got, Err(NotGone::Unknown(_) | NotGone::Left(_))), "call {call}: {got:?}");
        assert!(pinned.wait_exit(BOUND).expect("wait"), "it was ended, though nothing could confirm it");
    }

    // two at once: neither is `Ok`, and the short one does not wait for the long one
    let (long, short) = (held.try_clone().expect("a hold"), held.try_clone().expect("a hold"));
    let long = std::thread::spawn(move || long.kill_tree_and_wait(Duration::from_secs(4)).map_err(|e| format!("{e:?}")));
    std::thread::sleep(Duration::from_millis(200));
    let began = Instant::now();
    let got = short.kill_tree_and_wait(Duration::from_millis(200));
    assert!(got.is_err(), "the short one: {got:?}");
    assert!(began.elapsed() < Duration::from_secs(2), "it waited for the other: {:?}", began.elapsed());
    let got = long.join().expect("no panic");
    assert!(got.is_err(), "the long one: {got:?}");

    // the job goes on answering for a process of its own that has ended, so "not in this job" never means one of ours
    assert!(held.0.job.contains(access.as_handle()).expect("asked"), "the job disowned it");
    // it can be opened again, and is seen to have exited. Letting go of it is not enough: something else on the host may hold
    // the dead process, and then its number goes on being refused
    set_access(access.as_raw_handle(), ptr::null());
    held.kill_tree_and_wait(BOUND).expect("it is seen gone");
}

#[test]
fn a_child_that_refuses_to_be_opened_is_seen_gone_by_the_handle_its_start_gave() {
    let program = this_program();
    let mut child = play(&contained(&program, Lifetime::Detached), "denier", |c| {
        c.stdin(Stdio::piped());
    });
    let held = Held::new(&child).expect("held");
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    std::io::Write::write_all(child.stdin.as_mut().expect("piped"), b"go\n").expect("told");
    told(&mut out, "denied", 1);
    assert!(snapshot::read(child.id()).is_err(), "the control: it cannot be opened now");
    assert!(!held.wait_exit(Duration::ZERO).expect("asked"), "the control: it runs");
    held.kill_tree_and_wait(Duration::from_secs(5)).expect("seen gone");
    assert!(held.wait_exit(Duration::ZERO).expect("asked"));
}

#[test]
fn a_child_that_dies_with_this_process_ends_when_its_last_handle_is_dropped() {
    let program = this_program();
    for (lifetime, survives) in [(Lifetime::DiesWithParent, false), (Lifetime::Detached, true)] {
        // no pipe: dropping one would end the helper by itself
        let child = play(&contained(&program, lifetime), "sleep", |c| {
            c.stdout(Stdio::null());
        });
        let held = pin(child.id()).expect("runs");
        drop(child);
        assert_eq!(!held.wait_exit(Duration::from_secs(2)).expect("wait"), survives, "{lifetime:?}");
        if survives {
            end(&held);
        }
    }
}

/// A pipe whose write end every child started without a handle list gets a copy of.
fn inheritable_pipe() -> (std::fs::File, OwnedHandle) {
    let security = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: ptr::null_mut(), bInheritHandle: 1 };
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: two writable handles and a filled structure.
    assert!(unsafe { CreatePipe(&raw mut read, &raw mut write, &raw const security, 0) } != 0, "{}", io::Error::last_os_error());
    // SAFETY: two new handles nothing else owns.
    unsafe { (std::fs::File::from_raw_handle(read), OwnedHandle::from_raw_handle(write)) }
}

/// Has end of file arrived on a pipe nothing was written to, within `wait`?
fn ended(read: &std::fs::File, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        let mut there = 0u32;
        // SAFETY: a live handle and one writable count; nothing is read.
        let ok = unsafe { PeekNamedPipe(read.as_raw_handle(), ptr::null_mut(), 0, ptr::null_mut(), &raw mut there, ptr::null_mut()) };
        if ok == 0 {
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(ERROR_BROKEN_PIPE as i32));
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_child_inherits_no_handle_it_was_not_given() {
    let program = this_program();
    let (read, write) = inheritable_pipe();
    let child = play(&contained(&program, Lifetime::DiesWithParent), "sleep", |_| {});
    drop(write);
    assert!(ended(&read, Duration::from_secs(5)), "the child holds the write end");
    assert!(!Held::new(&child).expect("held").wait_exit(Duration::ZERO).expect("wait"), "and it is still running");

    // the control: a child started without a list does hold it
    let (read, write) = inheritable_pipe();
    let mut leaked = {
        let _no_other_spawn = SPAWNING.lock().expect("lock");
        plain("sleep").spawn().expect("starts")
    };
    drop(write);
    let early = ended(&read, Duration::from_secs(2));
    leaked.kill().expect("ended");
    leaked.wait().expect("reaped");
    assert!(!early, "the control: end of file only once the plain child is gone");
    assert!(ended(&read, Duration::from_secs(5)));
}

fn inheritable(handle: &OwnedHandle) -> bool {
    let mut flags = 0u32;
    // SAFETY: a live handle and one writable word.
    assert!(unsafe { GetHandleInformation(handle.as_raw_handle(), &raw mut flags) } != 0);
    flags & HANDLE_FLAG_INHERIT != 0
}

#[test]
fn a_kept_handle_reaches_the_child_and_stays_private_here() {
    let program = this_program();
    let (read, write) = std::io::pipe().expect("a pipe");
    let write = OwnedHandle::from(write);
    assert!(!inheritable(&write));
    // named twice: a list with one handle twice is refused by Windows
    let keep = [write.as_handle(), write.as_handle()];
    let what = Containment { program: &program, lifetime: Lifetime::DiesWithParent, keep_handles: &keep, limits: None };
    let value = (write.as_raw_handle() as usize).to_string();
    let mut child = play(&what, "write-to", |c| {
        c.arg("--").arg(&value);
    });
    assert!(!inheritable(&write), "inheritable only while the child was being made");
    assert_eq!(told(&mut BufReader::new(child.stdout.take().expect("piped")), "wrote", 1), ["1"]);
    assert!(child.wait().expect("wait").success());
    drop(write);
    let mut got = String::new();
    { read }.read_to_string(&mut got).expect("the pipe");
    assert_eq!(got, "hello");
}

// (Half a surrogate pair is covered by the command line's own test: this harness cannot take one as an argument.)
const AWKWARD: [&str; 19] = [
    "plain", "two words", "", "a\"quote", "\"quoted\"", r"trailing\", r"two trailing\\", r"space and trailing\", r#"back\"slash-quote"#, r"C:\Program Files\x\",
    "tab\there", "line\nbreak", "é 日本語 \u{1F600}", "%PATH%", "a&b|c<d>e^f", "--user-data-dir=C:\\a b\\", "*?", "'single'", "--",
];

#[test]
fn every_argument_arrives_as_it_was_passed() {
    let program = this_program();
    let mut child = play(&contained(&program, Lifetime::DiesWithParent), "arguments", |c| {
        c.arg("--").args(AWKWARD);
    });
    // the child's own parse
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let got = told(&mut out, "arg", AWKWARD.len());
    assert_eq!(got, AWKWARD.map(|a| units_hex(a.as_ref())));
    told(&mut out, "end", 1);
    // and `CommandLineToArgvW`'s, over the line Windows holds for it
    let line = snapshot::read(child.id()).expect("readable").expect("running").cmdline.expect("a command line");
    let split = snapshot::arguments(std::str::from_utf8(&line).expect("UTF-8")).expect("split");
    let mut expected = vec![program.to_str().expect("UTF-8")];
    expected.extend(AS_HELPER);
    expected.push("--");
    expected.extend(AWKWARD);
    assert_eq!(split, expected);
    child.kill().expect("ended");
}

static DIRS: AtomicU32 = AtomicU32::new(0);

/// A directory of this test's own under `%TEMP%`, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let dir = std::env::temp_dir().join(format!("iris spawn test {} {}", std::process::id(), DIRS.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&dir).expect("a new directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_script_a_relative_path_and_a_nul_start_nothing() {
    let dir = Scratch::new();
    let marker = dir.0.join("ran");
    let cmd = system32("cmd.exe");
    for script in ["s.cmd", "s.bat"] {
        std::fs::write(dir.0.join(script), "@echo off\r\ntype nul > \"%~dp0ran\"\r\n").expect("written");
    }
    std::fs::write(dir.0.join("text.exe"), "not a program").expect("written");
    // the control: the script does leave the marker when something runs it
    let mut control = spawn(&contained(cmd.as_ref(), Lifetime::DiesWithParent), |c| {
        c.arg("/d").arg("/c").arg("s.cmd").current_dir(&dir.0);
    })
    .expect("cmd.exe starts");
    assert!(control.wait().expect("wait").success() && marker.exists());
    std::fs::remove_file(&marker).expect("removed");

    let refused = |program: OsString, expected: &str| {
        let got = spawn(&contained(&program, Lifetime::DiesWithParent), |c| {
            c.current_dir(&dir.0);
        });
        let e = got.map(|_| ()).expect_err(&format!("{program:?} was started"));
        assert!(e.to_string().contains(expected), "{program:?}: {e}");
    };
    let script = |name: &str| dir.0.join(name).into_os_string();
    for name in ["s.cmd", "s.bat", "S.CMD", "S.Bat"] {
        refused(script(name), ".bat or .cmd");
    }
    // Windows runs each of these as the script too
    for name in ["s.cmd.", "s.cmd ", "s.bat. .", "s.cmd::$DATA"] {
        refused(script(name), "must be an .exe");
    }
    for relative in ["cmd.exe", r".\cmd.exe", r"\Windows\System32\cmd.exe", r"C:cmd.exe", ""] {
        refused(relative.into(), "absolute");
    }
    refused(format!("{cmd}\0.exe").into(), "NUL");
    for spoil in [0, 1, 2, 3] {
        let got = spawn(&contained(cmd.as_ref(), Lifetime::DiesWithParent), |c| {
            c.args(["/d", "/c", "type nul > ran"]).current_dir(&dir.0);
            match spoil {
                0 => c.arg("a\0b"),
                1 => c.env("IRIS_X", "a\0b"),
                2 => c.env("IRIS\0X", "a"),
                _ => c.current_dir("C:\\a\0b"),
            };
        });
        assert_eq!(got.map(|_| ()).expect_err("refused").kind(), io::ErrorKind::InvalidInput, "{spoil}");
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(!marker.exists(), "something was started");

    let broken = spawn(&contained(&script("text.exe"), Lifetime::DiesWithParent), |_| {});
    assert!(broken.is_err(), "a text file is no program, and nothing else runs it");
}

#[test]
fn the_environment_and_the_directory_are_what_was_set() {
    let program = this_program();
    let dir = Scratch::new();
    let root = std::env::var("SystemRoot").expect("SystemRoot");
    let told_env = |configure: &dyn Fn(&mut Command)| {
        let mut child = play(&contained(&program, Lifetime::DiesWithParent), "environment", |c| {
            c.current_dir(&dir.0);
            configure(c);
        });
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        let mut lines = Vec::new();
        loop {
            let entry = told(&mut out, "env", 1).remove(0);
            if entry == "." {
                break;
            }
            lines.push(entry);
        }
        assert!(child.wait().expect("wait").success());
        lines
    };
    let only = told_env(&|c| {
        c.env_clear().env("SystemRoot", &root).env(ROLE, "environment").env("iris_b", "1").env("IRIS_B", "2").env("Iris_a", "é=x").env("IRIS_C", "gone").env_remove("iris_c");
    });
    assert_eq!(only, [format!("IRIS_B=2"), format!("{ROLE}=environment"), "Iris_a=é=x".to_string(), format!("SystemRoot={root}")].map(String::from).into_iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
    let inherited = told_env(&|c| {
        c.env("IRIS_ADDED", "yes");
    });
    assert!(inherited.iter().any(|l| l == "IRIS_ADDED=yes"));
    assert!(inherited.iter().any(|l| l.to_ascii_uppercase().starts_with("SYSTEMROOT=")), "the rest is inherited");
}

#[test]
fn the_three_streams_and_the_exit_status() {
    let cmd = system32("cmd.exe");
    let dir = Scratch::new();
    let mut child = spawn(&contained(cmd.as_ref(), Lifetime::DiesWithParent), |c| {
        c.args(["/d", "/q"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(std::fs::File::create(dir.0.join("err")).expect("a file"));
    })
    .expect("cmd.exe starts");
    assert_eq!(child.try_wait().expect("asked"), None, "still running");
    let mut stdin = child.stdin.take().expect("piped");
    std::io::Write::write_all(&mut stdin, b"echo to-out\r\necho to-err 1>&2\r\nexit 7\r\n").expect("written");
    drop(stdin);
    let mut out = String::new();
    child.stdout.take().expect("piped").read_to_string(&mut out).expect("read to the end");
    assert!(out.contains("to-out"), "{out}");
    assert_eq!(child.wait().expect("wait").code(), Some(7));
    assert_eq!(child.try_wait().expect("asked").and_then(|s| s.code()), Some(7));
    assert!(std::fs::read_to_string(dir.0.join("err")).expect("read").contains("to-err"));
    child.kill().expect("ending an ended process is nothing");
    assert!(exit_success().success());
}

#[test]
fn a_child_cannot_start_a_process_outside_its_job() {
    let program = this_program();
    for lifetime in [Lifetime::DiesWithParent, Lifetime::Detached] {
        let mut child = play(&contained(&program, lifetime), "breakaway", |_| {});
        let got = told(&mut BufReader::new(child.stdout.take().expect("piped")), "start", 2);
        assert_eq!(got, ["ok".to_string(), ERROR_ACCESS_DENIED.to_string()], "{lifetime:?}: an ordinary child, then one that asks to leave");
        assert!(child.wait().expect("wait").success());
    }
}

#[test]
fn the_job_never_allows_breakaway_and_kills_on_close_only_when_the_child_dies_with_us() {
    let program = this_program();
    for lifetime in [Lifetime::DiesWithParent, Lifetime::Detached] {
        let child = play(&contained(&program, lifetime), "sleep", |_| {});
        let held = Held::new(&child).expect("held");
        let flags = held.limit_flags().expect("read");
        assert_eq!(flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK), 0, "{flags:#x}");
        assert_eq!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0, lifetime == Lifetime::DiesWithParent, "{flags:#x}");
        held.kill_tree_and_wait(BOUND).expect("ended");
    }
}

#[test]
fn a_memory_limit_stops_a_child_that_allocates_past_it() {
    let program = this_program();
    let blocks = |limits: Option<Limits>| {
        let what = Containment { program: &program, lifetime: Lifetime::DiesWithParent, keep_handles: &[], limits };
        let mut child = play(&what, "allocate", |_| {});
        let n = number(&told(&mut BufReader::new(child.stdout.take().expect("piped")), "blocks", 1)[0]);
        child.wait().expect("wait");
        n
    };
    assert_eq!(blocks(None), 16, "the control: 256 MiB with no limit");
    let limited = blocks(Some(Limits { data: 128 << 20 }));
    assert!((1..8).contains(&limited), "{limited} blocks of 16 MiB under a 128 MiB limit");
}

#[test]
fn a_child_shares_no_console_with_this_process() {
    let program = this_program();
    let mut child = play(&contained(&program, Lifetime::DiesWithParent), "console", |_| {});
    let theirs: Vec<u32> = told(&mut BufReader::new(child.stdout.take().expect("piped")), "console", 1)[0].split(',').filter_map(|p| p.parse().ok()).collect();
    assert!(theirs.contains(&child.id()), "it has a console of its own: {theirs:?}");
    assert!(!theirs.contains(&std::process::id()), "a ctrl-C here would reach it: {theirs:?}");
    child.wait().expect("wait");
}

/// Where [`the_real_browser_ends_with_its_job_and_leaves_its_profile_free`] takes the program from.
const BROWSER: &str = "IRIS_TEST_WIN_CHROME";

fn files(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| entries.filter_map(Result::ok).map(|e| if e.path().is_dir() { files(&e.path()) } else { 1 }).sum())
}

/// One start and end of the browser with a profile of its own: how many processes the tree had, and how long after `Ok` the
/// profile could first be deleted (`None`: at once).
fn browser_round(program: &OsStr) -> (usize, Option<Duration>) {
    let dir = Scratch::new();
    let profile = dir.0.join("profile");
    let mut data = OsString::from("--user-data-dir=");
    data.push(&profile);
    let child = spawn(&contained(program, Lifetime::DiesWithParent), |c| {
        c.arg(&data).arg("about:blank");
    })
    .expect("the browser starts");
    let held = Held::new(&child).expect("held");
    // up: a renderer and a utility process are running, the profile has files, and the job's list has held still for a while
    let until = Instant::now() + BOUND;
    let (mut seen, mut same_since) = (Vec::new(), Instant::now());
    loop {
        let mut pids = held.0.job.pids().expect("listed");
        pids.sort_unstable();
        if pids != seen {
            (seen, same_since) = (pids, Instant::now());
        }
        let lines: Vec<String> = seen.iter().filter_map(|&pid| snapshot::read(pid).ok().flatten()?.cmdline).map(|l| String::from_utf8_lossy(&l).into_owned()).collect();
        let kind = |what: &str| lines.iter().any(|l| l.contains(what));
        if kind("--type=renderer") && kind("--type=utility") && files(&profile) > 0 && same_since.elapsed() >= Duration::from_millis(500) {
            assert!(!kind("--no-sandbox"), "a sandbox is off");
            break;
        }
        assert!(!held.wait_exit(Duration::ZERO).expect("wait"), "the browser ended by itself");
        assert!(Instant::now() < until, "not up in time: {} processes, {} files", seen.len(), files(&profile));
        std::thread::sleep(Duration::from_millis(20));
    }
    let tree: Vec<Pinned> = seen.iter().filter_map(|&pid| pin(pid).ok()).collect();
    assert!(tree.len() >= 3, "{} of {} processes held", tree.len(), seen.len());

    // the control: a running browser holds files of its profile, so a delete now fails
    assert!(std::fs::remove_dir_all(&profile).is_err(), "nothing held the profile, so deleting it later shows nothing");

    held.kill_tree_and_wait(BOUND).expect("the tree ends");
    let ended = Instant::now();
    let running = tree.iter().filter(|p| !p.has_exited().expect("wait")).count();
    let mut removed = std::fs::remove_dir_all(&profile);
    let mut retried = None;
    while removed.is_err() && ended.elapsed() < BOUND {
        std::thread::sleep(Duration::from_millis(10));
        removed = std::fs::remove_dir_all(&profile);
        retried = Some(ended.elapsed());
    }
    removed.expect("the profile is deleted");
    assert!(!profile.exists());
    assert_eq!(running, 0, "processes of the tree still running after `Ok`");
    assert_eq!(held.processes().expect("counted"), 0);
    (tree.len(), retried)
}

/// The pinned `chrome-headless-shell` through the door, with its sandbox on, 20 rounds, four at a time. Not run by default:
/// `IRIS_TEST_WIN_CHROME='C:\...\chrome-headless-shell.exe' WSLENV=IRIS_TEST_WIN_CHROME bin/windows-test iris-os --ignored`
#[test]
#[ignore = "needs a browser: set IRIS_TEST_WIN_CHROME"]
fn the_real_browser_ends_with_its_job_and_leaves_its_profile_free() {
    let program = std::env::var_os(BROWSER).expect("IRIS_TEST_WIN_CHROME names the browser");
    let began = Instant::now();
    let mut rounds = Vec::new();
    for _ in 0..5 {
        std::thread::scope(|s| {
            let four: Vec<_> = (0..4).map(|_| s.spawn(|| browser_round(&program))).collect();
            rounds.extend(four.into_iter().map(|round| round.join().expect("a round")));
        });
    }
    let retried: Vec<Duration> = rounds.iter().filter_map(|r| r.1).collect();
    let processes: Vec<usize> = rounds.iter().map(|r| r.0).collect();
    // past the harness's capture, so a passing run says what it saw
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr(),
        format_args!("{} rounds in {:?}: processes per tree {processes:?}; profile deleted at once in {}, retries took {retried:?}\n", rounds.len(), began.elapsed(), rounds.len() - retried.len()),
    );
}
