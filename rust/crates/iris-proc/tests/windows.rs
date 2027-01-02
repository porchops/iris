//! The supervisor and the interrupt on a real Windows host (`bin/windows-test iris-proc`). Every program started here is a copy of
//! this test program, which [`helper`] turns into the part it is asked to play, and each ends by itself within a minute. A
//! ctrl-C is raised only by a child that has seen it is the one process on its console, never on the console of the test runner.
#![cfg(windows)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use iris_os::spawn::{Containment, Held, Stdio};
use iris_proc::interrupt::{self, Scope};
use iris_proc::pin::{Pinned, pin};
use iris_proc::snapshot;
use iris_proc::supervise::{Ended, Lifetime, Limits, SpawnError, Spec, Supervised, Supervisor};
use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, STATUS_CONTROL_C_EXIT};
use windows_sys::Win32::System::Console::{CTRL_C_EVENT, GenerateConsoleCtrlEvent, GetConsoleProcessList, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::core::BOOL;

const ROLE: &str = "IRIS_PROC_ROLE";
const GIVEN: &str = "IRIS_PROC_GIVEN";
/// The arguments that make a copy of this program run [`helper`] and nothing else.
const AS_HELPER: [&str; 4] = ["--exact", "helper", "--nocapture", "-q"];
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BOUND: Duration = Duration::from_secs(20);

fn this_program() -> OsString {
    std::env::current_exe().expect("this program").into_os_string()
}

/// The next line the helper marked with `@key`, without the mark. A helper that ends first fails the test.
fn told(out: &mut impl BufRead, key: &str) -> String {
    let mark = format!("@{key}");
    let mut seen = String::new();
    loop {
        let from = seen.len();
        assert!(out.read_line(&mut seen).expect("the helper's output") > 0, "the helper ended before `{mark}`: {seen}");
        if let Some(at) = seen[from..].find(&mark) {
            return seen[from + at + mark.len()..].trim().to_string();
        }
    }
}

fn number(text: &str) -> u32 {
    text.parse().expect("a number")
}

/// Processes held by the test, ended when dropped so that a failed test leaves none.
struct Tree(Vec<Pinned>);

impl Tree {
    fn of(pids: &[u32]) -> Tree {
        Tree(pids.iter().map(|&pid| pin(pid).expect("it runs")).collect())
    }

    /// The control of [`Tree::assert_gone`]: the same two questions answer the other way.
    fn assert_running(&self) {
        for p in &self.0 {
            assert!(!p.has_exited().expect("asked"), "{} has exited", p.pid());
            assert!(matches!(snapshot::read(p.pid()), Ok(Some(_))), "{} is not read", p.pid());
        }
    }

    /// Gone NOW, by a wait on the held handle and by a read of the process.
    fn assert_gone(&self, how: &str) {
        for p in &self.0 {
            assert!(p.has_exited().expect("asked"), "{how}: {} still runs", p.pid());
            assert!(matches!(snapshot::read(p.pid()), Ok(None)), "{how}: {} is still read", p.pid());
        }
    }

    fn assert_goes(&self) {
        for p in &self.0 {
            assert!(p.wait_exit(BOUND).expect("asked"), "{} did not end", p.pid());
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        for p in &self.0 {
            if let Ok(Some(seen)) = p.snapshot() {
                let _ = p.end(seen.starttime);
                let _ = p.wait_exit(BOUND);
            }
        }
    }
}

fn playing(role: &'static str) -> impl FnOnce(&mut iris_os::spawn::Command) + Send + 'static {
    move |c| {
        c.args(AS_HELPER).env(ROLE, role).stdout(Stdio::piped());
    }
}

/// A supervised copy of this program that starts a grandchild: `middle` stays, `orphaner` leaves. And the grandchild's number.
fn supervised(spec: Spec, role: &'static str) -> (Supervised, u32) {
    let mut child = Supervisor::global().unwrap().spawn(spec, playing(role)).expect("spawn");
    let grandchild = number(&told(&mut BufReader::new(child.take_stdout().expect("piped")), "grandchild"));
    (child, grandchild)
}

#[derive(Clone, Copy, Debug)]
enum Teardown {
    Terminate,
    Kill,
    Drop,
}

const TEARDOWNS: [Teardown; 3] = [Teardown::Terminate, Teardown::Kill, Teardown::Drop];

/// Both lifetimes: a browser's job would end its tree on close by itself, a dev server's ends only if the teardown ends it.
const SPECS: [fn(OsString) -> Spec; 2] = [|program| Spec::browser(program), |program| Spec::dev_server(program)];

/// Tear down, check the report, and check that nothing of `tree` runs when the call returns.
fn tear_down(mut child: Supervised, how: Teardown, expected: Ended, tree: &Tree) {
    let exit = match how {
        Teardown::Terminate => child.terminate(Duration::from_secs(2)).expect("asked"),
        Teardown::Kill => child.kill().expect("asked"),
        Teardown::Drop => {
            drop(child);
            tree.assert_gone("drop");
            return;
        }
    };
    tree.assert_gone(&format!("{how:?}"));
    assert_eq!(exit.how, expected, "{how:?}");
    assert!(exit.status.is_some(), "{how:?}");
    assert!(!child.is_running().expect("asked"));
    assert_eq!(child.kill().expect("nothing to do").how, Ended::AlreadyExited);
}

#[test]
fn a_teardown_leaves_neither_the_child_nor_its_grandchild() {
    for spec in SPECS {
        for how in TEARDOWNS {
            let (child, grandchild) = supervised(spec(this_program()), "middle");
            let tree = Tree::of(&[child.pid(), grandchild]);
            tree.assert_running();
            assert!(child.is_running().expect("asked"));
            tear_down(child, how, Ended::Killed, &tree);
        }
    }
}

#[test]
fn a_leader_that_went_first_still_has_its_grandchild_ended() {
    // the guard's own reaping calls must not give up the tree
    for (reap, spec) in ["no", "try_wait", "wait"].into_iter().flat_map(|reap| SPECS.map(|spec| (reap, spec))) {
        for how in TEARDOWNS {
            let (mut child, grandchild) = supervised(spec(this_program()), "orphaner");
            let tree = Tree::of(&[grandchild]);
            assert!(child.wait_exit(BOUND).expect("asked"), "the leader leaves");
            match reap {
                "try_wait" => assert!(child.try_wait().expect("asked").is_some()),
                "wait" => assert!(child.wait().expect("waited").success()),
                _ => {}
            }
            assert!(!child.is_running().expect("asked"));
            tree.assert_running();
            tear_down(child, how, Ended::AlreadyExited, &tree);
        }
    }
}

#[test]
fn a_detached_child_that_is_let_go_keeps_running() {
    let (child, grandchild) = supervised(Spec::dev_server(this_program()), "middle");
    let tree = Tree::of(&[child.pid(), grandchild]);
    drop(child.leave_running().expect("the child"));
    std::thread::sleep(Duration::from_secs(2));
    tree.assert_running();
}

#[test]
fn a_browser_that_is_let_go_ends_with_the_child_handle() {
    let (child, grandchild) = supervised(Spec::browser(this_program()), "middle");
    let tree = Tree::of(&[child.pid(), grandchild]);
    let let_go = child.leave_running().expect("the child");
    std::thread::sleep(Duration::from_millis(500));
    tree.assert_running();
    drop(let_go);
    tree.assert_goes();
}

/// A copy of this program started through the door itself, its stdin and stdout piped.
fn play(role: &str) -> iris_os::spawn::Child {
    let program = this_program();
    let what = Containment { program: &program, lifetime: Lifetime::DiesWithParent, keep_handles: &[], limits: None };
    iris_os::spawn::spawn(&what, |c| {
        c.args(AS_HELPER).env(ROLE, role).stdin(Stdio::piped()).stdout(Stdio::piped());
    })
    .expect("the helper starts")
}

#[test]
fn a_browser_ends_when_the_process_that_supervises_it_is_ended_by_force() {
    let mut parent = play("supervising");
    let mut out = BufReader::new(parent.stdout.take().expect("piped"));
    let child = number(&told(&mut out, "child"));
    let grandchild = number(&told(&mut out, "below"));
    let tree = Tree::of(&[child, grandchild]);
    tree.assert_running();
    // ends that one process and nothing else: its job's handle goes with it
    parent.kill().expect("ended");
    tree.assert_goes();
}

/// Has end of file arrived on a pipe whose data has all been read, within `wait`?
fn ended(read: &io::PipeReader, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        let mut there = 0u32;
        // SAFETY: a live handle and one writable count; nothing is read.
        let ok = unsafe { PeekNamedPipe(read.as_raw_handle(), std::ptr::null_mut(), 0, std::ptr::null_mut(), &raw mut there, std::ptr::null_mut()) };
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
fn a_handle_in_the_spec_reaches_the_child_and_is_closed_here() {
    let (mut read, write) = io::pipe().expect("a pipe");
    let write = OwnedHandle::from(write);
    let value = write.as_raw_handle() as usize;
    let mut child = Supervisor::global()
        .unwrap()
        .spawn(Spec::browser(this_program()).keeping(vec![write]), move |c| {
            c.args(AS_HELPER).arg("--").arg(value.to_string()).env(ROLE, "write-to").stdout(Stdio::piped());
        })
        .expect("spawn");
    told(&mut BufReader::new(child.take_stdout().expect("piped")), "wrote");
    let mut got = [0; 5];
    read.read_exact(&mut got).expect("what the child wrote");
    assert_eq!(&got, b"hello");
    assert!(!ended(&read, Duration::ZERO), "the child holds it");
    child.kill().expect("ended");
    assert!(ended(&read, Duration::from_secs(5)), "somebody else holds a copy");
}

#[test]
fn a_spawn_that_fails_has_closed_the_handles_in_the_spec_when_it_answers() {
    let missing = std::env::temp_dir().join("iris-proc-no-such-program.exe").into_os_string();
    for (program, panics) in [(missing, false), (this_program(), true)] {
        // repeated: a copy closed after the answer would be seen only sometimes
        for _ in 0..50 {
            let (read, write) = io::pipe().expect("a pipe");
            let spec = Spec::browser(program.clone()).keeping(vec![OwnedHandle::from(write)]);
            let got = Supervisor::global().unwrap().spawn(spec, move |_| assert!(!panics, "a configure that fails"));
            match got {
                Err(SpawnError::Spawn(_)) if !panics => {}
                Err(SpawnError::Panicked(_)) if panics => {}
                other => panic!("{other:?}"),
            }
            assert!(ended(&read, Duration::ZERO), "a copy is still open here");
        }
        // the control: the same question, answered while a copy is held
        let (read, write) = io::pipe().expect("a pipe");
        let copy = write.try_clone().expect("a copy");
        let spec = Spec::browser(program.clone()).keeping(vec![OwnedHandle::from(write)]);
        assert!(Supervisor::global().unwrap().spawn(spec, move |_| assert!(!panics, "a configure that fails")).is_err());
        assert!(!ended(&read, Duration::ZERO), "a copy held here is not seen");
        drop(copy);
        assert!(ended(&read, Duration::ZERO));
    }
}

/// The names of the variables a supervised child sees.
fn environment_of(spec: Spec) -> Vec<String> {
    let mut child = Supervisor::global()
        .unwrap()
        .spawn(spec, |c| {
            c.args(AS_HELPER).env(ROLE, "environment").env(GIVEN, "1").stdout(Stdio::piped());
        })
        .expect("spawn");
    let mut out = BufReader::new(child.take_stdout().expect("piped"));
    let mut names = Vec::new();
    loop {
        let name = told(&mut out, "env");
        if name == "." {
            names.sort();
            return names;
        }
        names.push(name.to_uppercase());
    }
}

#[test]
fn a_tool_sees_only_the_environment_it_was_given() {
    let limits = Limits { data: 1 << 30 };
    assert_eq!(environment_of(Spec::tool(this_program(), limits)), [GIVEN.to_string(), ROLE.to_string()]);
    // the control: a browser inherits
    let inherited = environment_of(Spec::browser(this_program()));
    assert!(inherited.iter().any(|n| n == "PATH") && inherited.iter().any(|n| n == GIVEN), "{inherited:?}");
}

/// A child that holds a supervised browser and has two cleanups around it, ready to be told to raise a ctrl-C.
struct Interrupted {
    child: iris_os::spawn::Child,
    held: Held,
    out: BufReader<std::process::ChildStdout>,
    tree: Tree,
}

impl Interrupted {
    fn start(role: &str) -> Interrupted {
        let mut child = play(role);
        let held = Held::new(&child).expect("held");
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        let browser = number(&told(&mut out, "child"));
        let grandchild = number(&told(&mut out, "below"));
        let tree = Tree::of(&[browser, grandchild]);
        tree.assert_running();
        Interrupted { child, held, out, tree }
    }

    fn go(&mut self) {
        self.child.stdin.as_mut().expect("piped").write_all(b"go\n").expect("told");
    }

    /// Wait for it to end by the ctrl-C, with the tree gone, and give back what else it said.
    fn ended(&mut self, within: Duration) -> Vec<String> {
        assert!(self.held.wait_exit(within).expect("asked"), "still running after {within:?}");
        let status = self.child.wait().expect("ended");
        let mut rest = String::new();
        self.out.read_to_string(&mut rest).expect("its output");
        assert_eq!(status.code(), Some(STATUS_CONTROL_C_EXIT), "{rest}");
        self.tree.assert_goes();
        rest.lines().filter_map(|l| l.strip_prefix('@')).map(str::to_string).collect()
    }
}

#[test]
fn a_ctrl_c_runs_the_cleanups_latest_first_around_the_browser() {
    let mut run = Interrupted::start("interrupt-order");
    run.go();
    // the latest saw the browser and its grandchild running, the earliest saw neither
    assert_eq!(run.ended(BOUND), ["latest-saw 2", "latest-done", "first-saw 0"]);
}

#[test]
fn the_working_thread_does_nothing_after_a_ctrl_c() {
    let mut run = Interrupted::start("interrupt-ahead");
    run.go();
    assert_eq!(run.ended(BOUND), ["latest-saw 2", "latest-done", "first-saw 0"]);
}

#[test]
fn a_second_ctrl_c_during_a_slow_cleanup_ends_the_process_at_once() {
    let mut run = Interrupted::start("interrupt-twice");
    run.go();
    assert_eq!(told(&mut run.out, "latest-saw"), "2");
    run.go();
    let said = run.ended(Duration::from_secs(5));
    assert!(said.is_empty(), "it waited for the cleanup: {said:?}");
}

/// What the drop of a [`Scope`] rests on: taking a console routine out waits for one that is already running, so what that one
/// did is seen afterwards.
#[test]
fn taking_out_a_console_routine_waits_for_it_while_it_runs() {
    let mut child = play("removal");
    let held = Held::new(&child).expect("held");
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let took: u64 = told(&mut out, "removed-after-ms").parse().expect("a number");
    assert!(held.wait_exit(BOUND).expect("asked"));
    assert!(child.wait().expect("ended").success());
    assert!(took >= 1000, "it came back after {took} ms from a routine that sleeps 2000");
}

static ROUTINE_RUNS: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn slow_routine(_event: u32) -> BOOL {
    ROUTINE_RUNS.store(true, SeqCst);
    std::thread::sleep(Duration::from_secs(2));
    1
}

/// The child's report pipe, taken before the interrupt points standard output elsewhere.
#[derive(Clone, Copy)]
struct Report(usize);

impl Report {
    fn say(self, word: &str) {
        // SAFETY: the standard output handle this process was started with, which nothing closes.
        let mut pipe = ManuallyDrop::new(unsafe { File::from_raw_handle(self.0 as *mut std::ffi::c_void) });
        let _ = pipe.write_all(format!("\n@{word}\n").as_bytes());
    }
}

fn sleep_a_while() -> ! {
    std::thread::sleep(Duration::from_secs(45));
    std::process::exit(3)
}

/// End this child unless it is the one process on its console, so that an event it raises reaches nobody else, and turn the
/// delivery of ctrl-C on: whoever started the tests may have disabled it, which is inherited.
fn alone_on_the_console(report: Report) {
    let mut pids = [0u32; 8];
    // SAFETY: the buffer holds the count given.
    let on_console = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 8) };
    if on_console != 1 || pids[0] != std::process::id() {
        report.say("not-on-a-console-of-its-own");
        std::process::exit(4);
    }
    // SAFETY: no routine: this only turns delivery of ctrl-C on.
    assert_ne!(unsafe { SetConsoleCtrlHandler(None, 0) }, 0);
}

/// How many of these may still be running: one that cannot be read counts.
fn running(pids: &[u32]) -> usize {
    pids.iter().filter(|&&pid| !matches!(snapshot::read(pid), Ok(None))).count()
}

fn wait_to_be_told() {
    let mut line = String::new();
    assert!(io::stdin().read_line(&mut line).expect("told") > 0);
}

fn ctrl_c() {
    // SAFETY: every process on the caller's console, which the caller has seen to be itself alone.
    assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) }, 0, "{}", io::Error::last_os_error());
}

fn be_interrupted(role: &str, report: Report) -> ! {
    alone_on_the_console(report);
    let _scope = Scope::install().expect("installed");
    let tree = Arc::new(OnceLock::<[u32; 2]>::new());
    let seen = Arc::clone(&tree);
    let _first = interrupt::register(move || report.say(&format!("first-saw {}", running(seen.get().expect("set")))));
    let (browser, grandchild) = supervised(Spec::browser(this_program()), "middle");
    let pids = *tree.get_or_init(|| [browser.pid(), grandchild]);
    let started = Arc::new(AtomicBool::new(false));
    let job_started = Arc::clone(&started);
    let slow = if role == "interrupt-twice" { Duration::from_secs(30) } else { Duration::from_millis(1500) };
    let _latest = interrupt::register(move || {
        report.say(&format!("latest-saw {}", running(&pids)));
        job_started.store(true, SeqCst);
        std::thread::sleep(slow);
        report.say("latest-done");
    });
    report.say(&format!("child {}", pids[0]));
    report.say(&format!("below {}", pids[1]));
    wait_to_be_told();
    ctrl_c();
    match role {
        "interrupt-ahead" => {
            // the work is over and tries to finish, as a run does after a capture failed because its browser was ended
            let end = Instant::now() + BOUND;
            while !started.load(SeqCst) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(started.load(SeqCst), "no interrupt");
            drop(browser);
            report.say("the-working-thread-went-on");
            std::process::exit(7);
        }
        "interrupt-twice" => {
            wait_to_be_told();
            ctrl_c();
        }
        _ => {}
    }
    sleep_a_while()
}

/// Not a test: the part a copy of this program plays when [`ROLE`] is set.
#[test]
fn helper() {
    let Ok(role) = std::env::var(ROLE) else { return };
    // SAFETY: reads this process's own standard handle.
    let report = Report(unsafe { GetStdHandle(STD_OUTPUT_HANDLE) } as usize);
    match role.as_str() {
        "sleep" => sleep_a_while(),
        "middle" | "orphaner" => {
            let grandchild = std::process::Command::new(this_program())
                .args(AS_HELPER)
                .env(ROLE, "sleep")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .expect("a grandchild");
            report.say(&format!("grandchild {}", grandchild.id()));
            if role == "middle" {
                sleep_a_while();
            }
        }
        "write-to" => {
            let value = std::env::args().next_back().and_then(|a| a.parse::<usize>().ok()).expect("a handle value");
            // SAFETY: the handle this process was given under this value, which nothing closes.
            let mut pipe = ManuallyDrop::new(unsafe { File::from_raw_handle(value as *mut std::ffi::c_void) });
            pipe.write_all(b"hello").expect("written");
            report.say("wrote");
            sleep_a_while();
        }
        "environment" => {
            for (name, _) in std::env::vars_os() {
                let name = name.to_string_lossy();
                if !name.starts_with('=') {
                    report.say(&format!("env {name}"));
                }
            }
            report.say("env .");
        }
        "supervising" => {
            let (child, grandchild) = supervised(Spec::browser(this_program()), "middle");
            report.say(&format!("child {}", child.pid()));
            report.say(&format!("below {grandchild}"));
            sleep_a_while();
        }
        other if other.starts_with("interrupt-") => be_interrupted(other, report),
        "removal" => {
            alone_on_the_console(report);
            // SAFETY: a routine of this program, which stays where it is.
            assert_ne!(unsafe { SetConsoleCtrlHandler(Some(slow_routine), 1) }, 0);
            ctrl_c();
            let end = Instant::now() + BOUND;
            while !ROUTINE_RUNS.load(SeqCst) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(ROUTINE_RUNS.load(SeqCst), "no ctrl-C");
            let began = Instant::now();
            // SAFETY: the routine added above.
            assert_ne!(unsafe { SetConsoleCtrlHandler(Some(slow_routine), 0) }, 0);
            report.say(&format!("removed-after-ms {}", began.elapsed().as_millis()));
        }
        other => panic!("no such role: {other}"),
    }
    // leave at once: the test may have stopped reading, and libtest's summary would fail into the closed pipe
    std::process::exit(0);
}
