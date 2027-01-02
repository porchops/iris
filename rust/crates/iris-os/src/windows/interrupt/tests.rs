//! Run on a real Windows host (`bin/windows-test iris-os`). No console event is ever raised in the console of the test runner:
//! each test starts a copy of this program on a pseudo console of its own, which [`helper`] turns into the part it is asked to
//! play. A ctrl-C is the byte 3 typed into that console, and a close is the console being closed. CTRL_BREAK is raised by the
//! child itself, and only after it has seen that it is the one process on its console. Every child ends by itself within a
//! minute. The child reports on a pipe, so no file or folder is made.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{PoisonError, mpsc};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, STATUS_CONTROL_C_EXIT, SetHandleInformation, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    COORD, CTRL_BREAK_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, ClosePseudoConsole, CreatePseudoConsole, GenerateConsoleCtrlEvent, GetConsoleProcessList, GetStdHandle, HPCON,
    STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use super::*;
use crate::spawn::SPAWNING;
use crate::windows::cmdline;

const ROLE: &str = "IRIS_INTERRUPT_ROLE";
const HELPER: &str = "windows::interrupt::tests::helper";
const BOUND: Duration = Duration::from_secs(20);
/// What `iris-proc` gives a browser tree to go.
const WORK: Duration = Duration::from_secs(3);
/// An end that is not waiting for anything is well inside this.
const PROMPT: Duration = Duration::from_secs(3);
const CTRL_C_EXIT: u32 = STATUS_CONTROL_C_EXIT as u32;

fn anonymous_pipe() -> (OwnedHandle, OwnedHandle) {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: two writable handles and no security attributes, so neither end is inheritable.
    assert_ne!(unsafe { CreatePipe(&raw mut read, &raw mut write, ptr::null(), 0) }, 0, "{}", io::Error::last_os_error());
    // SAFETY: two new handles, each owned once.
    unsafe { (OwnedHandle::from_raw_handle(read), OwnedHandle::from_raw_handle(write)) }
}

/// A child on a pseudo console of its own.
struct Run {
    process: OwnedHandle,
    console: Option<HPCON>,
    keys: File,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
    screen: Option<std::thread::JoinHandle<()>>,
    /// The read end of a standard error nobody reads.
    _unread: Option<OwnedHandle>,
}

impl Run {
    fn start(role: &str) -> Run {
        Run::start_with(role, 0)
    }

    fn start_with(role: &str, flags: u32) -> Run {
        let (console_in, keys) = anonymous_pipe();
        let (screen, console_out) = anonymous_pipe();
        let (report, report_in) = anonymous_pipe();
        let unread = role.starts_with("full-pipe").then(anonymous_pipe);
        let error: HANDLE = unread.as_ref().map_or(report_in.as_raw_handle(), |(_, write)| write.as_raw_handle());
        let input = File::open("NUL").expect("NUL");

        let mut console: HPCON = 0;
        let size = COORD { X: 80, Y: 25 };
        // SAFETY: two live pipe ends, which the console duplicates, and one writable handle.
        let made = unsafe { CreatePseudoConsole(size, console_in.as_raw_handle(), console_out.as_raw_handle(), 0, &raw mut console) };
        assert_eq!(made, 0, "no pseudo console");
        drop((console_in, console_out));
        // drained all along: the console must never wait for its reader
        let screen = std::thread::spawn(move || drop(io::copy(&mut File::from(screen), &mut io::sink())));

        let mut handles: Vec<HANDLE> = vec![input.as_raw_handle(), report_in.as_raw_handle(), error];
        handles.sort_unstable();
        handles.dedup();
        let mut size = 0;
        // SAFETY: the sizing call, which writes only `size`.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &raw mut size) };
        let mut storage = vec![0u64; size.div_ceil(8)];
        let list = storage.as_mut_ptr().cast();
        // SAFETY: `storage` holds `size` bytes, and what the list points to (`handles`, the console) outlives it. A pseudo
        // console is passed as the value itself, not as a pointer to it.
        unsafe {
            assert_ne!(InitializeProcThreadAttributeList(list, 2, 0, &raw mut size), 0);
            assert_ne!(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, console as *const _, size_of::<HPCON>(), ptr::null_mut(), ptr::null()), 0);
            assert_ne!(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, handles.as_ptr().cast(), size_of_val(&handles[..]), ptr::null_mut(), ptr::null()), 0);
        }

        let program = std::env::current_exe().expect("this program").into_os_string();
        let application: Vec<u16> = cmdline::units(&program).expect("a path").into_iter().chain([0]).collect();
        let args = ["--exact", HELPER, "--nocapture", "-q"].map(OsString::from);
        let mut line = cmdline::command_line(&program, &args).expect("a command line");
        let env = cmdline::environment(false, std::env::vars_os(), &[(OsStr::new(ROLE).to_owned(), Some(role.into()))]).expect("an environment").expect("changed");

        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = input.as_raw_handle();
        startup.StartupInfo.hStdOutput = report_in.as_raw_handle();
        startup.StartupInfo.hStdError = error;
        startup.lpAttributeList = list;
        let mut info = PROCESS_INFORMATION::default();
        {
            // the door's own lock: nothing else started through it may get a copy of these
            let _one = SPAWNING.lock().unwrap_or_else(PoisonError::into_inner);
            let inherit = |on: u32| {
                for &handle in &handles {
                    // SAFETY: a live handle.
                    assert_ne!(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, on) }, 0);
                }
            };
            inherit(HANDLE_FLAG_INHERIT);
            // SAFETY: the program, line (writable) and environment end in NULs and live past the call, as the list does.
            let ok = unsafe {
                CreateProcessW(application.as_ptr(), line.as_mut_ptr(), ptr::null(), ptr::null(), 1, flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT, env.as_ptr().cast(), ptr::null(), (&raw const startup).cast(), &raw mut info)
            };
            let failure = io::Error::last_os_error();
            inherit(0);
            // SAFETY: an initialized list, deleted once.
            unsafe { DeleteProcThreadAttributeList(list) };
            assert_ne!(ok, 0, "the child did not start: {failure}");
        }
        // SAFETY: two new handles of the call, each owned once. The thread's is closed at once.
        let (process, _) = unsafe { (OwnedHandle::from_raw_handle(info.hProcess), OwnedHandle::from_raw_handle(info.hThread)) };
        drop(report_in);

        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(File::from(report)).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Run { process, console: Some(console), keys: File::from(keys), lines, seen: Vec::new(), screen: Some(screen), _unread: unread.map(|(read, _)| read) }
    }

    /// Wait for the child to report `@word`. A child that ends or says nothing fails the test.
    fn told(&mut self, word: &str) {
        let mark = format!("@{word}");
        let end = Instant::now() + BOUND;
        while !self.seen.contains(&mark) {
            match self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(line) => self.seen.push(line),
                Err(e) => panic!("the child never said `{mark}` ({e}), it said: {:#?}", self.seen),
            }
        }
    }

    fn ctrl_c(&mut self) {
        self.keys.write_all(&[3]).expect("typed");
    }

    fn close(&mut self) {
        if let Some(console) = self.console.take() {
            // SAFETY: a console of `CreatePseudoConsole`, closed once. Its output is being drained.
            unsafe { ClosePseudoConsole(console) };
        }
    }

    fn running_after(&self, time: Duration) -> bool {
        // SAFETY: a live handle.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), time.as_millis() as u32) != WAIT_OBJECT_0 }
    }

    /// The child's exit code, and every line it reported.
    fn ended(&mut self, within: Duration) -> (u32, Vec<String>) {
        assert!(!self.running_after(within), "still running after {within:?}, it said: {:#?}", self.seen);
        let mut code = 0;
        // SAFETY: a live handle and one writable word.
        assert_ne!(unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) }, 0);
        while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(500)) {
            self.seen.push(line);
        }
        (code, self.seen.clone())
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if self.running_after(Duration::ZERO) {
            // SAFETY: a live handle of this test's own child.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 99) };
            let _ = self.running_after(BOUND);
        }
        self.close();
        if let Some(screen) = self.screen.take() {
            let _ = screen.join();
        }
    }
}

fn has(lines: &[String], word: &str) -> bool {
    lines.iter().any(|l| l.strip_prefix('@') == Some(word))
}

/// The child's report pipe, taken before anything can point its standard output elsewhere.
#[derive(Clone, Copy)]
struct Report(usize);

impl Report {
    fn say(self, word: &str) {
        // SAFETY: the standard output handle this process was started with, which nothing closes.
        let mut pipe = ManuallyDrop::new(unsafe { File::from_raw_handle(self.0 as HANDLE) });
        let _ = pipe.write_all(format!("\n@{word}\n").as_bytes());
    }
}

/// The cleanup thread, as `iris-proc` has it: wait, silence stdio, do the work, end.
fn watch(report: Report, silence: bool, work: impl FnOnce(Report) + Send + 'static) {
    let wake = wake_pipe().expect("a wake");
    std::thread::spawn(move || {
        if !wake.wait() {
            return report.say("woken-by-nothing");
        }
        if silence {
            silence_stdio();
        }
        report.say(if in_progress() { "taken" } else { "taken-but-not-in-progress" });
        work(report);
        die_as_taken()
    });
}

fn work_for(time: Duration) -> impl FnOnce(Report) + Send + 'static {
    move |report| {
        std::thread::sleep(time);
        report.say("done");
    }
}

fn raise_break() {
    // SAFETY: every process on the caller's console, which `helper` has seen to be this one alone.
    assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) }, 0, "{}", io::Error::last_os_error());
}

/// Fill standard error until a write to it blocks, on a thread that stays blocked.
fn fill_standard_error() {
    static WRITTEN: AtomicUsize = AtomicUsize::new(0);
    std::thread::spawn(|| {
        // SAFETY: the standard error handle this process was started with, which nothing closes.
        let mut pipe = ManuallyDrop::new(unsafe { File::from_raw_handle(GetStdHandle(STD_ERROR_HANDLE)) });
        while pipe.write_all(&[b'x'; 512]).is_ok() {
            WRITTEN.fetch_add(512, SeqCst);
        }
    });
    let mut before = usize::MAX;
    while before != WRITTEN.load(SeqCst) {
        before = WRITTEN.load(SeqCst);
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn sleep_a_while() -> ! {
    std::thread::sleep(Duration::from_secs(45));
    std::process::exit(3)
}

/// Not a test: the part a copy of this program plays when [`ROLE`] is set.
#[test]
fn helper() {
    let Ok(role) = std::env::var(ROLE) else { return };
    // SAFETY: reads this process's own standard handle.
    let report = Report(unsafe { GetStdHandle(STD_OUTPUT_HANDLE) } as usize);
    let mut pids = [0u32; 8];
    // SAFETY: the buffer holds the count given.
    let on_console = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 8) };
    if on_console != 1 || pids[0] != std::process::id() {
        report.say("not-on-a-console-of-its-own");
        std::process::exit(4);
    }
    if role != "disabled" {
        // whoever started the tests may have disabled ctrl-C, which is inherited
        // SAFETY: no routine: this only turns delivery of ctrl-C on.
        assert_ne!(unsafe { SetConsoleCtrlHandler(None, 0) }, 0);
    }
    match role.as_str() {
        "one" | "long" | "disabled" => {
            let _handler = Handler::install().expect("installed");
            watch(report, true, work_for(if role == "long" { Duration::from_secs(30) } else { Duration::from_millis(500) }));
            report.say("ready");
            if role == "disabled" {
                std::thread::sleep(Duration::from_secs(2));
                report.say(if in_progress() { "interrupted-while-disabled" } else { "not-interrupted" });
                // the control: the same keystroke does arrive here once delivery is on
                // SAFETY: as above.
                assert_ne!(unsafe { SetConsoleCtrlHandler(None, 0) }, 0);
                report.say("enabled");
            }
            sleep_a_while();
        }
        "termination" => {
            let _handler = Handler::install().expect("installed");
            let termination = Termination::install();
            assert!(!termination.is_empty());
            watch(report, true, work_for(WORK));
            report.say("ready");
            sleep_a_while();
        }
        "termination-ticks" => {
            let _termination = Termination::install();
            watch(report, true, |report| {
                for _ in 0..300 {
                    report.say("tick");
                    std::thread::sleep(Duration::from_millis(100));
                }
                report.say("done");
            });
            report.say("ready");
            sleep_a_while();
        }
        "break" => {
            let _termination = Termination::install();
            watch(report, true, |report| {
                // a repeat, as a second one during the work
                raise_break();
                std::thread::sleep(WORK);
                report.say("done");
            });
            report.say("ready");
            raise_break();
            sleep_a_while();
        }
        "break-without-termination" => {
            let _handler = Handler::install().expect("installed");
            watch(report, true, work_for(Duration::ZERO));
            report.say("ready");
            raise_break();
            sleep_a_while();
        }
        // no logoff or shutdown can be raised, so the routine is called as the system calls it
        "logoff" | "shutdown" => {
            let _termination = Termination::install();
            watch(report, true, work_for(Duration::from_secs(1)));
            let event = if role == "logoff" { CTRL_LOGOFF_EVENT } else { CTRL_SHUTDOWN_EVENT };
            std::thread::spawn(move || {
                // SAFETY: the routine takes the event alone.
                unsafe { on_termination(event) };
                report.say("the-handler-returned");
            });
            sleep_a_while();
        }
        "flag" => {
            let flag = Flag::install().expect("installed");
            assert!(!flag.taken());
            report.say("ready");
            let end = Instant::now() + BOUND;
            while !flag.taken() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(flag.taken(), "no ctrl-C");
            report.say("flag-taken");
            std::thread::sleep(Duration::from_secs(1));
            report.say("alive");
            std::process::exit(7);
        }
        "flag-dropped" | "handler-dropped" | "termination-dropped" => {
            wake_pipe().expect("a wake");
            match role.as_str() {
                "flag-dropped" => drop(Flag::install().expect("installed")),
                "handler-dropped" => drop(Handler::install().expect("installed")),
                _ => drop(Termination::install()),
            }
            report.say("ready");
            sleep_a_while();
        }
        "no-wake" => {
            let _handler = Handler::install().expect("installed");
            let _termination = Termination::install();
            report.say("ready");
            sleep_a_while();
        }
        "handler-dropped-first" | "termination-dropped-first" => {
            let handler = Handler::install().expect("installed");
            let termination = Termination::install();
            watch(report, true, work_for(Duration::from_millis(500)));
            let _kept: (Option<Handler>, Option<Termination>) = if role == "handler-dropped-first" {
                drop(handler);
                (None, Some(termination))
            } else {
                drop(termination);
                (Some(handler), None)
            };
            report.say("ready");
            sleep_a_while();
        }
        "full-pipe" | "full-pipe-not-silenced" => {
            let _handler = Handler::install().expect("installed");
            fill_standard_error();
            watch(report, role == "full-pipe", |report| {
                report.say("printing");
                eprintln!("a cleanup that prints to standard error");
                println!("and to standard output");
                let _ = catch_unwind(AssertUnwindSafe(|| panic!("a cleanup that fails")));
                report.say("done");
            });
            report.say("ready");
            sleep_a_while();
        }
        other => panic!("no such role: {other}"),
    }
}

#[test]
fn one_ctrl_c_runs_the_work_to_its_end_and_exits_as_ctrl_c_does() {
    let mut run = Run::start("one");
    run.told("ready");
    run.ctrl_c();
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(has(&said, "taken") && has(&said, "done"), "{said:#?}");
}

#[test]
fn a_second_ctrl_c_ends_the_process_at_once() {
    let mut run = Run::start("long");
    run.told("ready");
    run.ctrl_c();
    run.told("taken");
    assert!(run.running_after(Duration::from_millis(500)), "the first one is the cleanup's");
    run.ctrl_c();
    let (code, said) = run.ended(PROMPT);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(!has(&said, "done"), "{said:#?}");
}

#[test]
fn a_closed_console_waits_for_the_work_under_a_termination() {
    let mut run = Run::start("termination");
    run.told("ready");
    let closed = Instant::now();
    run.close();
    let (code, said) = run.ended(BOUND);
    assert!(has(&said, "done"), "ended after {:?} with {code:#010x}: {said:#?}", closed.elapsed());
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
}

#[test]
fn a_close_during_the_cleanup_of_a_ctrl_c_waits_for_it() {
    let mut run = Run::start("termination");
    run.told("ready");
    run.ctrl_c();
    run.told("taken");
    run.close();
    let (code, said) = run.ended(BOUND);
    assert!(has(&said, "done"), "{code:#010x} {said:#?}");
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
}

/// What Windows allows: `SPI_GETHUNGAPPTIMEOUT`, 5 seconds unless the machine says otherwise. The lower bound is what
/// `iris-proc` needs.
#[test]
fn the_time_after_a_close_is_limited_and_long_enough() {
    let mut run = Run::start("termination-ticks");
    run.told("ready");
    let closed = Instant::now();
    run.close();
    let (code, said) = run.ended(BOUND);
    let lived = closed.elapsed();
    println!("after a close the process lived {lived:?}, {} ticks, exit {code:#010x}", said.iter().filter(|l| *l == "@tick").count());
    assert!(!has(&said, "done"), "no limit within 30 s: {said:#?}");
    assert!(lived > WORK, "only {lived:?}");
}

#[test]
fn without_a_termination_a_close_keeps_its_default_action() {
    let mut run = Run::start("long");
    run.told("ready");
    run.close();
    let (code, said) = run.ended(PROMPT);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(!has(&said, "taken"), "{said:#?}");
}

#[test]
fn a_ctrl_break_runs_the_work_under_a_termination_and_a_repeat_is_ignored() {
    let mut run = Run::start("break");
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(has(&said, "taken") && has(&said, "done"), "{said:#?}");
}

#[test]
fn without_a_termination_a_ctrl_break_keeps_its_default_action() {
    let mut run = Run::start("break-without-termination");
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(has(&said, "ready") && !has(&said, "taken"), "{said:#?}");
}

#[test]
fn logoff_and_shutdown_hold_the_handler_until_the_work_ends() {
    for role in ["logoff", "shutdown"] {
        let mut run = Run::start(role);
        let (code, said) = run.ended(BOUND);
        assert_eq!(code, CTRL_C_EXIT, "{role}: {code:#010x} {said:#?}");
        assert!(has(&said, "done") && !has(&said, "the-handler-returned"), "{role}: {said:#?}");
    }
}

#[test]
fn a_flag_survives_ctrl_c_and_the_process_ends_with_its_own_code() {
    let mut run = Run::start("flag");
    run.told("ready");
    run.ctrl_c();
    run.told("flag-taken");
    run.ctrl_c();
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, 7, "{code:#010x} {said:#?}");
    assert!(has(&said, "alive"), "{said:#?}");
}

#[test]
fn a_dropped_flag_or_handler_leaves_ctrl_c_its_default_action() {
    for role in ["flag-dropped", "handler-dropped"] {
        let mut run = Run::start(role);
        run.told("ready");
        run.ctrl_c();
        let (code, said) = run.ended(PROMPT);
        assert_eq!(code, CTRL_C_EXIT, "{role}: {code:#010x} {said:#?}");
    }
}

#[test]
fn a_dropped_termination_leaves_a_close_its_default_action() {
    let mut run = Run::start("termination-dropped");
    run.told("ready");
    run.close();
    let (code, said) = run.ended(PROMPT);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
}

/// With nothing to wake there is nobody to run a cleanup, so the routines take nothing.
#[test]
fn without_a_wake_every_event_keeps_its_default_action() {
    for close in [false, true] {
        let mut run = Run::start("no-wake");
        run.told("ready");
        if close { run.close() } else { run.ctrl_c() }
        let (code, said) = run.ended(PROMPT);
        assert_eq!(code, CTRL_C_EXIT, "close {close}: {code:#010x} {said:#?}");
    }
}

#[test]
fn a_handler_and_a_termination_drop_in_either_order() {
    // the handler is gone: a close is still the termination's, a ctrl-C has its default action
    let mut run = Run::start("handler-dropped-first");
    run.told("ready");
    run.close();
    let (_, said) = run.ended(BOUND);
    assert!(has(&said, "done"), "{said:#?}");
    let mut run = Run::start("handler-dropped-first");
    run.told("ready");
    run.ctrl_c();
    let (_, said) = run.ended(PROMPT);
    assert!(!has(&said, "taken"), "{said:#?}");
    // the termination is gone: the other way round
    let mut run = Run::start("termination-dropped-first");
    run.told("ready");
    run.ctrl_c();
    let (_, said) = run.ended(BOUND);
    assert!(has(&said, "done"), "{said:#?}");
    let mut run = Run::start("termination-dropped-first");
    run.told("ready");
    run.close();
    let (_, said) = run.ended(PROMPT);
    assert!(!has(&said, "taken"), "{said:#?}");
}

#[test]
fn a_process_started_with_ctrl_c_disabled_is_not_interrupted_with_the_handler_installed() {
    // a new process group is started with ctrl-C disabled
    let mut run = Run::start_with("disabled", CREATE_NEW_PROCESS_GROUP);
    run.told("ready");
    run.ctrl_c();
    run.told("enabled");
    assert!(has(&run.seen, "not-interrupted"), "{:#?}", run.seen);
    run.ctrl_c();
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(has(&said, "done"), "{said:#?}");
}

#[test]
fn a_cleanup_that_prints_or_panics_cannot_hang_the_exit_on_a_full_pipe() {
    // the control: the pipe really is full, so without the silencing the cleanup never ends
    let mut run = Run::start("full-pipe-not-silenced");
    run.told("ready");
    run.ctrl_c();
    run.told("printing");
    assert!(run.running_after(PROMPT), "the pipe was not full: {:#?}", run.seen);
    drop(run);
    let mut run = Run::start("full-pipe");
    run.told("ready");
    run.ctrl_c();
    let (code, said) = run.ended(BOUND);
    assert_eq!(code, CTRL_C_EXIT, "{code:#010x} {said:#?}");
    assert!(has(&said, "done"), "{said:#?}");
}
