//! A process whose reads FAIL is not a process that is gone: nothing is removed, dropped, signalled or reported as ended because of
//! it. The Linux reader never answers `Err`, so every case here is a fake that refuses a read.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs;
use std::time::Duration;

use common::*;
use iris_state::contain::{ArtifactsRoot, TempRoot};
use iris_state::doors::Doors;
use iris_state::identity::{Observed, Procs};
use iris_state::json::loads;
use iris_state::orphans;
use iris_state::registry::Store;
use iris_state::servers::{self, ServerKind};
use iris_state::session::{holder_is_dead, holder_is_live, SessionKind};
use iris_state::teardown::{teardown, SignalError, Signals, TeardownState, Waits};
use iris_verdict::Value;

const BOOT: &str = "boot-one";
const EXE: &str = "/opt/x/chrome-headless-shell";

fn value(text: &str) -> Value {
    loads(text.as_bytes()).unwrap()
}

fn session(s: &Scratch, dir: &str, pgid: &str) -> String {
    format!(
        "{{\"pid\": 100, \"pgid\": {pgid}, \"exe\": \"{EXE}\", \"starttime\": 5000, \"url\": \"u\", \"user_data_dir\": \"{dir}\", \"artifact_dir\": \"{}\", \
         \"opened_at\": 1.0, \"deadline\": 9999999999.0, \"ttl\": 600, \"holder\": null}}",
        s.path("artifacts/s100").display()
    )
}

/// A scratch temp directory, a profile directory in it, and a live browser (pid 100) on that directory.
fn live_browser(name: &str) -> (Scratch, String, FakeProcs) {
    let s = Scratch::new(name);
    let dir = s.text("tmp/iris-session-100");
    fs::create_dir_all(&dir).unwrap();
    let procs = FakeProcs::with_boot(BOOT);
    procs.add_browser(100, EXE, 5000, 100, &dir);
    (s, dir, procs)
}

#[test]
fn the_orphan_sweep_keeps_a_directory_whose_creator_could_not_be_read() {
    let s = Scratch::new("unreadable-sweep");
    // the directory of a session whose opener is pid 200, not yet in the registry
    let dir = s.path("tmp/iris-session-p200t7000-live");
    fs::create_dir_all(&dir).unwrap();
    let procs = FakeProcs::with_boot(BOOT);
    procs.add(200, "/usr/bin/iris", 7000, 200);
    procs.refuse(200);
    let done = orphans::sweep(&TempRoot::new(&s.text("tmp")).unwrap(), &procs, &[]);
    assert!(dir.is_dir(), "removed on the strength of a read that failed");
    assert!(done.swept.is_empty(), "{:?}", done.swept);
}

#[test]
fn a_reap_keeps_a_session_that_could_not_be_read_as_held_and_keeps_its_profile() {
    let (s, dir, procs) = live_browser("unreadable-reap");
    procs.refuse(100);
    let file = s.text("sessions.json");
    fs::write(&file, format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{\"s100\": {}}}}}", session(&s, &dir, "100"))).unwrap();
    let kind = SessionKind::new(&procs, TempRoot::new(&s.text("tmp")).unwrap(), ArtifactsRoot::beside(&file));
    let store = Store::new(&file, &kind, &procs);
    let wrote = store.update(|_| {});
    assert!(wrote.persisted);
    assert!(std::path::Path::new(&dir).is_dir(), "the profile of a browser nobody could read was removed");
    assert!(kind.released().is_empty(), "{:?}", kind.released());
    let view = store.read();
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (0, 1));
}

#[test]
fn a_teardown_does_not_report_a_process_it_could_not_read_as_ended() {
    let (s, dir, procs) = live_browser("unreadable-teardown");
    procs.refuse(100);
    let signals = RecordingSignals::new(&procs, true, true);
    // with and without a recorded group: neither may read the silence as gone
    for pgid in ["100", "null"] {
        let out = teardown(&value(&session(&s, &dir, pgid)), &procs, &signals, Waits::default());
        assert_eq!(out.state, TeardownState::IdentityUnconfirmed, "pgid {pgid}");
        assert!(out.unread && out.note.is_some_and(|n| n.contains("could not read pid 100")));
    }
    assert!(signals.log.borrow().is_empty(), "{:?}", signals.log.borrow());
}

/// SIGTERM is sent, and from then on the pid cannot be read.
struct RefusesAfterTerm<'a> {
    procs: &'a FakeProcs,
    kills: Cell<u32>,
}

impl Signals for RefusesAfterTerm<'_> {
    fn term(&self, pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        self.procs.refuse(pid);
        Ok(())
    }

    fn kill(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        self.kills.set(self.kills.get() + 1);
        Ok(())
    }
}

#[test]
fn a_process_that_cannot_be_read_after_sigterm_is_neither_ended_nor_killed() {
    // without a recorded group the pid is asked, with one the group is
    for pgid in ["null", "100"] {
        let (s, dir, procs) = live_browser("unreadable-after-term");
        let signals = RefusesAfterTerm { procs: &procs, kills: Cell::new(0) };
        let waits = Waits { timeout: Duration::from_millis(50), poll: Duration::from_millis(5) };
        let out = teardown(&value(&session(&s, &dir, pgid)), &procs, &signals, waits);
        assert_eq!((out.state, out.unread), (TeardownState::StillRunning, true), "pgid {pgid}");
        assert_eq!(signals.kills.get(), 0, "pgid {pgid}: a SIGKILL was sent because a read failed");
    }
}

/// The group reads answer what the script says, one entry a look (`None` is a refusal), and the last entry from then on.
struct ScriptedGroup<'a> {
    inner: &'a FakeProcs,
    looks: RefCell<VecDeque<Option<bool>>>,
}

impl Procs for ScriptedGroup<'_> {
    fn observe(&self, pid: u32) -> std::io::Result<Option<Observed>> {
        self.inner.observe(pid)
    }

    fn exe_of(&self, pid: u32) -> std::io::Result<Option<String>> {
        self.inner.exe_of(pid)
    }

    fn starttime_of(&self, pid: u32) -> std::io::Result<Option<u64>> {
        self.inner.starttime_of(pid)
    }

    fn is_alive(&self, pid: u32) -> std::io::Result<bool> {
        self.inner.is_alive(pid)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        self.inner.getpgid(pid)
    }

    fn group_alive(&self, _pgid: u32) -> std::io::Result<bool> {
        let mut looks = self.looks.borrow_mut();
        let look = if looks.len() > 1 { looks.pop_front().unwrap() } else { looks[0] };
        look.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn boot_id(&self) -> Option<String> {
        self.inner.boot_id()
    }
}

/// A teardown of the live browser whose group reads follow `looks`: the state, the note and the SIGKILLs sent.
fn scripted_teardown(name: &str, looks: &[Option<bool>]) -> (TeardownState, Option<String>, usize) {
    let (s, dir, procs) = live_browser(name);
    let signals = RecordingSignals::new(&procs, false, false);
    let scripted = ScriptedGroup { inner: &procs, looks: RefCell::new(looks.iter().copied().collect()) };
    let waits = Waits { timeout: Duration::from_millis(500), poll: Duration::from_millis(1) };
    let out = teardown(&value(&session(&s, &dir, "100")), &scripted, &signals, waits);
    let kills = signals.log.borrow().iter().filter(|(what, _, _)| what == "kill").count();
    (out.state, out.note, kills)
}

#[test]
fn a_group_read_that_fails_and_then_works_is_judged_by_the_answer() {
    let (state, _, kills) = scripted_teardown("unreadable-then-gone", &[None, None, Some(false)]);
    assert_eq!((state, kills), (TeardownState::Terminated, 0));
    // seen alive at the end of the wait: the ordinary SIGKILL, and the ordinary answer for a group that outlives it
    let (state, note, kills) = scripted_teardown("unreadable-then-alive", &[None, None, Some(true)]);
    assert_eq!((state, note, kills), (TeardownState::StillRunning, None, 1));
}

#[test]
fn a_group_read_that_works_and_then_fails_sends_no_sigkill() {
    let (state, note, kills) = scripted_teardown("readable-then-unreadable", &[Some(true), None]);
    assert_eq!((state, kills), (TeardownState::StillRunning, 0));
    assert!(note.is_some_and(|n| n.contains("could not read")));
}

/// From the SIGKILL on, the pid cannot be read.
struct RefusesAfterKill<'a>(&'a FakeProcs);

impl Signals for RefusesAfterKill<'_> {
    fn term(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        Ok(())
    }

    fn kill(&self, pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        self.0.refuse(pid);
        Ok(())
    }
}

#[test]
fn a_group_that_cannot_be_read_after_sigkill_is_not_reported_as_killed() {
    let (s, dir, procs) = live_browser("unreadable-after-kill");
    let waits = Waits { timeout: Duration::from_millis(50), poll: Duration::from_millis(5) };
    let out = teardown(&value(&session(&s, &dir, "100")), &procs, &RefusesAfterKill(&procs), waits);
    assert_eq!(out.state, TeardownState::StillRunning);
    assert!(out.unread && out.note.is_some_and(|n| n.contains("could not read")));
}

#[test]
fn a_gone_leader_whose_group_could_not_be_read_is_not_already_gone() {
    let (s, dir, procs) = live_browser("unreadable-orphan-group");
    procs.remove(100);
    procs.add(101, EXE, 5001, 100);
    procs.refuse(101);
    let signals = RecordingSignals::new(&procs, true, true);
    let out = teardown(&value(&session(&s, &dir, "100")), &procs, &signals, Waits::default());
    assert_eq!(out.state, TeardownState::IdentityUnconfirmed);
    assert!(out.unread && out.note.is_some_and(|n| n.contains("could not read")));
    assert!(signals.log.borrow().is_empty());
}

#[test]
fn a_holder_that_could_not_be_read_is_not_dead() {
    let procs = FakeProcs::with_boot(BOOT);
    procs.refuse(300);
    let holder = value("{\"kind\": \"cli\", \"pid\": 300, \"starttime\": 9}");
    assert!(holder_is_live(Some(&holder), &procs));
    assert!(!holder_is_dead(Some(&holder), &procs));
}

#[test]
fn a_server_record_that_could_not_be_read_is_held_and_never_replaced() {
    let s = Scratch::new("unreadable-server");
    let file = s.text("servers.json");
    let rec = |pid: u32| format!("{{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"/bin/sh\", \"starttime\": 100, \"port\": 3000, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null}}");
    fs::write(&file, format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"servers\": {{\"app\": {}}}}}", rec(10))).unwrap();
    let procs = FakeProcs::with_boot(BOOT);
    procs.add_server(10, "/bin/sh", 100, 10, "npm run dev");
    let kind = ServerKind { procs: &procs };
    let store = Store::new(&file, &kind, &procs);
    let mut confirmed_before = store.read().registry;
    assert_eq!(confirmed_before.records().len(), 1, "the premise: it confirms while it can be read");
    procs.refuse(10);
    let view = store.read();
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (0, 1));
    // a view taken while the read still worked: the start that follows goes beside the record, never over it
    let key = servers::place(&mut confirmed_before, "app", &value(&rec(11)), &procs);
    assert_eq!(key, "app#11");
}

/// The default `observe` of an implementation that has only the separate reads; `true` hides the group.
struct Bare<'a>(&'a FakeProcs, bool);

impl Procs for Bare<'_> {
    fn exe_of(&self, pid: u32) -> std::io::Result<Option<String>> {
        self.0.exe_of(pid)
    }

    fn starttime_of(&self, pid: u32) -> std::io::Result<Option<u64>> {
        self.0.starttime_of(pid)
    }

    fn is_alive(&self, pid: u32) -> std::io::Result<bool> {
        self.0.is_alive(pid)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        if self.1 { None } else { self.0.getpgid(pid) }
    }

    fn group_alive(&self, pgid: u32) -> std::io::Result<bool> {
        self.0.group_alive(pgid)
    }

    fn boot_id(&self) -> Option<String> {
        self.0.boot_id()
    }
}

#[test]
fn the_default_reads_pass_a_refusal_on_and_keep_gone_apart_from_it() {
    let procs = FakeProcs::with_boot(BOOT);
    procs.refuse(10);
    let bare = Bare(&procs, false);
    assert!(bare.observe(10).is_err() && bare.running_start(10).is_err());
    assert_eq!(bare.observe(11).unwrap(), None::<Observed>);
    assert_eq!(bare.running_start(11).unwrap(), None);
}

/// Refuses the `observe` calls numbered in `refuse` (from 1) and answers every other, with no process from call `ends_at` on.
struct RefusesOnCalls<'a> {
    inner: &'a FakeProcs,
    refuse: &'a [u32],
    ends_at: u32,
    calls: Cell<u32>,
}

impl Procs for RefusesOnCalls<'_> {
    fn observe(&self, pid: u32) -> std::io::Result<Option<Observed>> {
        self.calls.set(self.calls.get() + 1);
        if self.refuse.contains(&self.calls.get()) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        if self.calls.get() >= self.ends_at {
            return Ok(None);
        }
        self.inner.observe(pid)
    }

    fn exe_of(&self, pid: u32) -> std::io::Result<Option<String>> {
        self.inner.exe_of(pid)
    }

    fn starttime_of(&self, pid: u32) -> std::io::Result<Option<u64>> {
        self.inner.starttime_of(pid)
    }

    fn is_alive(&self, pid: u32) -> std::io::Result<bool> {
        self.inner.is_alive(pid)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        self.inner.getpgid(pid)
    }

    fn group_alive(&self, pgid: u32) -> std::io::Result<bool> {
        self.inner.group_alive(pgid)
    }

    fn boot_id(&self) -> Option<String> {
        self.inner.boot_id()
    }
}

/// What a close (or a server stop) says when the reads numbered in `refuse` fail: the read that judges the record is the first.
fn door_answer(s: &Scratch, procs: &FakeProcs, refuse: &[u32], stop_server: bool) -> (String, String) {
    door_answer_ending(s, procs, refuse, u32::MAX, stop_server)
}

fn door_answer_ending(s: &Scratch, procs: &FakeProcs, refuse: &[u32], ends_at: u32, stop_server: bool) -> (String, String) {
    let flaky = RefusesOnCalls { inner: procs, refuse, ends_at, calls: Cell::new(0) };
    let signals = RecordingSignals::new(procs, true, true);
    let now = || 100.0;
    let doors = Doors::new(&s.text("sessions.json"), &s.text("servers.json"), TempRoot::new(&s.text("tmp")).unwrap(), &flaky, &signals, &now);
    let answer = if stop_server { doors.servers_stop("app") } else { doors.close_session("s100") };
    assert!(signals.log.borrow().is_empty(), "{:?}", signals.log.borrow());
    (answer.state, answer.reason)
}

/// A live browser with its record filed.
fn recorded_browser(name: &str) -> (Scratch, FakeProcs) {
    let (s, dir, procs) = live_browser(name);
    fs::write(s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{\"s100\": {}}}}}", session(&s, &dir, "100"))).unwrap();
    (s, procs)
}

#[test]
fn a_close_after_a_failed_read_does_not_blame_the_command_line() {
    let (s, procs) = recorded_browser("unreadable-close-words");
    for (refuse, said) in [(&[1][..], "run it again"), (&[1, 3][..], "could not read pid 100")] {
        let (state, reason) = door_answer(&s, &procs, refuse, false);
        assert_eq!(state, "identity-unconfirmed");
        assert!(reason.contains(said) && !reason.contains("command line"), "{refuse:?}: {reason}");
    }
}

/// A live dev server with its record filed.
fn recorded_server(name: &str) -> (Scratch, FakeProcs) {
    let s = Scratch::new(name);
    fs::create_dir_all(s.path("tmp")).unwrap();
    let procs = FakeProcs::with_boot(BOOT);
    procs.add_server(10, "/bin/sh", 100, 10, "npm run dev");
    let record = "{\"pid\": 10, \"pgid\": 10, \"exe\": \"/bin/sh\", \"starttime\": 100, \"port\": 3000, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null}";
    fs::write(s.path("servers.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"servers\": {{\"app\": {record}}}}}")).unwrap();
    (s, procs)
}

#[test]
fn a_server_stop_after_a_failed_read_does_not_blame_the_command_line() {
    let (s, procs) = recorded_server("unreadable-stop-words");
    for (refuse, said) in [(&[1][..], "run it again"), (&[1, 3][..], "could not read pid 10")] {
        let (state, reason) = door_answer(&s, &procs, refuse, true);
        assert_eq!(state, "identity-unconfirmed");
        assert!(reason.contains(said) && !reason.contains("command line"), "{refuse:?}: {reason}");
    }
}

#[test]
fn a_start_promoted_over_its_held_record_leaves_one_record() {
    let s = Scratch::new("unreadable-promote");
    let file = s.text("servers.json");
    let rec = |state: &str| format!("{{\"pid\": 10, \"pgid\": 10, \"exe\": \"/bin/sh\", \"starttime\": 100, \"port\": 3000, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null{state}}}");
    fs::write(&file, format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"servers\": {{\"app\": {}}}}}", rec(", \"state\": \"starting\""))).unwrap();
    let procs = FakeProcs::with_boot(BOOT);
    procs.add_server(10, "/bin/sh", 100, 10, "npm run dev");
    procs.refuse(10);
    let kind = ServerKind { procs: &procs };
    let store = Store::new(&file, &kind, &procs);
    let wrote = store.update(|data| {
        assert_eq!(servers::place(data, "app", &value(&rec("")), &procs), "app");
    });
    assert!(wrote.persisted);
    procs.refused.borrow_mut().clear();
    let view = store.read().registry;
    assert_eq!(view.listed(), vec![("app".to_string(), value(&rec("")))]);
}

#[test]
fn a_running_process_whose_group_could_not_be_read_is_unread_and_not_a_mismatch() {
    let (s, dir, procs) = live_browser("unreadable-no-group");
    let signals = RecordingSignals::new(&procs, true, true);
    let out = teardown(&value(&session(&s, &dir, "100")), &Bare(&procs, true), &signals, Waits::default());
    assert_eq!((out.state, out.unread), (TeardownState::IdentityUnconfirmed, true));
    assert!(out.note.as_deref().is_some_and(|n| n.contains("could not read the group of pid 100")), "{:?}", out.note);
    assert!(signals.log.borrow().is_empty());
}

#[test]
fn a_close_judges_the_browser_from_the_one_observation_it_has() {
    // the judge's read is refused, and so is any read after the door's second look
    let (s, procs) = recorded_browser("unreadable-close-once");
    let (state, reason) = door_answer(&s, &procs, &[1, 4], false);
    assert_eq!(state, "identity-unconfirmed");
    assert!(reason.contains("run it again") && !reason.contains("command line"), "{reason}");
}

#[test]
fn a_door_does_not_describe_a_process_that_has_ended() {
    // refused for the judge, running for the teardown, gone at the door's second look
    for ((s, procs), stop_server, pid) in [(recorded_browser("unreadable-close-ended"), false, 100), (recorded_server("unreadable-stop-ended"), true, 10)] {
        let (state, reason) = door_answer_ending(&s, &procs, &[1], 3, stop_server);
        assert_eq!(state, "identity-unconfirmed");
        assert!(reason.contains(&format!("pid {pid} has ended")) && !reason.contains("command line"), "{reason}");
    }
}
