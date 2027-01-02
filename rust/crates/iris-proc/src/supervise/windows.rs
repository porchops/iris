//! The Windows half of the supervised child. A child is in a job object of its own from the call that makes it, so there are no
//! process groups or signals: ending the tree is ending the job ([`iris_os::spawn::Held::kill_tree_and_wait`]).
//!
//! **There is no gentle step.** Nothing asks a process to leave, so `terminate`'s `grace` is not used: there is nothing to give
//! time to, and `terminate`, `kill` and the drop all end the job at once and wait up to [`KILL_WAIT`] for every process in it.
//! A child iris stops is [`Ended::Killed`], never [`Ended::Terminated`]. A caller that wants a child to leave by itself asks it
//! and waits with [`Supervised::wait_exit`] first.
//!
//! **A leader that has exited is not the tree.** Its job is kept until the tree is seen gone, so `try_wait` and `wait` do not
//! end the guard's hold as they do on Linux, where they reap: a later teardown or the drop still ends what the leader started.
//!
//! **A tree that would not go** is [`Ended::NotGone`], and the guard keeps the child, so it can be asked again. A start that
//! fails after the child exists says the same with [`SpawnError::NotGone`].
//!
//! **Dropping the last handle.** A [`Lifetime::DiesWithParent`] job ends its tree when its last handle closes, so the `Child`
//! that [`Supervised::leave_running`] gives back ends the tree when it is dropped. A [`Lifetime::Detached`] one lives on.

use std::ffi::OsString;
use std::io;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitStatus;
use std::time::Duration;

use iris_os::spawn::{Child, Command, Containment, Held, NotGone};

use super::{panicked, Armed, Ended, Exit, Identity, Lifetime, Limits, SpawnError, Spec, Supervised, INTERRUPT_WAIT, KILL_WAIT};
use crate::snapshot::{self, Snapshot};

/// How long a child whose identity could not be read is given to show that it was leaving anyway: Windows stops giving an ending
/// process's image path a little before it says the process has ended.
const EXITING: Duration = Duration::from_millis(250);

impl Spec {
    fn new(program: OsString, lifetime: Lifetime) -> Spec {
        Spec { program, lifetime, keep_handles: Vec::new(), limits: None, clean_env: false }
    }

    /// A browser: its own job, which ends with this process.
    #[must_use]
    pub fn browser(program: impl Into<OsString>) -> Spec {
        Spec::new(program.into(), Lifetime::DiesWithParent)
    }

    /// A dev server: its own job, and it stays up after this process exits.
    #[must_use]
    pub fn dev_server(program: impl Into<OsString>) -> Spec {
        Spec::new(program.into(), Lifetime::Detached)
    }

    /// A tool iris runs for one job and then ends: like a browser, under `limits`, with exactly the environment `configure` sets.
    /// `program` is an absolute path to an `.exe`.
    #[must_use]
    pub fn tool(program: impl Into<OsString>, limits: Limits) -> Spec {
        Spec { limits: Some(limits), clean_env: true, ..Spec::new(program.into(), Lifetime::DiesWithParent) }
    }

    /// Handles that the child gets (see [`Spec::keep_handles`]).
    #[must_use]
    pub fn keeping(mut self, handles: Vec<OwnedHandle>) -> Spec {
        self.keep_handles = handles;
        self
    }
}

pub(super) fn start(spec: &Spec, configure: impl FnOnce(&mut Command)) -> io::Result<Child> {
    let keep: Vec<_> = spec.keep_handles.iter().map(AsHandle::as_handle).collect();
    let what = Containment { program: &spec.program, lifetime: spec.lifetime, keep_handles: &keep, limits: spec.limits };
    iris_os::spawn::spawn(&what, |cmd| {
        if spec.clean_env {
            cmd.env_clear();
        }
        configure(cmd);
    })
}

/// The identity of a child just started. One that has already exited has none (Linux still reads the start time of its zombie;
/// nothing here gives that of an exited process). A read that failed is an error, unless the held handle then says it exited.
fn identity_from(read: io::Result<Option<Snapshot>>, exited: impl FnOnce() -> io::Result<bool>) -> io::Result<Identity> {
    let gone = Identity { exe: None, starttime: None };
    match read {
        Ok(Some(seen)) => Ok(Identity { exe: seen.exe, starttime: Some(seen.starttime) }),
        Ok(None) => Ok(gone),
        Err(e) => match exited() {
            Ok(true) => Ok(gone),
            _ => Err(e),
        },
    }
}

pub(super) fn identify(pid: u32, held: &Held) -> Result<Identity, SpawnError> {
    identity_from(snapshot::read(pid), || held.wait_exit(EXITING)).map_err(SpawnError::Unheld)
}

/// What an interrupt does to a browser's tree. The process is ending, so there is nobody to tell about a tree that stayed.
pub(super) fn end_on_interrupt(held: Held) {
    let _ = held.kill_tree_and_wait(INTERRUPT_WAIT);
}

/// Take up a child that has started. When that fails, with an error or a panic, its tree is ended here and not by the guard's
/// drop, so that the error can say whether it was seen gone.
pub(super) fn kept<T>(armed: &mut Armed, take_up: impl FnOnce(&Child) -> Result<T, SpawnError>) -> Result<T, SpawnError> {
    let child = armed.0.as_ref().expect("armed");
    let failure = match catch_unwind(AssertUnwindSafe(|| take_up(child))) {
        Ok(Ok(taken)) => return Ok(taken),
        Ok(Err(failure)) => failure,
        Err(payload) => panicked(payload.as_ref()),
    };
    let child = armed.0.take().expect("armed");
    match Held::new(&child).map_err(NotGone::Unknown).and_then(|held| held.kill_tree_and_wait(KILL_WAIT)) {
        Ok(()) => Err(failure),
        Err(tree) => Err(SpawnError::NotGone { reason: Box::new(failure), left: left(&tree) }),
    }
}

/// How many processes a tree that stayed still had, `None` when that could not be told.
fn left(tree: &NotGone) -> Option<u32> {
    match tree {
        NotGone::Left(left) => Some(*left),
        NotGone::Unknown(_) => None,
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            let _ = Held::new(&child).map(|held| held.kill_tree_and_wait(KILL_WAIT));
        }
    }
}

/// What a teardown is reported as: only a tree seen gone is a clean one.
fn ended(leader_had_exited: bool, tree: Result<(), NotGone>) -> Ended {
    match tree {
        Ok(()) if leader_had_exited => Ended::AlreadyExited,
        Ok(()) => Ended::Killed,
        Err(tree) => Ended::NotGone { left: left(&tree) },
    }
}

impl Supervised {
    /// The leader's status if it has exited, without waiting. What it started may still run.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.as_mut().map_or(Ok(None), Child::try_wait)
    }

    /// Wait for the leader (not what it started) to exit.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.as_mut().map_or_else(|| Ok(iris_os::spawn::exit_success()), Child::wait)
    }

    /// End the whole tree and wait for it. `_grace` is not used (see the module).
    pub fn terminate(&mut self, _grace: Duration) -> io::Result<Exit> {
        self.kill()
    }

    /// End the whole tree and wait for it. `Ok` does not mean that it is gone: [`Exit::how`] says.
    pub fn kill(&mut self) -> io::Result<Exit> {
        if self.child.is_none() {
            return Ok(Exit { how: Ended::AlreadyExited, status: None });
        }
        // a leader that cannot be asked about is taken to be running
        let had_exited = self.held.wait_exit(Duration::ZERO).unwrap_or(false);
        let tree = self.held.kill_tree_and_wait(KILL_WAIT);
        Ok(self.settle(had_exited, tree))
    }

    /// The report of a teardown. The child is let go of only when its tree was seen gone.
    fn settle(&mut self, leader_had_exited: bool, tree: Result<(), NotGone>) -> Exit {
        let status = self.child.as_mut().and_then(|child| child.try_wait().ok().flatten());
        if tree.is_ok() {
            self.child = None;
        }
        Exit { how: ended(leader_had_exited, tree), status }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervise::spawn_core;
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use windows_sys::Win32::Security::{ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl, InitializeSecurityDescriptor, SECURITY_DESCRIPTOR, SetKernelObjectSecurity, SetSecurityDescriptorDacl};
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess};

    const ROLE: &str = "IRIS_SUPERVISE_ROLE";
    const AS_HELPER: [&str; 4] = ["--exact", "supervise::windows::tests::helper", "--nocapture", "-q"];

    /// Put an empty access list on this process, so that nobody can open it again.
    fn deny_all_access() {
        let mut list = ACL::default();
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let at = (&raw mut descriptor).cast();
        // SAFETY: a list and a descriptor of the sizes given, which outlive the last call, and this process's pseudo-handle.
        unsafe {
            assert_ne!(InitializeAcl(&raw mut list, size_of::<ACL>() as u32, ACL_REVISION), 0);
            assert_ne!(InitializeSecurityDescriptor(at, 1), 0);
            assert_ne!(SetSecurityDescriptorDacl(at, 1, &raw const list, 0), 0);
            assert_ne!(SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, at), 0, "{}", io::Error::last_os_error());
        }
    }

    /// Not a test: the part a copy of this program plays when [`ROLE`] is set. Each ends by itself within a minute.
    #[test]
    fn helper() {
        let Ok(role) = std::env::var(ROLE) else { return };
        if role == "above-a-denier" {
            let me = std::env::current_exe().expect("this program");
            let _denier = std::process::Command::new(me).args(AS_HELPER).env(ROLE, "denier").stdin(Stdio::inherit()).stdout(Stdio::inherit()).creation_flags(CREATE_NO_WINDOW).spawn().expect("a grandchild");
        } else {
            println!("@below {}", std::process::id());
            io::stdin().read_line(&mut String::new()).expect("told");
            deny_all_access();
            println!("@denied .");
        }
        std::thread::sleep(Duration::from_secs(45));
        std::process::exit(0);
    }

    fn told(out: &mut impl BufRead, mark: &str) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(out.read_line(&mut line).expect("the helper's output") > 0, "the helper ended before `{mark}`");
            if let Some(at) = line.find(mark) {
                return line[at + mark.len()..].trim().to_string();
            }
        }
    }

    /// A started child, not yet taken up, whose grandchild cannot be opened; and the hold on the grandchild taken before that.
    fn above_a_denier() -> (Armed, crate::pin::Pinned) {
        let spec = Spec::dev_server(std::env::current_exe().expect("this program"));
        let mut child = start(&spec, |c| {
            c.args(AS_HELPER).env(ROLE, "above-a-denier").stdin(iris_os::spawn::Stdio::piped()).stdout(iris_os::spawn::Stdio::piped());
        })
        .expect("spawn");
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        let pid = told(&mut out, "@below ").parse().expect("a number");
        let pinned = crate::pin::pin(pid).expect("it runs");
        child.stdin.as_mut().expect("piped").write_all(b"go\n").expect("told");
        told(&mut out, "@denied ");
        assert!(crate::snapshot::read(pid).is_err(), "the control: it cannot be opened now");
        (Armed(Some(child)), pinned)
    }

    type Failing = fn(&Child) -> Result<(), SpawnError>;

    const UNHELD: Failing = |_| Err(SpawnError::Unheld(io::Error::other("no identity")));
    const PANICS: Failing = |_| panic!("a start that fails");

    fn is_the_failure(got: &SpawnError, panics: bool) -> bool {
        match got {
            SpawnError::Unheld(_) => !panics,
            SpawnError::Panicked(_) => panics,
            _ => false,
        }
    }

    #[test]
    fn a_start_that_fails_says_when_its_tree_was_not_seen_gone() {
        for (failing, panics) in [(UNHELD, false), (PANICS, true)] {
            let (mut armed, pinned) = above_a_denier();
            let got = kept(&mut armed, failing).expect_err("it fails");
            match &got {
                SpawnError::NotGone { reason, left: _ } => assert!(is_the_failure(reason, panics), "{got:?}"),
                other => panic!("reported as if nothing were left: {other:?}"),
            }
            assert!(got.to_string().contains("was not seen gone"), "{got}");
            assert!(pinned.wait_exit(Duration::from_secs(20)).expect("asked"), "it was ended all the same");

            // the control: a tree that is seen gone leaves the failure as it was
            let child = start(&Spec::dev_server(ping()), |c| {
                c.args(A_MINUTE);
            })
            .expect("spawn");
            let got = kept(&mut Armed(Some(child)), failing).expect_err("it fails");
            assert!(is_the_failure(&got, panics), "{got:?}");
        }
    }

    /// A program that runs for a minute by itself and opens no window.
    fn ping() -> std::path::PathBuf {
        std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join(r"System32\PING.EXE")
    }

    const A_MINUTE: [&str; 3] = ["-n", "60", "127.0.0.1"];

    #[test]
    fn only_a_tree_seen_gone_is_reported_as_a_clean_teardown() {
        assert_eq!(ended(false, Ok(())), Ended::Killed);
        assert_eq!(ended(true, Ok(())), Ended::AlreadyExited);
        for had_exited in [false, true] {
            assert_eq!(ended(had_exited, Err(NotGone::Left(2))), Ended::NotGone { left: Some(2) });
            assert_eq!(ended(had_exited, Err(NotGone::Unknown(io::Error::other("no")))), Ended::NotGone { left: None });
        }
    }

    #[test]
    fn a_teardown_that_was_not_confirmed_keeps_the_child_to_be_asked_again() {
        let mut child = spawn_core(&Spec::browser(ping()), |c| {
            c.args(A_MINUTE);
        })
        .expect("spawn");
        let exit = child.settle(false, Err(NotGone::Left(1)));
        assert_eq!(exit.how, Ended::NotGone { left: Some(1) });
        assert!(exit.status.is_none(), "it is still running");
        assert!(child.is_running().expect("asked"), "still held, and nothing was done to it");
        assert_eq!(child.kill().expect("ended").how, Ended::Killed);
        assert_eq!(child.kill().expect("nothing to do").how, Ended::AlreadyExited);
    }

    #[test]
    fn a_child_that_was_never_handed_over_is_ended() {
        // detached, so no job closing does it for the guard
        let spec = Spec::dev_server(ping());
        let child = start(&spec, |c| {
            c.args(A_MINUTE);
        })
        .expect("spawn");
        let armed = Armed(Some(child));
        let pinned = crate::pin::pin(armed.0.as_ref().expect("armed").id()).expect("it runs");
        drop(armed);
        assert!(pinned.has_exited().expect("asked"));
    }

    #[test]
    fn a_read_that_failed_is_an_error_unless_the_child_is_seen_to_have_exited() {
        let failed = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let nothing = Identity { exe: None, starttime: None };
        let seen = Snapshot { pid: 1, exe: Some("x".into()), starttime: 7, cmdline: None };
        assert_eq!(identity_from(Ok(Some(seen)), || panic!("not asked")).expect("read"), Identity { exe: Some("x".into()), starttime: Some(7) });
        assert_eq!(identity_from(Ok(None), || panic!("not asked")).expect("exited"), nothing);
        assert_eq!(identity_from(failed(), || Ok(true)).expect("exited"), nothing);
        for running in [Ok(false), Err(io::Error::other("no"))] {
            assert_eq!(identity_from(failed(), || running).expect_err("not read").kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
