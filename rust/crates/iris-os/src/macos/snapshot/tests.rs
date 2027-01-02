//! Every case is a process this test run started (or `launchd`, for another user's), and asserts which of the three answers
//! comes back. Nothing here skips: a setup that fails panics. Run with `--test-threads=1`, so that one test's children do not
//! inherit another's pipes.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::*;

/// A child of ours, killed and reaped when dropped.
struct Kid(Child);

impl Kid {
    fn spawn(command: &mut Command) -> Kid {
        Kid(command.spawn().expect("the child starts"))
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn kill_and_reap(&mut self) {
        self.0.kill().expect("kill");
        self.0.wait().expect("wait");
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sleeper() -> Command {
    let mut command = Command::new("/bin/sleep");
    command.arg("600").stdin(Stdio::null());
    command
}

/// Waits for `pid` to exit and leaves it unreaped, so it is a zombie when this returns. It asks nothing of the code under test.
fn wait_unreaped(pid: u32) {
    // SAFETY: all zeros is a value of `siginfo_t`.
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    // SAFETY: one valid out pointer.
    let r = unsafe { libc::waitid(libc::P_PID, pid, &raw mut info, libc::WEXITED | libc::WNOWAIT) };
    assert_eq!(r, 0, "waitid: {}", io::Error::last_os_error());
}

fn assert_gone(pid: u32) {
    assert_eq!(read(pid).expect("read answers"), None, "read({pid})");
    assert_eq!(running_start(pid).expect("running_start answers"), None, "running_start({pid})");
    assert_eq!(starttime_of(pid).expect("starttime_of answers"), None, "starttime_of({pid})");
    assert!(!is_alive(pid).expect("is_alive answers"), "is_alive({pid})");
    assert_eq!(exe_of(pid).expect("exe_of answers"), None, "exe_of({pid})");
    assert_eq!(getpgid(pid), None, "getpgid({pid})");
}

fn micros_now() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

/// A folder of our own holding a small program that sleeps, compiled here so that it may be run, deleted and given any
/// arguments. (A copy of a system binary is refused by the system.)
struct Built {
    dir: PathBuf,
    program: PathBuf,
}

impl Built {
    fn new(name: &str) -> Built {
        let dir = std::env::temp_dir().join(format!("iris-identity-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let source = dir.join("sleeper.rs");
        fs::write(&source, "fn main() { std::thread::sleep(std::time::Duration::from_secs(600)); }\n").unwrap();
        let program = dir.join("sleeper");
        let status = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).args(["--edition", "2024", "-o"]).arg(&program).arg(&source).status().expect("rustc runs");
        assert!(status.success(), "the sleeper compiles: {status}");
        Built { dir, program }
    }
}

impl Drop for Built {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_live_child_reads_as_itself() {
    let before = micros_now();
    let kid = Kid::spawn(&mut sleeper());
    let after = micros_now();
    std::thread::sleep(Duration::from_millis(5));
    let second = Kid::spawn(&mut sleeper());
    let pid = kid.pid();

    let s = read(pid).expect("readable").expect("running");
    // SAFETY: neither call has arguments or can fail.
    let (uid, group) = unsafe { (libc::geteuid(), libc::getpgrp()) };
    let group = u32::try_from(group).unwrap();
    assert_eq!((s.pid, s.uid, s.pgid), (pid, uid, group));
    assert_eq!(s.exe.as_deref(), Some("/bin/sleep"));
    assert_eq!(s.cmdline.as_deref(), Some(&b"/bin/sleep\x00600\x00"[..]));
    assert!(s.is_running(), "state {}", s.state);
    assert!(s.starttime + 1_000_000 >= before && s.starttime <= after + 1_000_000, "start {} is not between {before} and {after}", s.starttime);
    assert_eq!(running_start(pid).unwrap(), Some(s.starttime));
    assert_eq!(starttime_of(pid).unwrap(), Some(s.starttime));
    assert_eq!(exe_of(pid).unwrap().as_deref(), Some("/bin/sleep"));
    assert_eq!(getpgid(pid), Some(group));
    assert!(is_alive(pid).unwrap());
    assert_ne!(running_start(second.pid()).unwrap(), Some(s.starttime), "two processes have two start times");
}

#[test]
fn an_exited_and_reaped_child_is_gone() {
    let mut kid = Kid::spawn(&mut sleeper());
    let pid = kid.pid();
    assert!(is_alive(pid).unwrap(), "it was there first");
    kid.kill_and_reap();
    assert_gone(pid);
}

#[test]
fn a_zombie_is_seen_and_is_not_running() {
    let mut kid = Kid::spawn(sleeper().process_group(0));
    let pid = kid.pid();
    let live = read(pid).expect("readable").expect("running");
    kid.0.kill().expect("kill");
    wait_unreaped(pid);

    let seen = read(pid).expect("read answers").expect("a zombie is still observed");
    assert!(!seen.is_running(), "state {}", seen.state);
    assert_eq!((seen.pid, seen.uid, seen.pgid, seen.starttime), (pid, live.uid, pid, live.starttime));
    assert_eq!((seen.exe, seen.cmdline), (None, None));
    assert_eq!(starttime_of(pid).expect("starttime_of answers"), Some(live.starttime));
    assert_eq!(running_start(pid).expect("running_start answers"), None);
    assert!(!is_alive(pid).expect("is_alive answers"));
    assert_eq!(exe_of(pid).expect("exe_of answers"), None);
    assert_eq!(getpgid(pid), None);

    kid.0.wait().expect("the zombie is ours to reap");
    assert_gone(pid);
}

#[test]
fn the_boot_id_is_the_systems_boot_session() {
    let out = Command::new("/usr/sbin/sysctl").args(["-n", "kern.bootsessionuuid"]).output().expect("sysctl runs");
    assert!(out.status.success(), "{}", out.status);
    let want = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert_eq!(want.len(), 36, "a UUID: {want:?}");
    assert_eq!(boot_id(), Some(want));
}

#[test]
fn a_number_no_process_has_is_gone() {
    // above the largest pid XNU hands out, and two that no `pid_t` can name a process with
    for pid in [999_999, 0, u32::MAX] {
        assert_gone(pid);
    }
}

#[test]
fn another_users_process_is_an_error_and_never_gone() {
    // SAFETY: no arguments, cannot fail.
    assert_ne!(unsafe { libc::geteuid() }, 0, "this test needs an ordinary user: root may read launchd");
    let refused = Some(libc::EPERM);
    assert_eq!(read(1).expect_err("read").raw_os_error(), refused);
    assert_eq!(running_start(1).expect_err("running_start").raw_os_error(), refused);
    assert_eq!(starttime_of(1).expect_err("starttime_of").raw_os_error(), refused);
    assert_eq!(is_alive(1).expect_err("is_alive").raw_os_error(), refused);
    assert_eq!(getpgid(1), None);
    // the path is one thing the system does tell about another user's process
    assert_eq!(exe_of(1).unwrap().as_deref(), Some("/sbin/launchd"));
    assert_eq!(group_alive(1).expect_err("launchd's group has a member we cannot read").raw_os_error(), refused);
}

#[test]
fn the_start_time_and_owner_survive_exec() {
    let mut kid = Kid::spawn(Command::new("/bin/sh").args(["-c", "echo ready; read x; exec /bin/sleep 600"]).stdin(Stdio::piped()).stdout(Stdio::piped()));
    let pid = kid.pid();
    let mut ready = String::new();
    BufReader::new(kid.0.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");
    let before = read(pid).expect("readable").expect("running");
    assert_ne!(before.exe.as_deref(), Some("/bin/sleep"));

    kid.0.stdin.take().unwrap().write_all(b"\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let after = loop {
        match read(pid) {
            Ok(Some(s)) if s.exe.as_deref() == Some("/bin/sleep") => break s,
            Ok(None) => panic!("a process that execs was read as gone"),
            _ => assert!(Instant::now() < deadline, "the child never became /bin/sleep"),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!((after.starttime, after.uid), (before.starttime, before.uid));
}

#[test]
fn a_process_in_the_middle_of_exec_is_never_read_as_gone() {
    // the shell replaces itself with itself for as long as it lives, printing a dot each time
    let again = r#"printf .; exec /bin/sh -c "$0" "$0""#;
    let mut kid = Kid::spawn(Command::new("/bin/sh").args(["-c", again, again]).stdin(Stdio::null()).stdout(Stdio::piped()));
    let pid = kid.pid();
    let start = running_start(pid).expect("readable").expect("running");
    let (mut reads, mut snapshots) = (0u32, 0u32);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        assert_eq!(running_start(pid).expect("running_start during exec"), Some(start), "after {reads} reads");
        match read(pid) {
            Ok(Some(s)) => {
                assert_eq!(s.starttime, start);
                snapshots += 1;
            }
            Ok(None) => panic!("read as gone during exec, after {reads} reads"),
            // the path or the program changing under the read may be an error, never an absence
            Err(_) => {}
        }
        reads += 1;
    }
    let mut out = kid.0.stdout.take().unwrap();
    kid.kill_and_reap();
    let mut dots = Vec::new();
    out.read_to_end(&mut dots).unwrap();
    assert!(dots.len() >= 20, "only {} execs happened, so nothing was shown", dots.len());
    assert!(snapshots > 0, "no whole snapshot in {reads} reads");
}

#[test]
fn a_live_process_with_a_deleted_executable_is_an_error_to_read_and_still_running() {
    let built = Built::new("deleted");
    let kid = Kid::spawn(Command::new(&built.program).stdin(Stdio::null()));
    let pid = kid.pid();
    let s = read(pid).expect("readable while the file is there").expect("running");
    assert_eq!(s.exe.as_deref(), built.program.to_str());

    fs::remove_file(&built.program).unwrap();
    assert_eq!(read(pid).expect_err("never a snapshot with no exe, never gone").raw_os_error(), Some(libc::ENOENT));
    assert_eq!(exe_of(pid).expect_err("exe_of").raw_os_error(), Some(libc::ENOENT));
    assert_eq!(running_start(pid).unwrap(), Some(s.starttime));
    assert!(is_alive(pid).unwrap());
}

#[test]
fn the_command_line_is_the_arguments_as_given_and_not_the_environment() {
    let built = Built::new("cmdline");
    let kid = Kid::spawn(Command::new(&built.program).args(["--user-data-dir=/tmp/a b", "", "last"]).env("IRIS_NOT_AN_ARGUMENT", "1").stdin(Stdio::null()));
    let s = read(kid.pid()).expect("readable").expect("running");
    let mut want = built.program.to_str().unwrap().as_bytes().to_vec();
    want.extend_from_slice(b"\0--user-data-dir=/tmp/a b\0\0last\0");
    assert_eq!(s.cmdline, Some(want));
    assert!(s.names_user_data_dir("/tmp/a b"));
    assert!(!s.names_user_data_dir("/tmp/a b/c"));
}

#[test]
fn a_group_is_alive_while_a_member_runs_and_over_when_only_zombies_or_nobody_is_left() {
    let mut leader = Kid::spawn(sleeper().process_group(0));
    let group = leader.pid();
    assert!(group_alive(group).unwrap(), "a live leader");
    let mut member = Kid::spawn(sleeper().process_group(i32::try_from(group).unwrap()));
    assert_eq!(getpgid(member.pid()), Some(group), "the second child joined the group");

    leader.0.kill().unwrap();
    wait_unreaped(group);
    assert!(group_alive(group).unwrap(), "a zombie leader and a live member");
    leader.0.wait().unwrap();
    assert!(group_alive(group).unwrap(), "a reaped leader and a live member");

    member.0.kill().unwrap();
    wait_unreaped(member.pid());
    assert!(!group_alive(group).unwrap(), "only a zombie is left");
    member.0.wait().unwrap();
    assert!(!group_alive(group).unwrap(), "nobody is left");
}

#[test]
fn a_group_that_cannot_exist_has_no_members_and_group_zero_is_not_answered() {
    assert!(!group_alive(999_999).unwrap());
    assert!(!group_alive(u32::MAX).unwrap());
    assert_eq!(group_alive(0).expect_err("group 0").kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn own_uid_is_the_owner_of_what_this_process_makes() {
    let file = std::env::temp_dir().join(format!("iris-identity-uid-{}", std::process::id()));
    fs::write(&file, b"").unwrap();
    let owner = fs::metadata(&file).unwrap().uid();
    fs::remove_file(&file).unwrap();
    assert_eq!(own_uid(), Some(owner));
    assert_eq!(read(std::process::id()).unwrap().map(|s| s.uid), Some(owner));
}

fn procargs(argc: i32, tail: &[u8]) -> Vec<u8> {
    [&argc.to_ne_bytes()[..], tail].concat()
}

#[test]
fn procargs2_gives_the_arguments_only_and_refuses_what_is_cut_short() {
    assert_eq!(parse_procargs2(&procargs(2, b"/x/p\0\0\0p\0-a\0HOME=/h\0")), Some(b"p\0-a\0".to_vec()));
    assert_eq!(parse_procargs2(&procargs(3, b"/x/p\0p\0-a\0")), None, "fewer arguments than argc");
    assert_eq!(parse_procargs2(&procargs(1, b"/x/p\0p")), None, "an argument with no end");
    assert_eq!(parse_procargs2(&procargs(-1, b"/x/p\0p\0")), None);
    assert_eq!(parse_procargs2(&procargs(1, b"/x/p")), None);
    assert_eq!(parse_procargs2(b"\x01\0"), None);
}

#[test]
fn a_directory_is_named_only_as_a_whole_argument() {
    let dir = "/tmp/iris-session-ab";
    assert!(cmdline_names_user_data_dir(b"chrome\0--user-data-dir=/tmp/iris-session-ab\0", dir));
    for no in [&b"chrome\0--user-data-dir=/tmp/iris-session-abc\0"[..], b"chrome\0x--user-data-dir=/tmp/iris-session-ab\0", b"chrome\0--user-data-dir=/tmp/iris-session-ab/sub\0", b""] {
        assert!(!cmdline_names_user_data_dir(no, dir), "{:?}", String::from_utf8_lossy(no));
    }
    assert!(!cmdline_names_user_data_dir(b"--user-data-dir=\0", ""));
}
