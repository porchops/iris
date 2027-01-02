//! Real listening sockets on the runner: ours, root's (through `sudo -n`, which the runner gives without a password) and a
//! read the system refuses (through `sandbox-exec`). Nothing here skips: a setup that fails panics.

use std::ffi::{c_int, c_void};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::*;

/// A folder of the test's own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("iris-procnet-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Listens on `addr`, and once the listener is dropped nothing is on the port.
fn seen_while_it_listens(addr: &str) {
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    let port = listener.local_addr().unwrap().port();
    assert!(is_listening(port), "{addr}: a listener of ours on :{port} was not seen");
    drop(listener);
    assert!(!is_listening(port), "{addr}: :{port} is closed and still reads as listening");
}

#[test]
fn an_ipv4_loopback_listener_is_seen() {
    seen_while_it_listens("127.0.0.1:0");
}

#[test]
fn an_ipv4_wildcard_listener_is_seen() {
    seen_while_it_listens("0.0.0.0:0");
}

#[test]
fn an_ipv6_loopback_listener_is_seen() {
    seen_while_it_listens("[::1]:0");
}

#[test]
fn an_ipv6_wildcard_listener_is_seen() {
    seen_while_it_listens("[::]:0");
}

#[test]
fn a_connection_is_not_a_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    let from = client.local_addr().unwrap().port();
    assert!(is_listening(port), "the listener on :{port}");
    assert!(!is_listening(from), ":{from} only has an established connection");
    drop(listener);
    assert!(!is_listening(port), ":{port} still has the accepted connection, and nobody listens");
    drop((client, accepted));
}

/// Runs this test binary's `test` again as a child, under `wrapper`, with `name=value`. Fails unless that one test ran and passed.
fn again(wrapper: &[&str], test: &str, name: &str, value: &str) {
    let this = std::env::current_exe().unwrap();
    let path = format!("{}::{test}", module_path!().split_once("::").unwrap().1);
    let mut command = match wrapper.split_first() {
        Some((program, args)) => {
            let mut c = Command::new(program);
            c.args(args).arg(this);
            c
        }
        None => Command::new(this),
    };
    let out = command.args(["--exact", &path, "--test-threads=1"]).env(name, value).output().expect("the child test starts");
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && said.contains("1 passed"), "the child {path} said: {said}");
}

#[test]
fn a_read_the_system_refuses_is_never_nobody_listening() {
    const CHILD: &str = "IRIS_TEST_PROCNET_REFUSED";
    if let Some(port) = std::env::var_os(CHILD) {
        let port: u16 = port.to_str().unwrap().parse().unwrap();
        assert_eq!(pcb_list().expect_err("the sandbox refuses the list").raw_os_error(), Some(libc::EPERM));
        assert!(is_listening(port), "a refused read said nobody listens on :{port}");
        return;
    }
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    assert!(!is_listening(port), "allowed to look, :{port} is free");
    let profile = r#"(version 1)(allow default)(deny sysctl-read (sysctl-name "net.inet.tcp.pcblist_n"))"#;
    again(&["/usr/bin/sandbox-exec", "-p", profile], "a_read_the_system_refuses_is_never_nobody_listening", CHILD, &port.to_string());
}

#[test]
fn another_users_listener_is_seen_though_neither_lsof_nor_libproc_may_look() {
    // SAFETY: no arguments, cannot fail.
    assert_ne!(unsafe { libc::geteuid() }, 0, "this test needs an ordinary user");
    let dir = Dir::new("other-user");
    let source = dir.0.join("listener.rs");
    // it listens until its input closes, so it needs no signal from us
    fs::write(
        &source,
        "fn main() { let l = std::net::TcpListener::bind(\"127.0.0.1:0\").unwrap(); println!(\"{} {}\", std::process::id(), l.local_addr().unwrap().port()); std::io::stdin().read_line(&mut String::new()).unwrap(); }\n",
    )
    .unwrap();
    let program = dir.0.join("listener");
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).args(["--edition", "2024", "-o"]).arg(&program).arg(&source).status().expect("rustc runs");
    assert!(built.success(), "the listener compiles: {built}");

    let mut child = Command::new("/usr/bin/sudo").arg("-n").arg(&program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("sudo starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let mut words = line.split_whitespace().map(|w| w.parse::<u32>().unwrap());
    let (pid, port) = (words.next().expect("sudo -n ran the listener"), u16::try_from(words.next().unwrap()).unwrap());

    // libproc: the descriptors of another user's process are refused, so it cannot say who listens nor whether anybody does
    let mut room = [0u8; 4096];
    // SAFETY: the buffer is as long as the size given.
    let n = unsafe { libc::proc_pidinfo(pid as c_int, libc::PROC_PIDLISTFDS, 0, room.as_mut_ptr().cast::<c_void>(), room.len() as c_int) };
    let refused = io::Error::last_os_error().raw_os_error();
    // lsof: the answer it gives for a free port
    let lsof = Command::new("/usr/sbin/lsof").args(["-ti", &format!("tcp:{port}"), "-sTCP:LISTEN"]).output().expect("lsof runs");
    let seen = is_listening(port);

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success(), "the listener left when its input closed");

    assert_eq!((n, refused), (0, Some(libc::EPERM)), "libproc on root's process");
    assert_eq!((lsof.status.code(), lsof.stdout.len()), (Some(1), 0), "lsof on root's listener");
    assert!(seen, "root's listener on :{port} was not seen");
}

#[test]
fn a_named_root_is_read_as_linux_tables_and_a_table_it_cannot_read_is_not_a_free_port() {
    const CHILD: &str = "IRIS_TEST_PROCNET_ROOT";
    let header = "  sl  local_address rem_address   st tx_queue rx_queue\n";
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(root().as_os_str(), std::env::var_os(ROOT_ENV).unwrap());
        assert!(is_listening(6379), "the fixture lists :6379");
        assert!(!is_listening(6380));
        return;
    }
    assert_eq!(root(), PathBuf::from("/proc"), "the mac tests run without {ROOT_ENV}");
    let dir = Dir::new("tables");
    let net = dir.0.join("net");
    fs::create_dir_all(&net).unwrap();
    assert!(is_listening_in(&dir.0, 6379), "no tables: nothing was read");
    // a LISTEN row on 0x18EB and an established one on 0x1F90
    let v4 = format!("{header}   0: 0100007F:18EB 00000000:0000 0A 0:0 0:0\n   1: 0100007F:1F90 0100007F:D2F4 01 0:0 0:0\n");
    fs::write(net.join("tcp"), v4).unwrap();
    assert!(is_listening_in(&dir.0, 6379), "a row is a row whatever the other table does");
    assert!(is_listening_in(&dir.0, 80), "one table was not read, so :80 is not known to be free");
    fs::write(net.join("tcp6"), [0xff, 0xfe]).unwrap();
    assert!(is_listening_in(&dir.0, 80), "a table that is not text was not read");
    fs::write(net.join("tcp6"), header).unwrap();
    assert!(!is_listening_in(&dir.0, 80), "both read, no row");
    assert!(!is_listening_in(&dir.0, 0x1F90), "established is not listening");
    let named = dir.0.to_str().unwrap().to_string();
    // the set variable is what `is_listening` follows: asked in a process of its own, which alone may have it
    again(&["/usr/bin/env", &format!("{ROOT_ENV}={named}")], "a_named_root_is_read_as_linux_tables_and_a_table_it_cannot_read_is_not_a_free_port", CHILD, "1");
}

/// `len` bytes of one record of the kernel's list, its own length and kind first.
fn record(len: u32, kind: u32) -> Vec<u8> {
    let mut r = vec![0u8; (len as usize).next_multiple_of(8)];
    r[..4].copy_from_slice(&len.to_ne_bytes());
    r[4..8].copy_from_slice(&kind.to_ne_bytes());
    r
}

/// One connection: its socket record (kind 0x001), its address record (0x010) and its TCP record (0x020).
fn connection(port: u16, state: i32) -> Vec<u8> {
    let mut address = record(104, 0x010);
    address[18..20].copy_from_slice(&port.to_be_bytes());
    let mut tcp = record(204, 0x020);
    tcp[36..40].copy_from_slice(&state.to_ne_bytes());
    [record(28, 0x001), address, tcp].concat()
}

#[test]
fn only_a_whole_list_can_say_nobody_listens() {
    let head = |count: u32| record(24, count);
    let list = [head(2), connection(8080, 4), connection(6379, 1), head(2)].concat();
    assert_eq!(scan(&list, 6379), Some(true));
    assert_eq!(scan(&list, 8080), Some(false), "established");
    assert_eq!(scan(&list, 6379_u16.swap_bytes()), Some(false), "the port is in network order");
    assert_eq!(scan(&head(0), 80), Some(false), "no connections: the header alone");

    assert_eq!(scan(&[], 80), None);
    assert_eq!(scan(&list[..list.len() - 24], 80), None, "no trailer");
    assert_eq!(scan(&list[..list.len() - 100], 80), None, "cut inside a record");
    assert_eq!(scan(&[head(1), record(104, 0x010), head(1)].concat(), 80), None, "an address with no TCP record");
    assert_eq!(scan(&[head(1), record(16, 0x010), head(1)].concat(), 80), None, "an address too short to hold a port");
    assert_eq!(scan(&[head(1), record(104, 0x010), record(32, 0x020), head(1)].concat(), 80), None, "a TCP record too short to hold a state");
    assert_eq!(scan(&[head(1), record(104, 0x777), head(1)].concat(), 80), None, "connections counted and none recognised");
    let mut zero = head(1);
    zero.extend([0u8; 32]);
    assert_eq!(scan(&zero, 80), None, "a record of no length");

    assert!(answer(Err(io::Error::from_raw_os_error(libc::EPERM)), 80), "a failed read");
    assert!(answer(Ok(Vec::new()), 80), "a list that is not one");
    assert!(!answer(Ok(head(0)), 80));
}

// a field added to either record would move what is read out of it, so only the length the offsets came from is read

#[test]
fn a_tcp_record_of_another_length_is_not_read() {
    let mut tcp = record(208, 0x020);
    tcp[40..44].copy_from_slice(&1_i32.to_ne_bytes());
    let mut address = record(104, 0x010);
    address[18..20].copy_from_slice(&6379_u16.to_be_bytes());
    assert_eq!(scan(&[record(24, 1), address, tcp, record(24, 1)].concat(), 6379), None);
}

#[test]
fn an_address_record_of_another_length_is_not_read() {
    let mut address = record(112, 0x010);
    address[26..28].copy_from_slice(&6379_u16.to_be_bytes());
    let mut tcp = record(204, 0x020);
    tcp[36..40].copy_from_slice(&1_i32.to_ne_bytes());
    assert_eq!(scan(&[record(24, 1), address, tcp, record(24, 1)].concat(), 6379), None);
}

#[test]
fn a_record_as_long_as_the_trailer_does_not_end_the_list_early() {
    let list = [record(24, 2), connection(8080, 4), record(24, 0x777), connection(6379, 1), record(24, 2)].concat();
    assert_eq!(scan(&list, 6379), None);
    assert_eq!(scan(&list, 80), None);
}

#[test]
fn the_kernels_records_are_the_lengths_the_offsets_came_from() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let list = pcb_list().expect("the list");
    drop(listener);
    let word = |at: usize| u32::from_ne_bytes(list[at..at + 4].try_into().unwrap());
    assert_eq!(word(0), 24, "the header");
    let mut at = 24;
    let (mut addresses, mut tcps) = (0, 0);
    while at + 24 < list.len() {
        let (len, kind) = (word(at), word(at + 4));
        match kind {
            0x010 => {
                assert_eq!(len, 104, "an address record");
                addresses += 1;
            }
            0x020 => {
                assert_eq!(len, 204, "a TCP record");
                tcps += 1;
            }
            _ => assert_ne!(len, 24, "a record of kind {kind:#x} as long as the trailer"),
        }
        at += (len as usize).next_multiple_of(8);
    }
    assert_eq!((at + 24, word(at)), (list.len(), 24), "the trailer ends the list");
    assert!(addresses > 0 && addresses == tcps, "{addresses} address records, {tcps} TCP records");
}

/// A listener made with Network.framework, which has a TCP stack of its own beside the kernel's sockets.
#[test]
fn a_network_framework_listener_is_seen() {
    let dir = Dir::new("network-framework");
    let source = dir.0.join("listener.swift");
    // it says its port once it is ready and listens until its input closes
    fs::write(
        &source,
        r#"import Foundation
import Network
let listener = try! NWListener(using: .tcp, on: .any)
var ready = false
listener.newConnectionHandler = { $0.cancel() }
listener.stateUpdateHandler = { state in
    if case .ready = state { ready = true; print(listener.port!.rawValue); fflush(stdout) }
    if case .failed(let error) = state { print("failed: \(error)"); exit(1) }
}
listener.start(queue: .global())
DispatchQueue.global().asyncAfter(deadline: .now() + 30) { if !ready { exit(1) } }
_ = readLine()
"#,
    )
    .unwrap();
    let program = dir.0.join("listener");
    let built = Command::new("/usr/bin/xcrun").args(["swiftc", "-o"]).arg(&program).arg(&source).status().expect("swiftc runs");
    assert!(built.success(), "the listener compiles: {built}");

    let mut child = Command::new(&program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("the listener starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().parse().unwrap_or_else(|_| panic!("the listener said {line:?}"));

    let seen = is_listening(port);
    // whether it is also a kernel socket, as `lsof` sees one. Written past the test harness's capture, so the log keeps it
    let lsof = Command::new("/usr/sbin/lsof").args(["-nP", "-a", "-p", &child.id().to_string(), "-i", "tcp"]).output().expect("lsof runs");
    let note = format!("\nNWListener on :{port}: is_listening={seen}; lsof: {}\n", String::from_utf8_lossy(&lsof.stdout));
    std::io::Write::write_all(&mut std::io::stderr(), note.as_bytes()).unwrap();

    drop(child.stdin.take());
    assert!(child.wait().unwrap().success(), "the listener left when its input closed");
    assert!(seen, "a Network.framework listener on :{port} was not seen");
}
