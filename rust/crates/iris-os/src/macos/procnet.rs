//! The kernel's own list of listening TCP sockets on macOS, read with `sysctl net.inet.tcp.pcblist_n` (the list `netstat` reads).
//!
//! It answers the question the Linux module answers from `/proc/net/tcp`: IS there a listener on this port, whoever it is. libproc
//! cannot answer it, because it reads the descriptors only of processes this user may inspect (another user's is `EPERM`), and
//! `lsof` is built on libproc. This list has every TCP socket of every user and names no process.
//!
//! **A read that could not be made is `true`.** The signatures are the Linux ones and have no way to say "could not look", and
//! `false` is what a caller takes, with an empty `lsof`, to mean the port is free. So a refused or failed `sysctl`, a list this
//! cannot follow to its end, and a named root with a table that cannot be read all answer `true`. The cost: a caller then says the
//! port is held when nothing is known about it.
//!
//! The record layout is XNU's (`xinpcb_n` in `bsd/netinet/in_pcb.h`, `xtcpcb_n` in `bsd/netinet/tcp_var.h`, written by
//! `get_pcblist_n` in `bsd/netinet/in_pcblist.c`), none of it in the public SDK.

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

/// The environment variable that points the reads at another root (a test's fixture directory holding `net/tcp` and `net/tcp6`
/// in Linux's format). Unset, the reads ask the kernel.
pub const ROOT_ENV: &str = "IRIS_PROC_ROOT";

/// The root that stands for the kernel's own list. macOS has no such directory; the name is the Linux one.
const KERNEL: &str = "/proc";

/// `sys/socketvar.h`: the kinds of the two records of a connection that are read here.
const XSO_INPCB: u32 = 0x010;
const XSO_TCPCB: u32 = 0x020;
/// `netinet/tcp_fsm.h`.
const TCPS_LISTEN: i32 = 1;
/// The size of `struct xinpgen`, which opens the list and closes it.
const XINPGEN_LEN: usize = 24;
/// The sizes of `struct xinpcb_n` and `struct xtcpcb_n`, the ones the offsets read below are taken from.
const XINPCB_LEN: usize = 104;
const XTCPCB_LEN: usize = 204;

/// The root the reads use: `$IRIS_PROC_ROOT` when it is set and not empty, else `/proc`, which here means the kernel's list.
#[must_use]
pub fn root() -> PathBuf {
    match std::env::var_os(ROOT_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(KERNEL),
    }
}

/// Does the kernel show a socket in `LISTEN` on local `port` (IPv4 or IPv6, any address, any user)? `true` too when that could
/// not be read.
#[must_use]
pub fn is_listening(port: u16) -> bool {
    is_listening_in(&root(), port)
}

/// [`is_listening`] over what `root` names: `/proc` is the kernel's list, any other root holds the tables `root/net/tcp` and
/// `root/net/tcp6`. `false` only when what was read is whole and has no listener on the port.
#[must_use]
pub fn is_listening_in(root: &Path, port: u16) -> bool {
    if root == Path::new(KERNEL) {
        return answer(pcb_list(), port);
    }
    let tables = ["tcp", "tcp6"].map(|table| std::fs::read_to_string(root.join("net").join(table)));
    tables.iter().any(|read| read.as_ref().map_or(true, |text| has_listen_row(text, port)))
}

/// One table's text in Linux's format: is there a row in `LISTEN` (`0A`) whose local address ends in `:PORT` (hex)?
fn has_listen_row(table: &str, port: u16) -> bool {
    table.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        let (Some(_slot), Some(local), Some(_remote), Some(state)) = (cols.next(), cols.next(), cols.next(), cols.next()) else { return false };
        state == "0A" && local.rsplit_once(':').is_some_and(|(_, p)| u16::from_str_radix(p, 16) == Ok(port))
    })
}

/// The kernel's list of TCP sockets, as bytes.
fn pcb_list() -> io::Result<Vec<u8>> {
    let name = c"net.inet.tcp.pcblist_n";
    // the list may grow between the call that sizes it and the call that reads it
    for _ in 0..8 {
        let mut size = 0usize;
        // SAFETY: the name is NUL-terminated, a null buffer asks for the size, and nothing is written to the system.
        if unsafe { libc::sysctlbyname(name.as_ptr(), null_mut(), &raw mut size, null_mut(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = vec![0u8; size + size / 8 + 4096];
        let mut len = list.len();
        // SAFETY: the buffer is `len` bytes, and nothing is written to the system.
        if unsafe { libc::sysctlbyname(name.as_ptr(), list.as_mut_ptr().cast::<c_void>(), &raw mut len, null_mut(), 0) } == 0 {
            list.truncate(len);
            return Ok(list);
        }
        let failure = io::Error::last_os_error();
        if failure.raw_os_error() != Some(libc::ENOMEM) {
            return Err(failure);
        }
    }
    Err(io::Error::other("the list of TCP sockets kept outgrowing its buffer"))
}

/// Is `port` to be called listening, given this read of the list? `true` unless the read is whole and shows no listener on it.
fn answer(list: io::Result<Vec<u8>>, port: u16) -> bool {
    list.ok().and_then(|list| scan(&list, port)) != Some(false)
}

/// Looks through the list for a socket in `LISTEN` on `port`. `None` when the list cannot be followed to its end, or a record
/// that is read is not the length it was when its offsets were taken, so that it says nothing about who is not there.
///
/// The list is a `xinpgen`, then for each connection several records, each opening with its length and kind and padded to eight
/// bytes, then a `xinpgen` again. A list of no connections is the first one alone.
fn scan(list: &[u8], port: u16) -> Option<bool> {
    let word = |at: usize| list.get(at..at.checked_add(4)?).and_then(|b| b.try_into().ok()).map(u32::from_ne_bytes);
    if word(0)? as usize != XINPGEN_LEN || list.len() < XINPGEN_LEN {
        return None;
    }
    let count = word(4)?;
    if count == 0 && list.len() == XINPGEN_LEN {
        return Some(false);
    }
    let mut at = XINPGEN_LEN;
    // the port of the connection whose TCP record has not come yet
    let mut local: Option<u16> = None;
    let mut connections = false;
    loop {
        let len = word(at)? as usize;
        let record = list.get(at..at.checked_add(len)?)?;
        if len == XINPGEN_LEN {
            if at + XINPGEN_LEN != list.len() {
                return None;
            }
            // the end. Connections counted and none recognised would mean the records are not what they are taken to be
            return (local.is_none() && (connections || count == 0)).then_some(false);
        }
        match word(at + 4)? {
            XSO_INPCB => {
                if local.is_some() || len != XINPCB_LEN {
                    return None;
                }
                // `inp_lport`, in network order
                local = Some(u16::from_be_bytes(record.get(18..20)?.try_into().ok()?));
                connections = true;
            }
            XSO_TCPCB => {
                if len != XTCPCB_LEN {
                    return None;
                }
                // `t_state`
                let state = i32::from_ne_bytes(record.get(36..40)?.try_into().ok()?);
                if local.take()? == port && state == TCPS_LISTEN {
                    return Some(true);
                }
            }
            _ => {}
        }
        if len < 8 {
            return None;
        }
        at = at.checked_add(len.next_multiple_of(8))?;
    }
}

#[cfg(test)]
mod tests;
