//! Runs one test program for `bin/windows-test`, which builds this and copies it beside the programs.
//!
//! WSL passes on only the low 8 bits of a Windows exit code, so a program that died with 0xC0000100 would read as 0. This reads
//! the whole code and exits 0 only when it is 0. It puts itself in a kill-on-close job first: when it ends, or is ended by the
//! script's timeout, the program and everything the program started end with it.
//!
//!   windows-test-launch PROGRAM [ARG...]     PROGRAM is a file in the current directory

use std::ffi::c_void;
use std::process::{Command, ExitCode};
use std::time::Duration;

unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, size: u32) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
}

/// Is this process now in a job that ends its members when its one handle, held here and never closed, goes?
fn contained() -> bool {
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes, LimitFlags the u32 at byte 16; class 9; 0x2000 is kill on close
    let mut limits = [0u64; 18];
    limits[2] = 0x2000;
    // SAFETY: a new unnamed job that no child inherits, a buffer of the size given, and this process's pseudo-handle.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        !job.is_null() && SetInformationJobObject(job, 9, limits.as_ptr().cast(), 144) != 0 && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(name), Ok(here)) = (args.next(), std::env::current_dir()) else {
        eprintln!("windows-test: the launcher was given no program");
        return ExitCode::from(2);
    };
    if !contained() {
        eprintln!("windows-test: no job for the program, so it was not started");
        return ExitCode::from(2);
    }
    let mut program = Command::new(here.join(&name));
    program.args(args);
    let mut tries = 0;
    // A program that did not start can be started again. 32 is a sharing violation: something (a virus scanner) still holds the
    // file that was just copied.
    let started = loop {
        match program.spawn() {
            Err(e) if e.raw_os_error() == Some(32) && tries < 5 => {
                tries += 1;
                eprintln!("windows-test: {} is held by another process and did not start, retry {tries} of 5", name.to_string_lossy());
                std::thread::sleep(Duration::from_secs(1));
            }
            other => break other,
        }
    };
    match started.and_then(|mut child| child.wait()) {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("windows-test: {} ended with code {:#010x}", name.to_string_lossy(), status.code().unwrap_or(-1));
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("windows-test: {} did not run: {e}", name.to_string_lossy());
            ExitCode::from(2)
        }
    }
}
