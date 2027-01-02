//! The Windows implementation, so far the process identity, the spawn door and the interrupt: process handles, creation times,
//! the token's SID, `CreateProcessW`, the job object that owns what a child starts and the console control routines.

mod cmdline;
pub mod interrupt;
mod job;
pub mod pin;
pub mod snapshot;
pub mod spawn;
