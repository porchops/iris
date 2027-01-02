//! The macOS implementation, process identity and the listener table so far: libproc (`proc_pidinfo`, `proc_pidpath`,
//! `proc_listpids`) and `sysctl` (`KERN_PROCARGS2`, `net.inet.tcp.pcblist_n`). It starts no process and signals none.

pub mod procnet;
pub mod snapshot;
