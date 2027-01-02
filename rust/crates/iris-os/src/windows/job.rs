//! The job object that owns a child and everything it starts. It is never named and its handle is never inheritable, so only
//! this process holds it, and it allows nothing to leave.

use std::io;
use std::mem;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};

#[derive(Debug)]
pub(crate) struct Job(pub(crate) OwnedHandle);

impl Job {
    /// An empty job. `kill_on_close` ends every process in it when its last handle goes, which the system does for a process
    /// that ends in any way. `memory` caps what all its processes together may commit, in bytes.
    pub(crate) fn new(kill_on_close: bool, memory: Option<u64>) -> io::Result<Job> {
        // SAFETY: no security attributes (so not inheritable) and no name.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle nothing else owns.
        let job = Job(unsafe { OwnedHandle::from_raw_handle(raw) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        if kill_on_close {
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if let Some(bytes) = memory {
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            limits.JobMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
        }
        job.set(&limits)?;
        Ok(job)
    }

    fn query<T: Default>(&self, class: i32) -> io::Result<T> {
        let mut answer = T::default();
        // SAFETY: a live job and a writable structure of the size given.
        let ok = unsafe { QueryInformationJobObject(self.0.as_raw_handle(), class, (&raw mut answer).cast(), size_of::<T>() as u32, ptr::null_mut()) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(answer) }
    }

    /// How many processes are in the job now, the `conhost.exe` of a child without a window among them.
    pub(crate) fn processes(&self) -> io::Result<u32> {
        Ok(self.query::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(JobObjectBasicAccountingInformation)?.ActiveProcesses)
    }

    /// The numbers of the processes in the job now, those of jobs inside it too (a browser's sandbox makes some).
    pub(crate) fn pids(&self) -> io::Result<Vec<u32>> {
        let header = mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
        let mut room = 64;
        loop {
            // in `usize`s, so it is aligned for the structure and its list
            let mut buf = vec![0usize; header / size_of::<usize>() + room];
            let size = u32::try_from(mem::size_of_val(buf.as_slice())).map_err(io::Error::other)?;
            // SAFETY: a live job and a writable buffer of the size given.
            let ok = unsafe { QueryInformationJobObject(self.0.as_raw_handle(), JobObjectBasicProcessIdList, buf.as_mut_ptr().cast(), size, ptr::null_mut()) };
            if ok != 0 {
                // SAFETY: the call filled the header, and `NumberOfProcessIdsInList` entries behind it, all inside the buffer.
                let pids = unsafe {
                    let list = buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
                    let count = ((*list).NumberOfProcessIdsInList as usize).min(room);
                    std::slice::from_raw_parts((&raw const (*list).ProcessIdList).cast::<usize>(), count)
                };
                return pids.iter().map(|&pid| u32::try_from(pid).map_err(io::Error::other)).collect();
            }
            let failure = io::Error::last_os_error();
            if failure.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                return Err(failure);
            }
            room *= 4;
        }
    }

    /// Whether the process behind the handle is in this job or one inside it.
    pub(crate) fn contains(&self, process: BorrowedHandle<'_>) -> io::Result<bool> {
        let mut inside = 0;
        // SAFETY: two live handles and one writable flag.
        if unsafe { IsProcessInJob(process.as_raw_handle(), self.0.as_raw_handle(), &raw mut inside) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(inside != 0)
    }

    /// Let no further process into the job: a start by one of its processes now ends the new one before it runs. The other
    /// limits are kept.
    pub(crate) fn close_to_new(&self) -> io::Result<()> {
        let mut limits = self.query::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(JobObjectExtendedLimitInformation)?;
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        self.set(&limits)
    }

    fn set(&self, limits: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> io::Result<()> {
        // SAFETY: a live job and a structure of the size given.
        let ok = unsafe { SetInformationJobObject(self.0.as_raw_handle(), JobObjectExtendedLimitInformation, ptr::from_ref(limits).cast(), size_of_val(limits) as u32) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    #[cfg(test)]
    pub(crate) fn limit_flags(&self) -> io::Result<u32> {
        Ok(self.query::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(JobObjectExtendedLimitInformation)?.BasicLimitInformation.LimitFlags)
    }

    /// End every process in the job. It does not wait for them.
    pub(crate) fn terminate(&self) -> io::Result<()> {
        // SAFETY: a live job.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}
