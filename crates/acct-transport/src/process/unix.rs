use std::{
    io,
    os::fd::AsRawFd,
    process::{Child, Command},
};

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
type PollCount = std::ffi::c_ulong;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type PollCount = std::ffi::c_uint;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: PollCount, timeout_ms: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}

pub(super) trait Pipe {
    fn available(&self) -> io::Result<Option<usize>>;
}

impl<T: AsRawFd> Pipe for T {
    fn available(&self) -> io::Result<Option<usize>> {
        let mut fd = PollFd {
            fd: self.as_raw_fd(),
            events: 1,
            revents: 0,
        }; // POLLIN
           // SAFETY: fd is a live pipe and the descriptor array has one element.
        match unsafe { poll(&mut fd, 1, 0) } {
            0 => Ok(Some(0)),
            1 => Ok(Some(usize::MAX)), // A short read or EOF is safe with a sole reader.
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    Ok(Some(0))
                } else {
                    Err(error)
                }
            }
        }
    }
}

pub(super) struct Tree(i32);

impl Tree {
    pub(super) fn terminate(&self) {
        // SAFETY: spawn creates a separate process group with this positive PID as its ID.
        unsafe { kill(-self.0, 9) }; // SIGKILL
    }
}

pub(super) fn spawn(command: &mut Command, _allow_handoff: bool) -> io::Result<(Child, Tree)> {
    let child = command.spawn()?;
    let tree = Tree(child.id() as i32);
    Ok((child, tree))
}
