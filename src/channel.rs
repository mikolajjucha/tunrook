use std::{
    io,
    os::{fd::FromRawFd, unix::net::UnixStream},
};
pub fn connect(path: std::ffi::OsString) -> io::Result<UnixStream> {
    if path != "--channel" {
        return UnixStream::connect(path);
    }
    // The XPC broker passes exactly one end of a new socket pair at fd 3.
    // Close it across exec so a VPN subprocess cannot keep the session alive.
    unsafe {
        if libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        let channel = UnixStream::from_raw_fd(3);
        channel.peer_addr()?;
        Ok(channel)
    }
}
