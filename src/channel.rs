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

pub fn report(stream: &mut UnixStream, value: &str) -> io::Result<()> {
    use std::io::Write;
    let mut buffer = [0; 98];
    if value.len() > 96 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    buffer[0] = b'T';
    buffer[1] = value.len() as u8;
    buffer[2..2 + value.len()].copy_from_slice(value.as_bytes());
    stream.write_all(&buffer[..2 + value.len()])
}
