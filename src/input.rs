use std::io::{self, Read};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub fn read_limited(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds the 64 MiB limit",
        ));
    }
    Ok(bytes)
}

pub fn read_timed(
    reader: impl Read + Send + 'static,
    timeout: std::time::Duration,
) -> io::Result<Vec<u8>> {
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let thread = std::thread::Builder::new()
        .name("json-input".into())
        .spawn(move || {
            let _ = send.send(read_limited(reader));
        })?;
    let result = receive.recv_timeout(timeout).map_err(|error| match error {
        std::sync::mpsc::RecvTimeoutError::Timeout => {
            io::Error::new(io::ErrorKind::TimedOut, "input deadline exceeded")
        }
        std::sync::mpsc::RecvTimeoutError::Disconnected => io::Error::other("input reader stopped"),
    })?;
    thread
        .join()
        .map_err(|_| io::Error::other("input reader stopped"))?;
    result
}
