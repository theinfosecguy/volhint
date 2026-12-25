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
    let deadline = std::time::Instant::now() + timeout;
    let result = loop {
        if crate::docker::interrupted() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "input interrupted",
            ));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "input deadline exceeded",
            ));
        }
        match receive.recv_timeout(remaining.min(std::time::Duration::from_millis(20))) {
            Ok(result) => break result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("input reader stopped"));
            }
        }
    };
    thread
        .join()
        .map_err(|_| io::Error::other("input reader stopped"))?;
    result
}
