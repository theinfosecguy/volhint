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
