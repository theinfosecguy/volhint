use std::io::{self, Write};

pub const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_FINDINGS: usize = 100_000;

pub struct ByteBudget {
    remaining: u64,
}

impl ByteBudget {
    pub fn new(remaining: u64) -> Self {
        Self { remaining }
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }
}

impl Write for ByteBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("report exceeds its byte budget"));
        }
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_budget_is_accepted_and_overflow_does_not_consume_it() {
        let mut budget = ByteBudget::new(3);
        assert!(budget.write_all(b"long").is_err());
        assert_eq!(budget.remaining(), 3);
        budget.write_all(b"abc").unwrap();
        assert!(budget.write_all(b"d").is_err());
        assert_eq!(budget.remaining(), 0);
    }
}
