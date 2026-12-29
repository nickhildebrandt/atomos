// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/uptime` (`proc_uptime(5)`): how long the machine has run, the
//! clock a sample is taken by, so that a rate is the bytes between two
//! samples over the time the kernel says passed between them -- not the
//! time a timer meant to pass, which a busy machine stretches (F,
//! upstream's #225 and #201).

use super::{Error, fields};

/// How long the machine has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Uptime {
    /// In hundredths of a second, as the kernel writes it.
    pub centiseconds: u64,
}

/// Reads the file's first field, seconds with two decimals.
///
/// # Errors
///
/// [`Error::Malformed`] where it is not that.
pub fn read(written: &[u8]) -> Result<Uptime, Error> {
    let malformed = || Error::Malformed {
        file: "/proc/uptime",
        why: "it does not begin with seconds and their hundredths",
    };
    let first = fields(written.strip_suffix(b"\n").unwrap_or(written))
        .next()
        .ok_or_else(malformed)?;
    let dot = first
        .iter()
        .position(|byte| *byte == b'.')
        .ok_or_else(malformed)?;
    let (seconds, hundredths) = (&first[..dot], &first[dot + 1..]);
    if hundredths.len() != 2 {
        return Err(malformed());
    }
    let seconds: u64 = super::number(seconds).ok_or_else(malformed)?;
    let hundredths: u64 = super::number(hundredths).ok_or_else(malformed)?;
    Ok(Uptime {
        centiseconds: seconds
            .checked_mul(100)
            .and_then(|whole| whole.checked_add(hundredths))
            .ok_or_else(malformed)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Uptime, read};

    #[test]
    fn seconds_and_hundredths_are_read() {
        assert_eq!(
            read(b"12345.67 98765.43\n"),
            Ok(Uptime {
                centiseconds: 1_234_567
            })
        );
        assert_eq!(read(b"0.05 0.00"), Ok(Uptime { centiseconds: 5 }));
        assert_eq!(
            read(b"184467440737095516.15 0.00"),
            Ok(Uptime {
                centiseconds: u64::MAX
            })
        );
    }

    #[test]
    fn anything_else_is_refused() {
        for written in [
            &b""[..],
            b"12345 1.00",
            b"12345.6 1.00",
            b"x.67 1.00",
            b"1.x7 1.00",
            b"184467440737095516.16 0.00",
            b"184467440737095517.00 0.00",
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/uptime",
                    why: "it does not begin with seconds and their hundredths",
                })
            );
        }
    }
}
