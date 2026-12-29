// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/<pid>/io` (`proc_pid_io(5)`): what a process read from and wrote to
//! storage, upstream's Disk Read and Disk Write columns. The kernel lets
//! only a process's own user (and a tracer) read it, so a process of
//! another's has none.

use super::{Error, fields, lines, number};

/// What the file says of a process's storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Io {
    /// The bytes it caused to be fetched from storage (`read_bytes`).
    pub read_bytes: u64,
    /// The bytes it caused to be sent to storage (`write_bytes`).
    pub write_bytes: u64,
}

/// Reads the file's `read_bytes:` and `write_bytes:` lines.
///
/// # Errors
///
/// [`Error::Malformed`] where either is missing or no number.
pub fn read(written: &[u8]) -> Result<Io, Error> {
    let count = |key: &[u8], why| {
        lines(written)
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| {
                let mut parts = fields(rest);
                let value = parts.next().and_then(number::<u64>);
                value.filter(|_| parts.next().is_none())
            })
            .ok_or(Error::Malformed {
                file: "/proc/<pid>/io",
                why,
            })
    };
    Ok(Io {
        read_bytes: count(b"read_bytes:", "it has no count of the bytes read")?,
        write_bytes: count(b"write_bytes:", "it has no count of the bytes written")?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Io, read};

    const WRITTEN: &[u8] = b"rchar: 2012\nwchar: 1314\nsyscr: 7\nsyscw: 3\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n";

    #[test]
    fn the_bytes_read_and_written_are_read() {
        assert_eq!(
            read(WRITTEN).expect("a file"),
            Io {
                read_bytes: 4096,
                write_bytes: 8192,
            }
        );
    }

    #[test]
    fn a_missing_or_wrong_count_is_refused() {
        let text = String::from_utf8_lossy(WRITTEN);
        for (written, why) in [
            (
                text.replace("read_bytes: 4096\n", ""),
                "it has no count of the bytes read",
            ),
            (
                text.replace("read_bytes: 4096", "read_bytes: x"),
                "it has no count of the bytes read",
            ),
            (
                text.replace("read_bytes: 4096", "read_bytes:"),
                "it has no count of the bytes read",
            ),
            (
                text.replace("read_bytes: 4096", "read_bytes: 1 2"),
                "it has no count of the bytes read",
            ),
            (
                text.replace("\nwrite_bytes: 8192", ""),
                "it has no count of the bytes written",
            ),
        ] {
            assert_eq!(
                read(written.as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/<pid>/io",
                    why
                })
            );
        }
    }
}
