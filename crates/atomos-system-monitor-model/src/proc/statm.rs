// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/<pid>/statm` (`proc_pid_statm(5)`): a process's memory, in pages.
//! Upstream's Memory column is what libgtop's `procmem` gives -- the
//! resident pages less the shared ones -- and its Virtual Memory column the
//! address space's pages.

use super::{Error, fields, number};

/// What the file says of a process's memory, in pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statm {
    /// The pages of its address space, its virtual memory (the file's
    /// first field).
    pub size_pages: u64,
    /// The pages resident in memory (the file's second field).
    pub resident_pages: u64,
    /// Of those, the pages backed by a file or shared memory, which other
    /// processes may hold too (its third).
    pub shared_pages: u64,
}

/// Reads the file: seven numbers, of which the first three are taken.
///
/// # Errors
///
/// [`Error::Malformed`] where it is not seven numbers.
pub fn read(written: &[u8]) -> Result<Statm, Error> {
    let malformed = || Error::Malformed {
        file: "/proc/<pid>/statm",
        why: "it is not seven page counts",
    };
    let line = written.strip_suffix(b"\n").unwrap_or(written);
    let counts = fields(line)
        .map(number::<u64>)
        .collect::<Option<Vec<u64>>>()
        .filter(|counts| counts.len() == 7)
        .ok_or_else(malformed)?;
    Ok(Statm {
        size_pages: counts[0],
        resident_pages: counts[1],
        shared_pages: counts[2],
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Statm, read};

    #[test]
    fn the_size_resident_and_shared_pages_are_read() {
        assert_eq!(
            read(b"2190 1365 1053 230 0 160 0\n").expect("a file"),
            Statm {
                size_pages: 2190,
                resident_pages: 1365,
                shared_pages: 1053,
            }
        );
    }

    #[test]
    fn anything_but_seven_numbers_is_refused() {
        for written in [&b"1 2 3\n"[..], b"1 2 3 4 5 6 7 8", b"1 x 3 4 5 6 7", b""] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/<pid>/statm",
                    why: "it is not seven page counts",
                })
            );
        }
    }
}
