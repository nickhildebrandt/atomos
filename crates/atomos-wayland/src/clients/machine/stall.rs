// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A control group's memory stalls: the kernel's pressure stall
//! information (`Documentation/accounting/psi.rst`), its `memory.pressure`,
//! of which the line `some` -- the time at least one of the group's tasks
//! waited for memory, reclaiming it or reading back what was reclaimed --
//! is read.

use std::time::Duration;

use super::{Error, count};

/// The file, as an error names it.
const FILE: &str = "memory.pressure";

/// The time at least one of the group's tasks stalled on memory since it
/// was made.
///
/// # Errors
///
/// [`Error::Malformed`] where there is no line `some` with its `total=`,
/// in microseconds.
pub fn read(written: &[u8]) -> Result<Duration, Error> {
    written
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"some "))
        .flat_map(|line| line.split(u8::is_ascii_whitespace))
        .find_map(|field| field.strip_prefix(b"total="))
        .and_then(count)
        .map(Duration::from_micros)
        .ok_or(Error::Malformed {
            file: FILE,
            why: "it has no line some with its total",
        })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, read};

    #[test]
    fn the_stall_of_some_task_is_read_in_microseconds() {
        assert_eq!(
            read(
                b"some avg10=1.50 avg60=0.30 avg300=0.06 total=599123\n\
full avg10=1.00 avg60=0.20 avg300=0.04 total=400000\n"
            ),
            Ok(Duration::from_micros(599_123))
        );
    }

    #[test]
    fn a_file_without_its_line_some_is_refused() {
        for written in [
            &b"full avg10=0.00 avg60=0.00 avg300=0.00 total=5\n"[..],
            b"some avg10=0.00 avg60=0.00 avg300=0.00\n",
            b"some avg10=0.00 total=x\n",
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "memory.pressure",
                    why: "it has no line some with its total"
                })
            );
        }
    }
}
