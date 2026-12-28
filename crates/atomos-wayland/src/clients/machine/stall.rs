// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A control group's memory stalls: the kernel's pressure stall
//! information (`Documentation/accounting/psi.rst`), its `memory.pressure`,
//! of which the line `some` -- the time at least one of the group's tasks
//! waited for memory, reclaiming it or reading back what was reclaimed --
//! is read, by the one reader of a pressure file
//! (`atomos_syscall_process::control_group::pressure`; the coordinator's
//! ruling of 2026-12-29).

use std::time::Duration;

use atomos_syscall_process::control_group::pressure;

use super::Error;

/// The file, as an error names it.
const FILE: &str = "memory.pressure";

/// The time at least one of the group's tasks stalled on memory since it
/// was made.
///
/// # Errors
///
/// [`Error::Malformed`] where the file is no UTF-8, where the one reader
/// of a pressure file refuses it, or where it has no line `some`.
pub fn read(written: &[u8]) -> Result<Duration, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let text = std::str::from_utf8(written).map_err(|_| malformed("it is no UTF-8"))?;
    pressure::read(text)
        .map_err(|_| malformed("it says no pressure its one reader takes"))?
        .some
        .map(|some| some.total)
        .ok_or_else(|| malformed("it has no line some"))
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
        for (written, why) in [
            (
                &b"full avg10=0.00 avg60=0.00 avg300=0.00 total=5\n"[..],
                "it has no line some",
            ),
            (
                &b"some avg10=0.00 avg60=0.00 avg300=0.00\n"[..],
                "it says no pressure its one reader takes",
            ),
            (
                &b"some avg10=0.00 total=x\n"[..],
                "it says no pressure its one reader takes",
            ),
            (&b"\xff"[..], "it is no UTF-8"),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "memory.pressure",
                    why
                })
            );
        }
    }
}
