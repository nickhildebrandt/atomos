// SPDX-License-Identifier: Apache-2.0

//! The kernel's log, `/dev/kmsg` (the kernel's `dev-kmsg` ABI): where a
//! program that runs before journald says what it did -- PID 1, and a
//! systemd generator, as systemd's own generators do -- and journald reads
//! it in with the kernel's own lines when it starts. Each write is one
//! record, and the `<N>` before its text is its priority
//! ([`Entry::kernel_record`], the one form of such a record); the kernel
//! puts a record on the console itself where its priority is above the
//! console's level.

use std::io::Write as _;
use std::path::Path;

use crate::Priority;
use crate::entry::Entry;

/// The kernel's log, as the kernel's device names it.
pub const DEVICE: &str = "/dev/kmsg";

/// `line` written into the kernel's log at `log` ([`DEVICE`] on a machine)
/// as one record of `priority`: one write, `<N>` and the line.
///
/// # Errors
///
/// What the system said where `log` could not be opened for writing or
/// the record not written: a process without the right to the device, or
/// none there.
pub fn record(log: &Path, priority: Priority, line: &str) -> Result<(), std::io::Error> {
    written(log, &Entry::kernel_record(priority, line))
}

/// `record`, whole, written into the kernel's log at `log` by one write,
/// which the kernel takes as one record.
///
/// # Errors
///
/// As [`record`].
fn written(log: &Path, record: &str) -> Result<(), std::io::Error> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(log)?
        .write_all(record.as_bytes())
}

/// `message` said by `program` -- a systemd generator, which runs before
/// journald as systemd's own generators do -- into the kernel's log at
/// `log` ([`DEVICE`] on a machine): one [`record`] of `priority`,
/// `<program>: <message>`, where the journal reads it as the program's;
/// and where the log cannot be written to, onto the program's standard
/// error, its priority before it, which systemd reads of a generator.
/// Whether it went into the log.
///
/// Its callers are the two generators, atomos-trial-generator's and
/// atomos-layers-generator's, and no other: `ci/stderr-writers.tsv` grants
/// a generator's standard error by this file's row, which moved here with
/// the code that writes it, so that a third caller would write there
/// unnoticed by the list -- a finding, never a caller.
#[must_use]
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a generator answers systemd, which reads its standard error where the kernel's log cannot be written, never a person (CONTRIBUTING.md §6b)"
)]
pub fn said(log: &Path, program: &str, priority: Priority, message: &str) -> bool {
    // The line ends after the record, cut or not, so that the next starts
    // on a line of its own.
    let record = format!(
        "{}\n",
        Entry::kernel_record(priority, &format!("{program}: {message}"))
    );
    let logged = written(log, &record).is_ok();
    if !logged {
        eprint!("{record}");
    }
    logged
}

#[cfg(test)]
mod tests {
    use super::{DEVICE, record, said};
    use crate::Priority;

    /// Requirement: the kernel's `dev-kmsg` ABI -- a record is one write,
    /// its priority the `<N>` before its text. Technique: example, a file of
    /// the test's own in the device's place, read back whole. Oracle: the
    /// ABI's record format and its device's name, and `sd-daemon(3)`'s
    /// numbers.
    #[test]
    fn a_record_is_one_write_of_its_priority_and_its_line() {
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("kmsg");
        std::fs::write(&log, "").expect("made");
        record(&log, Priority::Error, "atomos-layers-generator: said\n").expect("written");
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "<3>atomos-layers-generator: said\n"
        );
        assert_eq!(DEVICE, "/dev/kmsg");
    }

    /// Requirement: a log that cannot be written is said to the caller,
    /// which says the line elsewhere. Technique: example, a place with no
    /// file.
    /// Oracle: open(2) without `O_CREAT`, which refuses a missing file.
    #[test]
    fn a_log_that_is_not_there_is_refused_and_nothing_is_made() {
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("kmsg");
        let refused = record(&log, Priority::Info, "said\n").expect_err("no log");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
        assert!(!log.exists());
    }

    /// Requirement: a generator says what it did where systemd's own say
    /// it, the kernel's log, as one record naming it, and on its standard
    /// error where it cannot (decision 0152 §5: no machine without its
    /// shares unsaid). Technique: partition -- a log that takes the line,
    /// and none. Oracle: the log's bytes, and what is said of where it
    /// went.
    #[test]
    fn what_a_generator_says_goes_into_the_kernel_s_log_or_else_onto_its_standard_error() {
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("kmsg");
        std::fs::write(&log, "").expect("made");
        assert!(said(
            &log,
            "atomos-layers-generator",
            Priority::Error,
            "unbounded"
        ));
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            "<3>atomos-layers-generator: unbounded\n"
        );
        let none = at.path().join("none/kmsg");
        assert!(!said(
            &none,
            "atomos-trial-generator",
            Priority::Info,
            "laid"
        ));
        assert!(!none.exists());
    }
}
