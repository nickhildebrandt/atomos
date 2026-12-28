// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A thread's `stat` (`/proc/<pid>/task/<tid>/stat`, `proc_pid_stat(5)`),
//! as far as the dispatch budget needs it: the time the thread spent in
//! the kernel, its 15th field, and the processor it was last on, its 39th.

use std::time::Duration;

use atomos_syscall_process::{accounting, proc_pid};

use super::Error;

/// The file, as an error names it.
const FILE: &str = "/proc/<pid>/task/<tid>/stat";

/// The field of the time in the kernel, `stime`, counted from one.
const SYSTEM: usize = 15;

/// The field of the processor, counted from one.
const PROCESSOR: usize = 39;

/// What a thread's `stat` says of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thread {
    /// The time it spent in the kernel, in ticks of 10 ms.
    pub system: Duration,
    /// The processor it was last on.
    pub processor: usize,
}

/// The thread's time in the kernel and its processor.
///
/// # Errors
///
/// [`Error::Malformed`] where the thread's name has no closing parenthesis,
/// or its time's or its processor's field is missing or no number. The
/// name may hold any byte, parentheses and spaces among them, so the
/// fields after it are counted from its last closing parenthesis.
pub fn read(written: &[u8]) -> Result<Thread, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let written = String::from_utf8_lossy(written);
    if !written.contains(')') {
        return Err(malformed("the thread's name is not closed"));
    }
    let system = proc_pid::stat_number(&written, SYSTEM)
        .ok_or_else(|| malformed("it has no time in the kernel"))?;
    let processor = proc_pid::stat_number(&written, PROCESSOR)
        .and_then(|processor| usize::try_from(processor).ok())
        .ok_or_else(|| malformed("it has no processor's number"))?;
    Ok(Thread {
        system: accounting::TICK.saturating_mul(u32::try_from(system).unwrap_or(u32::MAX)),
        processor,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, Thread, read};

    /// A thread's file as Linux 6.12 writes it, its name with a space and
    /// a parenthesis of its own: 4 ticks in the kernel, last on processor 3.
    const WRITTEN: &[u8] = b"1991 (a (b) c) S 651 651 651 0 -1 4194560 3326 0 13 0 25 4 0 0 20 \
0 9 0 1797 600645632 30544 18446744073709551615 1 1 0 0 0 0 0 4096 17642 0 0 0 -1 3 0 0 0 0 0 \
0 0 0 0 0 0 0 0\n";

    #[test]
    fn the_time_in_the_kernel_and_the_processor_are_read_after_the_name_whatever_it_holds() {
        assert_eq!(
            read(WRITTEN),
            Ok(Thread {
                system: Duration::from_millis(40),
                processor: 3
            })
        );
    }

    #[test]
    fn a_file_without_its_fields_is_refused_with_why() {
        for (written, why) in [
            (&b"1991 (a S 651"[..], "the thread's name is not closed"),
            (b"1991 (a) S 651 651", "it has no time in the kernel"),
            (
                b"1991 (a) S 1 1 1 0 -1 0 0 0 0 0 0 4 0 0 20",
                "it has no processor's number",
            ),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/<pid>/task/<tid>/stat",
                    why
                })
            );
        }
    }
}
