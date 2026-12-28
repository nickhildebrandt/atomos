// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `/proc/stat` (`proc_stat(5)`), as far as the dispatch budget needs it:
//! for each processor, the time the hypervisor kept it stopped, its
//! `steal`. The other columns and lines, and the line of all processors
//! together, are passed over.

use std::time::Duration;

use super::{Error, count};

/// The file, as an error names it.
const FILE: &str = "/proc/stat";

/// The most processors a line may number: Linux's own bound,
/// `CONFIG_NR_CPUS` of 8,192 in Debian's kernels for amd64, past which no
/// kernel writes a line -- and past which a number would only make the
/// reader hold a long list of nothing.
pub const PROCESSORS: usize = 8192;

/// The milliseconds of one clock tick of the file, `USER_HZ`: 100 a second
/// on every architecture atomos builds for, whatever the kernel's own `HZ`.
const TICK_MILLISECONDS: u64 = 10;

/// The time the hypervisor kept each processor stopped, by its number: a
/// processor offline, which has no line, lost nothing.
///
/// # Errors
///
/// [`Error::Malformed`] where a processor's line has a number past
/// [`PROCESSORS`] or none, fewer than the eight counts up to `steal`, or a
/// count that is not one.
pub fn read(written: &[u8]) -> Result<Vec<Duration>, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let mut each = Vec::new();
    for line in written.split(|byte| *byte == b'\n') {
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let Some(number) = fields
            .next()
            .and_then(|key| key.strip_prefix(b"cpu"))
            .filter(|number| !number.is_empty())
        else {
            continue;
        };
        let number = count(number)
            .and_then(|number| usize::try_from(number).ok())
            .filter(|number| *number < PROCESSORS)
            .ok_or_else(|| malformed("a processor's number is not one up to 8,191"))?;
        let columns = fields
            .map(count)
            .collect::<Option<Vec<u64>>>()
            .ok_or_else(|| malformed("a processor's count is no number"))?;
        let [
            _user,
            _nice,
            _system,
            _idle,
            _iowait,
            _irq,
            _softirq,
            steal,
            ..,
        ] = columns[..]
        else {
            return Err(malformed("a processor's line has fewer than eight counts"));
        };
        each.push((
            number,
            Duration::from_millis(steal.saturating_mul(TICK_MILLISECONDS)),
        ));
    }
    // By number, the gaps of processors offline filled with nothing, and of
    // a number named twice the last line kept.
    each.sort_by_key(|(number, _)| *number);
    let mut stolen = Vec::new();
    for (number, steal) in each {
        stolen.resize(number, Duration::ZERO);
        stolen.push(steal);
    }
    Ok(stolen)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, read};

    /// The file of a machine of two processors, as Linux 6.12 writes it.
    const WRITTEN: &[u8] = b"cpu  100 5 50 1000 20 3 2 9 7 0\n\
cpu0 60 2 30 500 10 2 1 1 7 0\n\
cpu1 40 3 20 500 10 1 1 8 0 0\n\
intr 12345 0 0\n\
ctxt 99999\n\
btime 1766300000\n\
softirq 1 2 3\n";

    #[test]
    fn each_processor_s_steal_is_read_in_ticks_of_ten_milliseconds() {
        assert_eq!(
            read(WRITTEN),
            Ok(vec![Duration::from_millis(10), Duration::from_millis(80)])
        );
    }

    #[test]
    fn a_processor_offline_lost_nothing_and_the_order_is_by_number() {
        assert_eq!(
            read(b"cpu 0 0 0 0 0 0 0 0\ncpu2 0 0 0 0 0 0 0 3\ncpu0 0 0 0 0 0 0 0 1\n"),
            Ok(vec![
                Duration::from_millis(10),
                Duration::ZERO,
                Duration::from_millis(30)
            ])
        );
        // A number named twice is its last line; a count too large for
        // milliseconds is their bound.
        assert_eq!(
            read(b"cpu0 0 0 0 0 0 0 0 1\ncpu0 0 0 0 0 0 0 0 2\n"),
            Ok(vec![Duration::from_millis(20)])
        );
        assert_eq!(
            read(b"cpu0 0 0 0 0 0 0 0 18446744073709551615\n"),
            Ok(vec![Duration::from_millis(u64::MAX)])
        );
    }

    #[test]
    fn a_file_without_its_counts_is_refused_with_why() {
        for (written, why) in [
            (
                &b"cpux 1 2 3 4 5 6 7 8\n"[..],
                "a processor's number is not one up to 8,191",
            ),
            (
                b"cpu8192 1 2 3 4 5 6 7 8\n",
                "a processor's number is not one up to 8,191",
            ),
            (
                b"cpu0 1 2 3 4 5 6 7\n",
                "a processor's line has fewer than eight counts",
            ),
            (
                b"cpu0 1 2 3 4 5 6 7 x\n",
                "a processor's count is no number",
            ),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/stat",
                    why
                })
            );
        }
    }
}
