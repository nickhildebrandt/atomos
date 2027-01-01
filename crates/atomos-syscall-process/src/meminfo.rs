// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's account of the machine's memory, `/proc/meminfo`
//! (`proc_meminfo(5)`), read by its one parser: a line a name, a colon,
//! spaces and a decimal amount, ` kB` after it where the amount is a size
//! in kibibytes -- `MemTotal:       16303512 kB` -- and nothing after it
//! where it is a count -- `HugePages_Total:       0` -- as the kernel's
//! `meminfo_proc_show` writes each. A size is given in bytes.
//!
//! The CI's driver measures the machine it plans on by it, the System
//! Monitor shows the memory and the swap by it, and the tests that hold a
//! share of the memory to what the kernel says read it so: here, beneath
//! atomos-syscall, because the driver links this crate and nothing of the
//! product's above it (decision 0200; §5d rule 28). A program that
//! `ProcSubset=pid` shows no more of `/proc` than its own processes asks
//! `sysinfo(2)` for the same total instead
//! (`atomos_syscall::system::total_memory`).

use std::collections::BTreeSet;

/// What the file says, line by line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meminfo {
    /// Each line's name and its size in bytes -- none for a count -- in
    /// the file's order, each name once.
    lines: Vec<(String, Option<u64>)>,
}

impl Meminfo {
    /// The size the line `name` says, in bytes: none where no line has
    /// the name, or where its line is a count rather than a size.
    #[must_use]
    pub fn bytes(&self, name: &str) -> Option<u64> {
        self.lines
            .iter()
            .find(|(line, _)| line == name)
            .and_then(|(_, bytes)| *bytes)
    }

    /// The memory the kernel manages, `MemTotal`, in bytes: the machine's
    /// RAM less what the kernel keeps for itself, the count `sysinfo(2)`
    /// gives too.
    #[must_use]
    pub fn total(&self) -> Option<u64> {
        self.bytes("MemTotal")
    }
}

atomos_error::error! {
    /// Why the bytes are no account of the memory the kernel writes. Its words
    /// name the line, not the file: the bytes may come from another root than
    /// this machine's `/proc`, so the caller, which read them, names the file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A line is not a name, a colon and an amount, or its size is more
        /// bytes than 64 bits count.
        #[error("line {line} is not a name, a colon and an amount as the kernel writes one")]
        Malformed {
            /// The line, counted from 1.
            line: usize,
        },
        /// A line names what a line before it named.
        #[error("line {line} names what a line before it named")]
        Repeated {
            /// The line, counted from 1.
            line: usize,
        },
    }
}

/// The account `input` -- the bytes of `/proc/meminfo` -- gives.
///
/// ```
/// let meminfo = atomos_syscall_process::meminfo::read(
///     b"MemTotal:       16303512 kB\nHugePages_Total:       0\n",
/// )?;
/// assert_eq!(meminfo.total(), Some(16_303_512 * 1024));
/// assert_eq!(meminfo.bytes("HugePages_Total"), None);
/// # Ok::<(), atomos_syscall_process::meminfo::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Malformed`] for a line that is not a name, a colon, spaces and
/// a decimal amount with ` kB` or nothing after it -- an empty one but the
/// end of the file's last among them -- or a size beyond 64 bits of bytes;
/// [`Error::Repeated`] for a name a line before it named.
pub fn read(input: &[u8]) -> Result<Meminfo, Error> {
    let input = input.strip_suffix(b"\n").unwrap_or(input);
    let mut lines: Vec<(String, Option<u64>)> = Vec::new();
    if input.is_empty() {
        return Ok(Meminfo { lines });
    }
    // The names so far, each looked up once in a set: the bytes may come
    // from another root than this machine's, and a check over every line
    // before would cost as the square of their number.
    let mut named = BTreeSet::new();
    for (index, written) in input.split(|byte| *byte == b'\n').enumerate() {
        let line = index + 1;
        let (name, bytes) = entry(written).ok_or(Error::Malformed { line })?;
        if !named.insert(name.clone()) {
            return Err(Error::Repeated { line });
        }
        lines.push((name, bytes));
    }
    Ok(Meminfo { lines })
}

/// A line's name and its size in bytes, none for a count; nothing where it
/// is no line the kernel writes.
fn entry(written: &[u8]) -> Option<(String, Option<u64>)> {
    let colon = written.iter().position(|byte| *byte == b':')?;
    let (name, rest) = (&written[..colon], &written[colon + 1..]);
    if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let rest = &rest[rest.iter().take_while(|byte| **byte == b' ').count()..];
    let (digits, kibibytes) = match rest.strip_suffix(b" kB") {
        Some(digits) => (digits, true),
        None => (rest, false),
    };
    let amount = decimal(digits)?;
    let bytes = if kibibytes {
        Some(amount.checked_mul(1024)?)
    } else {
        None
    };
    Some((name.iter().copied().map(char::from).collect(), bytes))
}

/// The number decimal digits say, as the kernel writes one -- no zero
/// before another digit -- within 64 bits; nothing for anything else.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty()
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    digits.iter().try_fold(0_u64, |value, digit| {
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};

    /// The start of `/proc/meminfo` as Linux 6.12 writes it on x86-64, and
    /// a count and a name with parentheses from further down.
    const WRITTEN: &[u8] = b"MemTotal:       16303512 kB\n\
MemFree:         1234567 kB\n\
MemAvailable:    9876543 kB\n\
Buffers:          123456 kB\n\
Cached:          4567890 kB\n\
SwapCached:            0 kB\n\
Active(file):    1048576 kB\n\
SReclaimable:     345678 kB\n\
SwapTotal:       8388604 kB\n\
SwapFree:        8000000 kB\n\
HugePages_Total:       0\n\
DirectMap1G:    134217728 kB\n";

    /// Verifies: REQ-CI-353, M22.29. Technique: partition. Oracle:
    /// specification -- `proc_meminfo(5)`: each value in kibibytes where
    /// `kB` follows it, a count of pages where nothing does.
    #[test]
    fn each_size_is_read_in_bytes_and_a_count_is_no_size() {
        let meminfo = read(WRITTEN).expect("the kernel's own lines");
        assert_eq!(meminfo.total(), Some(16_303_512 * 1024));
        assert_eq!(meminfo.bytes("MemAvailable"), Some(9_876_543 * 1024));
        assert_eq!(meminfo.bytes("SwapCached"), Some(0));
        assert_eq!(meminfo.bytes("Active(file)"), Some(1_048_576 * 1024));
        assert_eq!(meminfo.bytes("DirectMap1G"), Some(134_217_728 * 1024));
        assert_eq!(meminfo.bytes("HugePages_Total"), None, "a count");
        assert_eq!(meminfo.bytes("Hugepagesize"), None, "no such line");
        // Without its last newline, and with nothing at all.
        let cut = &WRITTEN[..WRITTEN.len() - 1];
        assert_eq!(read(cut), Ok(meminfo));
        assert_eq!(read(b"").map(|empty| empty.total()), Ok(None));
        assert_eq!(read(b"\n").map(|empty| empty.total()), Ok(None));
    }

    /// Verifies: REQ-CI-353, M22.29. Technique: partition, boundary.
    /// Oracle: specification -- a line of `proc_meminfo(5)` is a name, a
    /// colon and a decimal amount, `kB` or nothing after it, and a size is
    /// no more bytes than 64 bits count.
    #[test]
    fn a_line_the_kernel_does_not_write_is_refused_with_its_number() {
        for wrong in [
            &b"MemTotal 16303512 kB"[..],
            b": 1 kB",
            b"Mem Total: 1 kB",
            b"MemTotal: kB",
            b"MemTotal:",
            b"MemTotal: 1 MB",
            b"MemTotal: 1 kB ",
            b"MemTotal: 1  kB",
            b"MemTotal: 1kB",
            b"MemTotal: -1 kB",
            b"MemTotal: +1 kB",
            b"MemTotal: 01 kB",
            b"MemTotal:\t1 kB",
            b"MemTotal: 1 kB\r",
            b"Mem\xc3\xa4: 1 kB",
            b"",
        ] {
            let mut written = b"MemFree: 1 kB\n".to_vec();
            written.extend_from_slice(wrong);
            written.extend_from_slice(b"\nSwapFree: 1 kB\n");
            assert_eq!(
                read(&written),
                Err(Error::Malformed { line: 2 }),
                "{:?}",
                String::from_utf8_lossy(wrong)
            );
        }
        // The largest size 64 bits of bytes hold, and the kibibyte past
        // it; the largest count, and the one past it.
        let largest = u64::MAX / 1024;
        let at = format!("MemTotal: {largest} kB\n");
        assert_eq!(
            read(at.as_bytes()).map(|meminfo| meminfo.total()),
            Ok(Some(largest * 1024))
        );
        let past = format!("MemTotal: {} kB\n", largest + 1);
        assert_eq!(read(past.as_bytes()), Err(Error::Malformed { line: 1 }));
        let count = format!("HugePages_Total: {}\n", u64::MAX);
        assert!(read(count.as_bytes()).is_ok(), "the largest count");
        assert_eq!(
            read(b"HugePages_Total: 18446744073709551616\n"),
            Err(Error::Malformed { line: 1 })
        );
    }

    /// Verifies: REQ-CI-353, M22.29. Technique: partition. Oracle:
    /// specification -- the kernel writes each line of its account once,
    /// so a second of one name has no one meaning.
    #[test]
    fn a_name_written_twice_is_refused_at_its_second_line() {
        assert_eq!(
            read(b"MemTotal: 2 kB\nMemFree: 1 kB\nMemTotal: 3 kB\n"),
            Err(Error::Repeated { line: 3 })
        );
    }

    /// Verifies: REQ-CI-353, M22.29. Technique: stress testing (200,000
    /// distinct names, and the first again after them). Oracle: the line
    /// the repetition is refused at, and the check's linear bound: each
    /// name looked up once in a set, so the reading takes well under the
    /// half minute of `Timeout::Answer` in the reading thread's own time
    /// (§5d rule 45), which a check over every line before -- 2·10^10
    /// comparisons -- does not.
    #[test]
    fn many_names_are_told_apart_in_time_linear_in_their_number() {
        use std::fmt::Write as _;

        use atomos_testkit::{own_time::own_time, timeout::Timeout};

        const NAMES: usize = 200_000;
        let mut written = String::new();
        for index in 0..NAMES {
            let _ = writeln!(written, "Line{index}: 1 kB");
        }
        written.push_str("Line0: 2 kB\n");
        let (found, took) = own_time(|| read(written.as_bytes()));
        assert_eq!(found, Err(Error::Repeated { line: NAMES + 1 }));
        assert!(took < Timeout::Answer.duration(), "{took:?}");
    }

    /// Verifies: REQ-CI-353, M22.29. Technique: partition. Oracle:
    /// specification -- each refusal's words, as the CI's driver and the
    /// System Monitor say them after the file they read.
    #[test]
    fn a_refusal_names_its_line() {
        assert_eq!(
            Error::Malformed { line: 4 }.to_string(),
            "line 4 is not a name, a colon and an amount as the kernel writes one"
        );
        assert_eq!(
            Error::Repeated { line: 9 }.to_string(),
            "line 9 names what a line before it named"
        );
    }

    /// Verifies: REQ-CI-353, M22.29. Technique: scenario. Oracle:
    /// observation -- the kernel's own account of this machine, which has
    /// memory and says how much of it is available.
    #[test]
    fn this_machine_s_own_account_is_read() {
        let meminfo = read(&std::fs::read("/proc/meminfo").expect("the kernel's account"))
            .expect("the kernel's own lines");
        let total = meminfo.total().expect("MemTotal");
        assert!(total > 0, "{total}");
        assert!(
            meminfo
                .bytes("MemAvailable")
                .is_some_and(|available| available <= total),
            "MemAvailable within MemTotal"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-353, M22.29. Technique: property. Oracle:
        /// relation -- lines written as the kernel's `show_val_kb` and its
        /// counts write them read back as the sizes and counts written.
        #[test]
        fn lines_written_as_the_kernel_writes_them_read_back(
            sizes in proptest::collection::btree_map("[A-Za-z][A-Za-z0-9_()]{0,15}", 0..u64::MAX / 1024, 0..24),
            padding in 0..12_usize,
        ) {
            let spaces = " ".repeat(padding);
            let written: Vec<String> = sizes
                .iter()
                .enumerate()
                .map(|(index, (name, kibibytes))| {
                    let unit = if index % 3 == 2 { "" } else { " kB" };
                    format!("{name}:{spaces}{kibibytes}{unit}\n")
                })
                .collect();
            let meminfo = read(written.concat().as_bytes()).expect("the kernel's lines");
            for (index, (name, kibibytes)) in sizes.iter().enumerate() {
                let expected = (index % 3 != 2).then_some(kibibytes * 1024);
                prop_assert_eq!(meminfo.bytes(name), expected, "{}", name);
            }
        }
    }
}
