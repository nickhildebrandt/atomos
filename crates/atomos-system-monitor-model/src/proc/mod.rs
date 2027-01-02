// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's text under `/proc`, read by pure parsers: one module a
//! file, each `read` taking the bytes the kernel wrote and giving a value or
//! [`Error::Malformed`], never a panic.
//!
//! GNOME System Monitor reads all of this through libgtop; the port reads
//! the files themselves (proc(5)), as libgtop's Linux back end does, so
//! that nothing between the kernel and the window is a library of C. Every
//! file is text the kernel writes in a fixed layout, but a process's name
//! (`comm`) and its command line are written by whoever runs it: they are
//! taken as bytes and made text lossily, and nothing else is read from
//! them. The files' bytes are read by [`crate::reader`], the one module that
//! makes system calls. Two files have their one reader elsewhere, as every
//! reader of them does (§5d rule 28): a process's status, whose users
//! `atomos_peer::status` reads, and the machine's memory,
//! `atomos_syscall_process::meminfo`, which [`meminfo`] takes its lines
//! from.

pub mod cgroup;
pub mod cmdline;
pub mod cpu;
pub mod diskstats;
pub mod inet;
pub mod io;
pub mod maps;
pub mod meminfo;
pub mod net_dev;
pub mod stat;
pub mod statm;
pub mod unix;
pub mod uptime;

/// The clock tick the kernel counts a process's times and start in under
/// `/proc` (`USER_HZ`, which `sysconf(_SC_CLK_TCK)` answers): a hundred a
/// second on every architecture atomos builds for -- x86-64 and arm64 take
/// `include/asm-generic/param.h`'s -- whatever the kernel's own `HZ`.
pub(crate) const USER_HZ: u64 = 100;

atomos_error::error! {
    /// Why a file was not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// What the bytes say is not what the kernel writes in the file.
        #[error("{file} is not as the kernel writes it: {why}")]
        Malformed {
            /// The file, as proc(5) names it: `/proc/<pid>/stat`.
            file: &'static str,
            /// What is wrong with it.
            why: &'static str,
        },
        /// A process's status names no users, as its one reader reads it.
        #[error("/proc/<pid>/status names no users")]
        Status(#[from] atomos_peer::status::Error),
        /// The machine's memory is not as its one reader reads it.
        #[error("/proc/meminfo is not as the kernel writes it")]
        Meminfo(#[from] atomos_syscall_process::meminfo::Error),
    }
}

/// The fields of `line`, as the kernel separates them: by runs of spaces
/// and tabs.
pub(crate) fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|byte| *byte == b' ' || *byte == b'\t')
        .filter(|field| !field.is_empty())
}

/// The first `count` fields of `line` and what follows them, the spaces and
/// tabs before it taken off; nothing where the line has fewer fields. What
/// follows is a field that may hold spaces itself: a path.
pub(crate) fn leading(line: &[u8], count: usize) -> Option<(Vec<&[u8]>, &[u8])> {
    let blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let after_blanks =
        |bytes: &'_ [u8]| -> usize { bytes.iter().take_while(|byte| blank(byte)).count() };
    let mut rest = line;
    let mut taken = Vec::with_capacity(count);
    for _ in 0..count {
        rest = &rest[after_blanks(rest)..];
        let length = rest.iter().position(blank).unwrap_or(rest.len());
        if length == 0 {
            return None;
        }
        taken.push(&rest[..length]);
        rest = &rest[length..];
    }
    Some((taken, &rest[after_blanks(rest)..]))
}

/// The lines of `written`, an empty one passed over.
pub(crate) fn lines(written: &[u8]) -> impl Iterator<Item = &[u8]> {
    written
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
}

/// A field of decimal digits as the number it says; nothing for a field
/// with anything else in it, or one above the type.
pub(crate) fn number<T: std::str::FromStr>(field: &[u8]) -> Option<T> {
    if field.is_empty() || !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// A field of decimal digits after an optional minus sign as the number it
/// says; nothing for anything else, or one beyond the type.
pub(crate) fn signed<T: std::str::FromStr>(field: &[u8]) -> Option<T> {
    let digits = field.strip_prefix(b"-").unwrap_or(field);
    number::<u64>(digits)?;
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// A field of hexadecimal digits as the number it says; nothing for a
/// field with anything else in it, or one above 64 bits.
pub(crate) fn hexadecimal(field: &[u8]) -> Option<u64> {
    if field.is_empty() || field.len() > 16 || !field.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(field).ok()?, 16).ok()
}

/// A `Key:  value kB` line's value in bytes, the unit optional.
fn kilobytes(rest: &[u8]) -> Option<u64> {
    let mut parts = fields(rest);
    let value: u64 = number(parts.next()?)?;
    match (parts.next(), parts.next()) {
        (None, None) => Some(value),
        (Some(b"kB"), None) => value.checked_mul(1024),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, USER_HZ, fields, hexadecimal, kilobytes, leading, lines, number, signed};

    #[test]
    fn fields_are_split_at_runs_of_spaces_and_tabs() {
        let split: Vec<&[u8]> = fields(b" a \t b  c").collect();
        assert_eq!(split, [b"a".as_slice(), b"b", b"c"]);
        let split: Vec<&[u8]> = lines(b"a\n\nb\n").collect();
        assert_eq!(split, [b"a".as_slice(), b"b"]);
        assert_eq!(
            leading(b" a \tb  c d ", 2),
            Some((vec![b"a".as_slice(), b"b"], b"c d ".as_slice()))
        );
        assert_eq!(
            leading(b"a b", 2),
            Some((vec![b"a".as_slice(), b"b"], b"".as_slice()))
        );
        assert_eq!(leading(b"a  ", 2), None);
    }

    #[test]
    fn numbers_are_decimal_digits_within_their_type() {
        assert_eq!(number::<u64>(b"123"), Some(123));
        assert_eq!(number::<u64>(b""), None);
        assert_eq!(number::<u64>(b"+1"), None);
        assert_eq!(number::<u8>(b"256"), None);
        assert_eq!(kilobytes(b"  16 kB"), Some(16 * 1024));
        assert_eq!(kilobytes(b" 7"), Some(7));
        assert_eq!(kilobytes(b" 7 MB"), None);
        assert_eq!(kilobytes(b" 7 kB x"), None);
        assert_eq!(kilobytes(b""), None);
        assert_eq!(kilobytes(b" 18446744073709551615 kB"), None);
    }

    #[test]
    fn signed_and_hexadecimal_fields_are_read_within_their_type() {
        assert_eq!(signed::<i32>(b"-20"), Some(-20));
        assert_eq!(signed::<i32>(b"19"), Some(19));
        assert_eq!(signed::<i32>(b"-"), None);
        assert_eq!(signed::<i32>(b"+1"), None);
        assert_eq!(signed::<i8>(b"-129"), None);
        assert_eq!(signed::<i64>(b"1x"), None);
        assert_eq!(hexadecimal(b"7f"), Some(127));
        assert_eq!(hexadecimal(b"FFFFFFFFFFFFFFFF"), Some(u64::MAX));
        assert_eq!(hexadecimal(b"10000000000000000"), None);
        assert_eq!(hexadecimal(b""), None);
        assert_eq!(hexadecimal(b"0x1"), None);
    }

    /// The clock tick this machine's C library would answer: `AT_CLKTCK`
    /// (17) of the process's auxiliary vector, pairs of native words.
    #[test]
    fn the_clock_tick_is_the_one_the_kernel_hands_every_process() {
        let vector = std::fs::read("/proc/self/auxv").expect("the auxiliary vector");
        let word = std::mem::size_of::<usize>();
        let words: Vec<usize> = vector
            .chunks_exact(word)
            .map(|bytes| {
                let mut native = [0_u8; std::mem::size_of::<usize>()];
                native.copy_from_slice(bytes);
                usize::from_ne_bytes(native)
            })
            .collect();
        let tick = words
            .as_chunks::<2>()
            .0
            .iter()
            .find(|pair| pair[0] == 17)
            .map(|pair| pair[1])
            .expect("an AT_CLKTCK entry");
        assert_eq!(u64::try_from(tick).expect("a tick"), USER_HZ);
    }

    #[test]
    fn an_error_names_the_file_and_what_is_wrong() {
        let error = Error::Malformed {
            file: "/proc/stat",
            why: "it has no cpu line",
        };
        assert_eq!(
            error.to_string(),
            "/proc/stat is not as the kernel writes it: it has no cpu line"
        );
        assert_eq!(
            Error::from(atomos_peer::status::Error::Missing).to_string(),
            "/proc/<pid>/status names no users"
        );
    }
}
