// SPDX-License-Identifier: Apache-2.0

//! A share of the machine's memory: the per cent an image carries for one
//! of the kernel's tables -- the ARC's most (decision 0054), the connection
//! table's size (measurement 0097) -- of the memory the machine has, which
//! only the machine knows.
//!
//! The image carries the share as a file of its own, a line of comment or a
//! number from 1 to 100, the one number the file holds ([`Share::read`]);
//! the machine's memory is what the kernel counts as its RAM, `MemTotal` of
//! `/proc/meminfo`, in bytes. The share of it is worked out in whole bytes,
//! `memory * share / 100`, rounded down, as the claims that hold each table
//! to it work it out on the machine with `sh`'s arithmetic.
//!
//! And the memory the machine could give a program now ([`available`]):
//! what `atomos test` sizes the worlds it boots beside each other by (rule
//! 3.3, roadmap M0.146); and what of it a machine that runs test machines
//! keeps for the rest of it ([`KEPT_FOR_THE_HOST`]), the one figure the
//! CI's driver and `atomos test` both keep.

/// The memory a machine that runs test machines keeps for the rest of it,
/// never handed to them or to the jobs beside them: four gibibytes (Q-288,
/// measurement 0075) -- what the CI's driver plans its jobs within the
/// machine's memory less, and what `atomos test` keeps beside the worlds
/// it boots at once.
pub const KEPT_FOR_THE_HOST: u64 = 4 << 30;

/// A share of the memory, in per cent: from 1 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(u8);

/// Why a file holds no share.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a share is a whole number from 1 to 100 alone, not {0:?}")]
pub struct Unshared(pub String);

impl Share {
    /// The share `written` -- the text of the image's file -- holds: its
    /// one line that is neither empty nor a comment, a number from 1 to 100.
    ///
    /// # Errors
    ///
    /// [`Unshared`] for anything else: no such line, more than one, or one
    /// that is no number from 1 to 100.
    pub fn read(written: &str) -> Result<Self, Unshared> {
        let mut said = written
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let (Some(line), None) = (said.next(), said.next()) else {
            return Err(Unshared(written.to_owned()));
        };
        line.parse::<u8>()
            .ok()
            .filter(|share| (1..=100).contains(share))
            .map(Self)
            .ok_or_else(|| Unshared(line.to_owned()))
    }

    /// The share, in per cent.
    #[must_use]
    pub const fn percent(self) -> u8 {
        self.0
    }

    /// The share of `memory` bytes, in whole bytes, rounded down: the
    /// hundredths whole, then the rest's share -- each part at most
    /// `memory`, so that no arithmetic overflows on the way.
    #[must_use]
    pub fn of(self, memory: u64) -> u64 {
        let share = u64::from(self.0);
        memory / 100 * share + memory % 100 * share / 100
    }
}

/// The memory the machine could give a program now without swapping, in
/// bytes: `MemAvailable` of `/proc/meminfo` (`proc_meminfo(5)`), the
/// kernel's own estimate -- the memory free, and what of its caches it
/// would take back -- which every kernel since 3.14 writes as the name,
/// a colon, spaces, a count of kibibytes and ` kB`. `meminfo` is the
/// file's text. None where it has no such line, or the line's count is not
/// written as the kernel writes one -- decimal digits, no leading nought
/// but for nought itself -- or its bytes are more than a `u64` holds.
#[must_use]
pub fn available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let count = line.trim_start_matches(' ').strip_suffix(" kB")?;
    let kibibytes = count
        .parse::<u64>()
        .ok()
        .filter(|kibibytes| kibibytes.to_string() == count)?;
    kibibytes.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::{Share, Unshared, available};

    #[test]
    fn the_share_is_the_one_number_beside_the_comments() {
        let read = |written: &str| Share::read(written).map(Share::percent);
        assert_eq!(read("# the ARC\n\n44\n"), Ok(44));
        assert_eq!(read("100"), Ok(100));
        assert_eq!(read("  1  \n# after\n"), Ok(1));
    }

    #[test]
    fn a_share_out_of_range_or_said_twice_or_not_at_all_is_none_and_said() {
        // Partitions: nothing said, said twice, below, above, no number.
        for (written, said) in [
            ("", ""),
            ("# nothing\n", "# nothing\n"),
            ("44\n50\n", "44\n50\n"),
            ("0\n", "0"),
            ("101\n", "101"),
            ("-5\n", "-5"),
            ("half\n", "half"),
        ] {
            assert_eq!(
                Share::read(written),
                Err(Unshared(said.to_owned())),
                "{written:?}"
            );
        }
        assert_eq!(
            Unshared("half".to_owned()).to_string(),
            "a share is a whole number from 1 to 100 alone, not \"half\""
        );
    }

    #[test]
    fn the_share_of_the_memory_is_in_whole_bytes_as_sh_works_it_out() {
        // $(( 2014412 * 1024 * 44 / 100 )), as sh works it out.
        let share = Share::read("44").expect("a share");
        assert_eq!(share.of(2_014_412 * 1024), 907_613_470);
        // The boundaries: none of nothing, all of all, and the largest
        // memory a count holds, whole or in part, with nothing overflowing.
        assert_eq!(share.of(0), 0);
        let whole = Share::read("100").expect("a share");
        assert_eq!(whole.of(u64::MAX), u64::MAX);
        assert_eq!(
            Share::read("50").expect("a share").of(u64::MAX),
            u64::MAX / 2
        );
    }

    /// Requirement rule 3.3 (roadmap M0.146): the memory free to give is
    /// the kernel's own estimate, `MemAvailable`, in bytes. Technique:
    /// partition of the file's lines -- the kernel's own text, the line
    /// missing, a count written otherwise than the kernel writes one, one
    /// too large to be bytes -- and its boundary values. Oracle:
    /// `proc_meminfo(5)` and the text of a build VM's file of 2026-12-26.
    #[test]
    fn the_memory_free_to_give_is_the_kernel_s_estimate_in_bytes() {
        let meminfo = "MemTotal:       263914192 kB\nMemFree:         3105836 kB\n\
                       MemAvailable:   231273924 kB\nBuffers:          523428 kB\n";
        assert_eq!(available(meminfo), Some(231_273_924 * 1024));
        assert_eq!(available("MemAvailable: 0 kB\n"), Some(0));
        // The most a count of bytes holds, and a kibibyte more.
        let most = u64::MAX / 1024;
        assert_eq!(
            available(&format!("MemAvailable: {most} kB")),
            Some(most * 1024)
        );
        for written in [
            "MemTotal:       263914192 kB\nMemFree:         3105836 kB\n",
            "MemAvailable:   231273924\n",
            "MemAvailable:   231273924 MB\n",
            "MemAvailable:   0231273924 kB\n",
            "MemAvailable:   +231273924 kB\n",
            "MemAvailable:   231 273 924 kB\n",
            "MemAvailable:\t231273924 kB\n",
            "MemAvailable:    kB\n",
            " MemAvailable:   231273924 kB\n",
            "",
        ] {
            assert_eq!(available(written), None, "{written:?}");
        }
        assert_eq!(available(&format!("MemAvailable: {} kB", most + 1)), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement rule 3.3 (roadmap M0.146): any count of kibibytes the
        /// kernel writes, among the file's other lines, is read as its
        /// bytes. Technique: random counts up to the most whose bytes a
        /// `u64` holds, right-aligned as the kernel pads them. Oracle: the
        /// count times 1024.
        #[test]
        fn any_count_the_kernel_writes_is_read_as_its_bytes(kibibytes in 0..=u64::MAX / 1024) {
            let meminfo = format!(
                "MemTotal:       263914192 kB\nMemAvailable:   {kibibytes:>8} kB\nCached: 1 kB\n"
            );
            proptest::prop_assert_eq!(available(&meminfo), Some(kibibytes * 1024));
        }

        /// The share of any memory is never more than the memory, and is
        /// the share of it, rounded down: within a hundredth of a byte
        /// times the share of being exact.
        #[test]
        fn the_share_of_any_memory_is_its_share_rounded_down(
            memory: u64,
            percent in 1u8..=100,
        ) {
            let share = Share::read(&percent.to_string()).expect("a share");
            let bytes = share.of(memory);
            proptest::prop_assert!(bytes <= memory);
            let exact = u128::from(memory) * u128::from(percent);
            proptest::prop_assert!(u128::from(bytes) * 100 <= exact);
            proptest::prop_assert!(exact < (u128::from(bytes) + 1) * 100);
        }
    }
}
