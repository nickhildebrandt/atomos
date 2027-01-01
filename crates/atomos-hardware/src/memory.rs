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

/// A share of the memory, in per cent: from 1 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share(u8);

atomos_error::error! {
    /// Why a file holds no share.
    #[error("a share is a whole number from 1 to 100 alone, not {0:?}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unshared(pub String);
}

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

#[cfg(test)]
mod tests {
    use super::{Share, Unshared};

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

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
