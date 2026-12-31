// SPDX-License-Identifier: Apache-2.0

//! The target-based policies of overlap (Novak, "Target-Based Fragmentation
//! Reassembly", 2005; Novak and Sturges, "Target-Based TCP Stream
//! Reassembly", 2007): end hosts resolve bytes sent twice at one place
//! differently, so a reader of a copy of the traffic must join fragments
//! -- and segments, 03-idsstream -- as the *target* will, or an evasion
//! shows it bytes the target never reads. The policy is the destination's;
//! one table serves the defragmenter and the stream.
//!
//! Each policy is a rule over two pieces that both hold a byte: the piece
//! held already (the *original*, its first and last place `o` and `oe`)
//! and the one that came after it (the *newer*, `n` and `ne`), each a
//! half-open range of the datagram's or the stream's places. The newer
//! piece's byte is taken where [`Policy::newer_wins`] says so, else the
//! original's stays.
//!
//! The rules are those Novak measured. The defragmenter's tests hold
//! `bsd`, `windows`, `solaris` and `first` to what Suricata 8.0.9 joins of
//! her pattern of seventeen fragments, run on it with each target's word
//! and its joined payloads kept (`tests/fixtures/novak/suricata-8.0.9.txt`); Suricata
//! knows no target by the word `first`, and its `hpux11` keeps the bytes
//! that came first, which is the row `first` is held to. `bsd-right` is
//! Snort's rule (`frag3`'s, for HP's Jetdirect printers), the newer
//! winning where it ends after the original; Suricata 8.0.9 joins its own
//! `bsd-right` otherwise, a difference reported to the coordinator
//! (sourcerewrite1), so `bsd-right` and `last` are held to their
//! definitions alone.
//!
//! Linux is the exception: since 4.19 it joins no overlap at all, but
//! discards the datagram whole, as RFC 5722 asks of IPv6 -- the
//! defragmenter joins a destination of [`Policy::Linux`] by the kernel's
//! own rules (`crate::defragment`'s "Linux's own rules"), not by
//! [`Policy::newer_wins`]. Novak measured Linux before then; her rule stays
//! its [`Policy::newer_wins`] for what is not a fragment, the stream's
//! segments (03-idsstream), which hold it to Linux's TCP themselves.

use std::fmt;
use std::str::FromStr;

/// A target's policy of overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Policy {
    /// The original's bytes always stay (`first`).
    First,
    /// The newer's bytes always win (`last`).
    Last,
    /// The newer wins where it begins before the original (`bsd`).
    Bsd,
    /// The newer wins where it ends after the original (`bsd-right`).
    BsdRight,
    /// Linux (`linux`): a datagram with overlapping fragments discarded
    /// whole; for segments, the newer winning where it begins at or before
    /// the original, as Novak measured it. The default, since a router
    /// knows its networks' hosts only by class, and Linux is the router's
    /// own.
    #[default]
    Linux,
    /// The newer wins where it begins before the original and ends after
    /// it, covering it on both sides (`windows`).
    Windows,
    /// The newer wins where it begins before the original and ends at or
    /// after its end (`solaris`).
    Solaris,
}

impl Policy {
    /// Every policy.
    pub const ALL: [Self; 7] = [
        Self::First,
        Self::Last,
        Self::Bsd,
        Self::BsdRight,
        Self::Linux,
        Self::Windows,
        Self::Solaris,
    ];

    /// The word the configuration names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Last => "last",
            Self::Bsd => "bsd",
            Self::BsdRight => "bsd-right",
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Solaris => "solaris",
        }
    }

    /// Whether, where the original piece `original` and the newer piece
    /// `newer` -- each its first place and the place past its last --
    /// both hold a byte, the newer's byte is the one the target reads.
    #[must_use]
    pub const fn newer_wins(self, original: (u32, u32), newer: (u32, u32)) -> bool {
        let (o, oe) = original;
        let (n, ne) = newer;
        match self {
            Self::First => false,
            Self::Last => true,
            Self::Bsd => n < o,
            Self::BsdRight => ne > oe,
            Self::Linux => n <= o,
            Self::Windows => n < o && ne > oe,
            Self::Solaris => n < o && ne >= oe,
        }
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A word no policy is named by.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} names no policy of overlap: write first, last, bsd, bsd-right, linux, windows or solaris"
)]
pub struct UnknownPolicy(pub String);

impl FromStr for Policy {
    type Err = UnknownPolicy;

    fn from_str(word: &str) -> Result<Self, UnknownPolicy> {
        Self::ALL
            .into_iter()
            .find(|policy| policy.word() == word)
            .ok_or_else(|| UnknownPolicy(word.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, UnknownPolicy};

    /// Verifies: REQ-IDS-17. Technique: decision-table. Oracle:
    /// specification.
    #[test]
    fn each_policy_takes_the_newer_byte_where_its_definition_says() {
        // The original holds places 8 to 16; the newer piece begins
        // before, at or after it, and ends before, at or after its end.
        let original = (8, 16);
        let shapes = [
            ((0, 12), "before, inside"),
            ((0, 16), "before, at the end"),
            ((0, 24), "before, after"),
            ((8, 12), "at, inside"),
            ((8, 16), "at, at the end"),
            ((8, 24), "at, after"),
            ((12, 14), "inside, inside"),
            ((12, 24), "inside, after"),
        ];
        let table: [(Policy, [bool; 8]); 7] = [
            (Policy::First, [false; 8]),
            (Policy::Last, [true; 8]),
            (
                Policy::Bsd,
                [true, true, true, false, false, false, false, false],
            ),
            (
                Policy::BsdRight,
                [false, false, true, false, false, true, false, true],
            ),
            (
                Policy::Linux,
                [true, true, true, true, true, true, false, false],
            ),
            (
                Policy::Windows,
                [false, false, true, false, false, false, false, false],
            ),
            (
                Policy::Solaris,
                [false, true, true, false, false, false, false, false],
            ),
        ];
        for (policy, wins) in table {
            for ((newer, shape), wins) in shapes.iter().zip(wins) {
                assert_eq!(
                    policy.newer_wins(original, *newer),
                    wins,
                    "{policy}: newer {shape}"
                );
            }
        }
    }

    /// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_policy_is_read_by_its_word_and_the_default_is_linux() {
        for policy in Policy::ALL {
            assert_eq!(policy.word().parse(), Ok(policy));
            assert_eq!(policy.to_string(), policy.word());
        }
        assert_eq!(Policy::default(), Policy::Linux);
        assert_eq!(
            "vista".parse::<Policy>(),
            Err(UnknownPolicy("vista".to_owned()))
        );
        assert!(
            UnknownPolicy("x".to_owned())
                .to_string()
                .contains("bsd-right")
        );
    }
}
