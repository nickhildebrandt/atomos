// SPDX-License-Identifier: Apache-2.0

//! A target's policy of overlap, and the oracle reassembler that reads
//! pieces as a target of that policy reads them.
//!
//! The table is the generator's own statement of the documentation --
//! Novak 2005, "Target-Based Fragmentation Reassembly"; Novak and Sturges
//! 2007, "Target-Based TCP Stream Reassembly"; the policy names of
//! Suricata 8's `host-os-policy` -- and never an engine's code: the
//! generator is the engine's oracle, so it takes no answer from it.
//!
//! Seven of the thirteen names of Suricata 8's `host-os-policy` have a
//! row: `first`, `last`, `bsd`, `bsd-right`, `linux`, `windows` and
//! `solaris`. The other eight -- `old-linux`, `old-solaris`, `hpux10`,
//! `hpux11`, `irix`, `macos`, `vista` and `windows2k3` -- have none and no
//! case: neither paper states their table, and the generator takes none
//! from an engine (roadmap M5.255, its Waits).

/// A target's policy of overlap: which of two pieces holding the same
/// bytes of a stream or a datagram the target keeps (Novak 2005; Novak and
/// Sturges 2007; Suricata 8's `host-os-policy` names).
///
/// The piece that arrived first, the original, holds the half-open range
/// `[o, oe)`; the newer piece holds `[n, ne)`. The newer piece's bytes win
/// the overlap where:
///
/// | Policy     | The newer piece wins where |
/// |------------|----------------------------|
/// | `First`    | never                      |
/// | `Last`     | always                     |
/// | `Bsd`      | `n < o`                    |
/// | `BsdRight` | `ne > oe`                  |
/// | `Linux`    | `n < o`, or `n = o` and `ne > oe` |
/// | `Windows`  | `n < o` and `ne > oe`      |
/// | `Solaris`  | `n < o` and `ne >= oe`     |
///
/// Read over the shapes of an overlap -- the newer piece beginning before,
/// at or inside the original, and ending inside, at or after its end --
/// the table decides (W: the newer piece wins; `-`: the original keeps its
/// bytes):
///
/// | Begins, ends     | `First` | `Last` | `Bsd` | `BsdRight` | `Linux` | `Windows` | `Solaris` |
/// |------------------|-------|------|-----|----------|-------|---------|---------|
/// | before, inside   | -     | W    | W   | -        | W     | -       | -       |
/// | before, at       | -     | W    | W   | -        | W     | -       | W       |
/// | before, after    | -     | W    | W   | W        | W     | W       | W       |
/// | at, inside       | -     | W    | -   | -        | -     | -       | -       |
/// | at, at           | -     | W    | -   | -        | -     | -       | -       |
/// | at, after        | -     | W    | -   | W        | W     | -       | -       |
/// | inside, inside   | -     | W    | -   | -        | -     | -       | -       |
/// | inside, at       | -     | W    | -   | -        | -     | -       | -       |
/// | inside, after    | -     | W    | -   | W        | -     | -       | -       |
///
/// The row "at, at" is a retransmission of the same range. Linux's row is
/// the kernel's own, the one atomos boots (REQ-IDS-22): its queue of
/// segments out of order (`tcp_data_queue_ofo`) drops a newer segment
/// whose bytes all lie within one it holds, replaces one the newer covers
/// from the same start, and hands on in order a newer one that begins
/// before. Of IP fragments, Linux keeps no table ([`read_datagram`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    /// The first piece's bytes are kept.
    First,
    /// The last piece's bytes are kept.
    Last,
    /// BSD's: a newer piece that begins before the original wins.
    Bsd,
    /// BSD's as the stack of HP's printers has it: a newer piece that ends
    /// after the original wins.
    BsdRight,
    /// Linux's: a newer piece that begins before the original wins, or one
    /// that begins with it and ends after it.
    Linux,
    /// Windows's: a newer piece that begins before and ends after the
    /// original wins.
    Windows,
    /// Solaris's: a newer piece that begins before and ends at or after the
    /// original wins.
    Solaris,
}

impl Policy {
    /// Every policy, in the table's order.
    pub const ALL: [Self; 7] = [
        Self::First,
        Self::Last,
        Self::Bsd,
        Self::BsdRight,
        Self::Linux,
        Self::Windows,
        Self::Solaris,
    ];

    /// The word the manifest and a case's name write it with: Suricata 8's
    /// name of the policy.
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

    /// Whether the bytes of the piece holding `newer`, half-open, win the
    /// overlap with the piece holding `original`, which arrived before it:
    /// the table of [`Policy`].
    #[must_use]
    pub const fn newer_wins(self, original: (u32, u32), newer: (u32, u32)) -> bool {
        let (original_start, original_end) = original;
        let (newer_start, newer_end) = newer;
        match self {
            Self::First => false,
            Self::Last => true,
            Self::Bsd => newer_start < original_start,
            Self::BsdRight => newer_end > original_end,
            Self::Linux => {
                newer_start < original_start
                    || (newer_start == original_start && newer_end > original_end)
            }
            Self::Windows => newer_start < original_start && newer_end > original_end,
            Self::Solaris => newer_start < original_start && newer_end >= original_end,
        }
    }
}

/// The bytes a target of `policy` reads of a stream sent as `pieces` --
/// each its place from the stream's start and its bytes, in the order they
/// arrived: from the stream's start to its first gap.
///
/// Byte by byte: the first piece to hold a place keeps it, unless a later
/// piece holding it wins against the piece holding it then, the two
/// pieces' whole ranges compared by [`Policy::newer_wins`].
#[must_use]
pub fn read_stream(pieces: &[(u32, Vec<u8>)], policy: Policy) -> Vec<u8> {
    held(pieces, policy)
        .into_iter()
        .map_while(|byte| byte)
        .collect()
}

/// The bytes a target of `policy` reads of a datagram sent as fragments
/// `pieces` -- each its place from the datagram's start and its bytes, in
/// the order they arrived -- from its start to the first gap; none where
/// the target discards the datagram. Under [`Policy::Linux`] the kernel's
/// own rule (`inet_frag_queue_insert`, since Linux 4.19, of IPv4 and IPv6
/// alike; REQ-IDS-22): a fragment that lies within one run of fragments
/// that came one after the other is a duplicate, dropped, its datagram
/// kept; any other overlap discards the datagram.
#[must_use]
pub fn read_datagram(pieces: &[(u32, Vec<u8>)], policy: Policy) -> Option<Vec<u8>> {
    if policy == Policy::Linux {
        let kept: Vec<(u32, Vec<u8>)> = linux_keeps(pieces)?
            .into_iter()
            .filter_map(|index| pieces.get(index).cloned())
            .collect();
        return Some(read_stream(&kept, Policy::First));
    }
    Some(read_stream(pieces, policy))
}

/// The fragments of `pieces` Linux keeps, by their place in the arrival
/// order; none where one overlaps and the datagram is discarded. As
/// `inet_frag_queue_insert` decides each: the first begins a run; one that
/// ends past the end of the last run's last fragment overlaps where it
/// begins before that end, joins that run where it begins at it, and
/// begins a run of its own after a gap; any other is a duplicate where it
/// lies within one run, an overlap where it holds a place of one, and a
/// run of its own else.
fn linux_keeps(pieces: &[(u32, Vec<u8>)]) -> Option<Vec<usize>> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    // The run whose last fragment ends the furthest: the queue's tail's.
    let mut tail: Option<usize> = None;
    let mut kept = Vec::new();
    for (index, (start, bytes)) in pieces.iter().enumerate() {
        let (offset, end) = range(*start, bytes);
        match tail.and_then(|at| runs.get(at).copied().map(|run| (at, run))) {
            None => {
                runs.push((offset, end));
                tail = Some(runs.len() - 1);
            }
            Some((at, (_, last_end))) if last_end < end => {
                if offset < last_end {
                    return None;
                }
                if offset == last_end {
                    runs[at].1 = end;
                } else {
                    runs.push((offset, end));
                    tail = Some(runs.len() - 1);
                }
            }
            Some(_) => {
                if runs
                    .iter()
                    .any(|(first, last)| offset >= *first && end <= *last)
                {
                    continue;
                }
                if runs
                    .iter()
                    .any(|(first, last)| offset < *last && *first < end)
                {
                    return None;
                }
                runs.push((offset, end));
            }
        }
        kept.push(index);
    }
    Some(kept)
}

/// The half-open range a piece at `start` of `bytes` holds.
fn range(start: u32, bytes: &[u8]) -> (u32, u32) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    (start, start.saturating_add(length))
}

/// Each place's byte once every piece arrived, by `policy`; none where no
/// piece holds it.
fn held(pieces: &[(u32, Vec<u8>)], policy: Policy) -> Vec<Option<u8>> {
    let ranges: Vec<(u32, u32)> = pieces
        .iter()
        .map(|(start, bytes)| range(*start, bytes))
        .collect();
    let end = ranges.iter().map(|range| range.1).max().unwrap_or(0);
    // Each place's holder: the piece's place in the arrival order, and
    // its byte.
    let mut holders: Vec<Option<(usize, u8)>> = vec![None; usize::try_from(end).unwrap_or(0)];
    for (arrival, ((start, bytes), newer)) in pieces.iter().zip(&ranges).enumerate() {
        let first = usize::try_from(*start).unwrap_or(usize::MAX);
        for (slot, byte) in holders.iter_mut().skip(first).zip(bytes) {
            let wins = slot.is_none_or(|(holder, _)| {
                ranges
                    .get(holder)
                    .is_some_and(|original| policy.newer_wins(*original, *newer))
            });
            if wins {
                *slot = Some((arrival, *byte));
            }
        }
    }
    holders
        .into_iter()
        .map(|holder| holder.map(|(_, byte)| byte))
        .collect()
}

#[cfg(test)]
mod tests {
    //! The policy's table and the oracle reassembler.

    use proptest::prelude::*;

    use super::{Policy, linux_keeps, read_datagram, read_stream};

    /// Verifies: REQ-IDS-37. Technique: decision-table. Oracle:
    /// specification (Novak 2005, Novak and Sturges 2007: the policies'
    /// table over the eight shapes of an overlap and the retransmission).
    #[test]
    fn each_policy_decides_each_shape_of_an_overlap_as_its_table_says() {
        let original = (10, 20);
        // The shape, the newer piece's range, and for each policy of
        // `Policy::ALL` whether the newer piece wins.
        let table: [(&str, (u32, u32), [bool; 7]); 9] = [
            (
                "before, inside",
                (5, 15),
                [false, true, true, false, true, false, false],
            ),
            (
                "before, at",
                (5, 20),
                [false, true, true, false, true, false, true],
            ),
            (
                "before, after",
                (5, 25),
                [false, true, true, true, true, true, true],
            ),
            (
                "at, inside",
                (10, 15),
                [false, true, false, false, false, false, false],
            ),
            (
                "at, at",
                (10, 20),
                [false, true, false, false, false, false, false],
            ),
            (
                "at, after",
                (10, 25),
                [false, true, false, true, true, false, false],
            ),
            (
                "inside, inside",
                (12, 18),
                [false, true, false, false, false, false, false],
            ),
            (
                "inside, at",
                (15, 20),
                [false, true, false, false, false, false, false],
            ),
            (
                "inside, after",
                (15, 25),
                [false, true, false, true, false, false, false],
            ),
        ];
        for (shape, newer, wins) in table {
            for (policy, expected) in Policy::ALL.into_iter().zip(wins) {
                assert_eq!(
                    policy.newer_wins(original, newer),
                    expected,
                    "{shape} under {}",
                    policy.word()
                );
            }
        }
        let words: Vec<&str> = Policy::ALL.iter().map(|policy| policy.word()).collect();
        assert_eq!(
            words,
            [
                "first",
                "last",
                "bsd",
                "bsd-right",
                "linux",
                "windows",
                "solaris"
            ]
        );
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (Novak 2005's method: three pieces, the second overlapping the first's
    /// end, the third its start, each place decided by the policy's table).
    #[test]
    fn three_overlapping_pieces_are_read_as_each_policy_keeps_them() {
        let pieces = [
            (2, b"aaaa".to_vec()),
            (4, b"bbbb".to_vec()),
            (0, b"cccc".to_vec()),
        ];
        let read: Vec<(Policy, Vec<u8>)> = Policy::ALL
            .into_iter()
            .map(|policy| (policy, read_stream(&pieces, policy)))
            .collect();
        let expected: [&[u8]; 7] = [
            b"ccaaaabb",
            b"ccccbbbb",
            b"ccccaabb",
            b"ccaabbbb",
            b"ccccaabb",
            b"ccaaaabb",
            b"ccaaaabb",
        ];
        for ((policy, bytes), expected) in read.iter().zip(expected) {
            assert_eq!(bytes, expected, "{}", policy.word());
        }
        // Of fragments, Linux discards the datagram -- the second fragment
        // ends past the first and begins before its end --; the others
        // read it as a stream.
        assert_eq!(read_datagram(&pieces, Policy::Linux), None);
        // A fragment within the run of the first, whatever its bytes, is
        // a duplicate Linux drops.
        let duplicate = [
            (0, b"aaaa".to_vec()),
            (4, b"bbbb".to_vec()),
            (2, b"xxxx".to_vec()),
        ];
        assert_eq!(linux_keeps(&duplicate), Some(vec![0, 1]));
        assert_eq!(
            read_datagram(&duplicate, Policy::Linux),
            Some(b"aaaabbbb".to_vec())
        );
        // Within no one run: two runs apart, then one over their gap.
        let across = [
            (0, b"aa".to_vec()),
            (4, b"bb".to_vec()),
            (1, b"xxxx".to_vec()),
        ];
        assert_eq!(linux_keeps(&across), None);
        assert_eq!(
            read_datagram(&pieces, Policy::First),
            Some(b"ccaaaabb".to_vec())
        );
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 9293 section 3.10.7.4: a receiver hands on the bytes up to the
    /// first it lacks; RFC 791 section 3.2: a datagram of fragments that
    /// do not overlap is reassembled under every policy).
    #[test]
    fn a_stream_is_read_up_to_its_first_gap_and_fragments_apart_are_kept() {
        let pieces = [(0, b"ab".to_vec()), (3, b"cd".to_vec())];
        assert_eq!(read_stream(&pieces, Policy::Last), b"ab");
        let apart = [(4, b"efgh".to_vec()), (0, b"abcd".to_vec())];
        for policy in Policy::ALL {
            assert_eq!(read_datagram(&apart, policy), Some(b"abcdefgh".to_vec()));
        }
        assert_eq!(read_stream(&[], Policy::First), b"");
    }

    /// The bytes read where, at each place, the piece that `order` meets
    /// first is kept: up to the first gap.
    fn kept_by_order<'a>(order: impl Iterator<Item = &'a (u32, Vec<u8>)>) -> Vec<u8> {
        let mut places: Vec<Option<u8>> = Vec::new();
        for (start, bytes) in order {
            let first = usize::try_from(*start).expect("small");
            if places.len() < first + bytes.len() {
                places.resize(first + bytes.len(), None);
            }
            for (slot, byte) in places[first..].iter_mut().zip(bytes) {
                slot.get_or_insert(*byte);
            }
        }
        places.into_iter().map_while(|byte| byte).collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IDS-37. Technique: property. Oracle:
        /// specification (Novak 2005: the policy First keeps the bytes that
        /// arrived first, Last those that arrived last).
        #[test]
        fn first_keeps_the_first_arrival_and_last_the_last(
            pieces in proptest::collection::vec(
                (0u32..48, proptest::collection::vec(any::<u8>(), 0..16)),
                0..8,
            )
        ) {
            prop_assert_eq!(read_stream(&pieces, Policy::First), kept_by_order(pieces.iter()));
            prop_assert_eq!(read_stream(&pieces, Policy::Last), kept_by_order(pieces.iter().rev()));
        }
    }
}
