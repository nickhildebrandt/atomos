// SPDX-License-Identifier: Apache-2.0

//! The longest common subsequence of two sequences of symbols, as the pairs
//! of their places that match: Myers' O(ND) difference algorithm in its
//! linear-space form, which bisects at the middle of the shortest edit
//! script and recurses on either half (E. W. Myers, "An O(ND) Difference
//! Algorithm and Its Variations", Algorithmica 1, 1986, section 4b; the
//! bisection as diff-match-patch writes it).
//!
//! Linear space is the point: an index of a few thousand rows that two
//! blocks rewrote much of asks the quadratic table of the textbook's
//! dynamic programme, or the O(ND) trace of Myers' first form, for hundreds
//! of megabytes. This form keeps two vectors of 2(N+M)+2 places.

/// The pairs `(i, j)` with `a[i] == b[j]` of a longest common subsequence
/// of `a` and `b`, both places strictly increasing.
#[must_use]
pub fn matched<T: PartialEq>(a: &[T], b: &[T]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    let mut forward = vec![0_isize; 2 * (a.len() + b.len()) + 2];
    let mut backward = forward.clone();
    conquered(
        a,
        b,
        (0, 0),
        &mut pairs,
        &mut Vectors {
            forward: &mut forward,
            backward: &mut backward,
        },
    );
    pairs
}

/// The two furthest-reaching vectors, lent to every bisection.
struct Vectors<'a> {
    forward: &'a mut [isize],
    backward: &'a mut [isize],
}

/// The pairs of `a` and `b`, which start at `at` of the whole, added to
/// `pairs` in order: the common head and tail taken off, and what is
/// between split where a shortest edit script crosses its middle.
fn conquered<T: PartialEq>(
    a: &[T],
    b: &[T],
    at: (usize, usize),
    pairs: &mut Vec<(usize, usize)>,
    vectors: &mut Vectors<'_>,
) {
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    pairs.extend((0..head).map(|place| (at.0 + place, at.1 + place)));
    let (a, b) = (&a[head..], &b[head..]);
    let at = (at.0 + head, at.1 + head);
    let tail = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (middle_a, middle_b) = (&a[..a.len() - tail], &b[..b.len() - tail]);
    if let Some((x, y)) = bisected(middle_a, middle_b, vectors) {
        conquered(&middle_a[..x], &middle_b[..y], at, pairs, vectors);
        conquered(
            &middle_a[x..],
            &middle_b[y..],
            (at.0 + x, at.1 + y),
            pairs,
            vectors,
        );
    }
    let (from_a, from_b) = (at.0 + middle_a.len(), at.1 + middle_b.len());
    pairs.extend((0..tail).map(|place| (from_a + place, from_b + place)));
}

/// Where a shortest edit script of `left` and `right` -- their first symbols
/// different and their last -- crosses its middle: a place of each, the
/// script before it one of the halves' and after it the other's. Both are
/// searched for at once, from the start and from the end, each a difference
/// further a round, until their furthest-reaching paths overlap. They
/// overlap within (lefts + rights + 1) / 2 rounds unless the script is every symbol
/// deleted and every symbol inserted: then, and where either is empty,
/// nothing is in common, and there is no place to split at.
fn bisected<T: PartialEq>(
    left: &[T],
    right: &[T],
    vectors: &mut Vectors<'_>,
) -> Option<(usize, usize)> {
    if left.is_empty() || right.is_empty() {
        return None;
    }
    let (lefts, rights) = (signed(left.len()), signed(right.len()));
    let most = (lefts + rights + 1) / 2;
    let offset = most;
    let length = 2 * most + 2;
    let forward = &mut vectors.forward[..usize::try_from(length).unwrap_or_default()];
    let backward = &mut vectors.backward[..forward.len()];
    forward.fill(-1);
    backward.fill(-1);
    forward[place(offset + 1)] = 0;
    backward[place(offset + 1)] = 0;
    let delta = lefts - rights;
    // Where the difference is odd, the forward path is the one that
    // meets the other; where even, the backward one.
    let front = delta % 2 != 0;
    let (mut forward_start, mut forward_end) = (0, 0);
    let (mut backward_start, mut backward_end) = (0, 0);
    for round in 0..most {
        let mut diagonal = -round + forward_start;
        while diagonal <= round - forward_end {
            let at = offset + diagonal;
            let mut x = if diagonal == -round
                || (diagonal != round && forward[place(at - 1)] < forward[place(at + 1)])
            {
                forward[place(at + 1)]
            } else {
                forward[place(at - 1)] + 1
            };
            let mut y = x - diagonal;
            while x < lefts && y < rights && left[place(x)] == right[place(y)] {
                x += 1;
                y += 1;
            }
            forward[place(at)] = x;
            if x > lefts {
                forward_end += 2;
            } else if y > rights {
                forward_start += 2;
            } else if front {
                let other = offset + delta - diagonal;
                if (0..length).contains(&other) && backward[place(other)] != -1 {
                    let reached = lefts - backward[place(other)];
                    if x >= reached {
                        return Some((place(x), place(y)));
                    }
                }
            }
            diagonal += 2;
        }
        let mut diagonal = -round + backward_start;
        while diagonal <= round - backward_end {
            let at = offset + diagonal;
            let mut x = if diagonal == -round
                || (diagonal != round && backward[place(at - 1)] < backward[place(at + 1)])
            {
                backward[place(at + 1)]
            } else {
                backward[place(at - 1)] + 1
            };
            let mut y = x - diagonal;
            while x < lefts
                && y < rights
                && left[place(lefts - x - 1)] == right[place(rights - y - 1)]
            {
                x += 1;
                y += 1;
            }
            backward[place(at)] = x;
            if x > lefts {
                backward_end += 2;
            } else if y > rights {
                backward_start += 2;
            } else if !front {
                let other = offset + delta - diagonal;
                if (0..length).contains(&other) && forward[place(other)] != -1 {
                    let reached = forward[place(other)];
                    let reached_y = offset + reached - other;
                    if reached >= lefts - x {
                        return Some((place(reached), place(reached_y)));
                    }
                }
            }
            diagonal += 2;
        }
    }
    None
}

/// A length as the vectors' signed arithmetic takes it; no slice is longer
/// than `isize::MAX`.
fn signed(length: usize) -> isize {
    isize::try_from(length).unwrap_or(isize::MAX)
}

/// A place in a slice, from the vectors' signed arithmetic, which keeps
/// every place it indexes with at nought or above.
fn place(at: isize) -> usize {
    usize::try_from(at).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::matched;

    /// The length of a longest common subsequence, by the textbook's table.
    fn longest(a: &[u32], b: &[u32]) -> usize {
        let mut table = vec![vec![0_usize; b.len() + 1]; a.len() + 1];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                table[i][j] = if a[i] == b[j] {
                    table[i + 1][j + 1] + 1
                } else {
                    table[i + 1][j].max(table[i][j + 1])
                };
            }
        }
        table[0][0]
    }

    /// Verifies: REQ-CI-509. Technique: example. Oracle: specification (Myers 1986).
    #[test]
    fn the_pairs_of_two_sequences_are_their_longest_common_subsequence() {
        assert_eq!(matched::<u32>(&[], &[]), []);
        assert_eq!(matched::<u32>(&[1, 2, 3], &[]), []);
        assert_eq!(matched(&[1, 2, 3], &[1, 2, 3]), [(0, 0), (1, 1), (2, 2)]);
        assert_eq!(matched(&[1, 2, 3], &[4, 5]), []);
        assert_eq!(matched(&[1, 2, 3, 4], &[1, 3, 4]), [(0, 0), (2, 1), (3, 2)]);
        assert_eq!(matched(&[7, 1, 2, 8], &[9, 1, 2, 6]), [(1, 1), (2, 2)]);
        // Myers' own example: ABCABBA against CBABAC, four in common.
        let pairs = matched(&[1, 2, 3, 1, 2, 2, 1], &[3, 2, 1, 2, 1, 3]);
        assert_eq!(pairs.len(), 4);
    }

    /// Verifies: REQ-CI-509. Technique: boundary. Oracle: the textbook's table.
    #[test]
    fn a_path_run_off_the_shorter_side_is_given_up_from_either_end() {
        // A path past the shorter side's end is given up, from the start
        // (the first) and from the end (the second); the bisection goes
        // on along the others.
        for (a, b) in [
            (&[1][..], &[2, 1, 1, 2, 2][..]),
            (&[2, 1], &[2, 2, 0, 0, 0]),
        ] {
            let pairs = matched(a, b);
            assert_eq!(pairs.len(), longest(a, b), "{a:?} {b:?}");
            assert!(pairs.iter().all(|&(i, j)| a[i] == b[j]), "{pairs:?}");
        }
    }

    /// Verifies: REQ-CI-509. Technique: boundary. Oracle: specification.
    #[test]
    fn a_long_sequence_rewritten_throughout_is_matched_in_little_memory() {
        let a: Vec<u32> = (0..20_000).collect();
        let b: Vec<u32> = (0..20_000)
            .map(|x| if x % 3 == 0 { x + 1_000_000 } else { x })
            .collect();
        let pairs = matched(&a, &b);
        assert_eq!(pairs.len(), 20_000 - 6_667);
        assert!(pairs.iter().all(|&(i, j)| a[i] == b[j]));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-509. Technique: property. Oracle: the textbook's table.
        #[test]
        fn every_pair_matches_in_order_and_none_is_missing(
            a in proptest::collection::vec(0_u32..4, 0..40),
            b in proptest::collection::vec(0_u32..4, 0..40),
        ) {
            let pairs = matched(&a, &b);
            for &(i, j) in &pairs {
                prop_assert_eq!(a[i], b[j]);
            }
            for window in pairs.windows(2) {
                prop_assert!(window[0].0 < window[1].0 && window[0].1 < window[1].1);
            }
            prop_assert_eq!(pairs.len(), longest(&a, &b));
        }
    }
}
