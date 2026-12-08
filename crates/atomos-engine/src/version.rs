// SPDX-License-Identifier: Apache-2.0

//! The order Debian puts its versions in.
//!
//! The archive offers a package in more than one suite -- `trixie`, and its
//! updates and security suites -- and the one a build takes is the newest, as
//! apt would (Q-094). "Newest" is Debian policy's comparison (5.6.12), which is
//! not a string's: `1.0~rc1` comes before `1.0`, `1.10` after `1.9`, and an
//! epoch -- `1:` -- before everything else. This is dpkg's own algorithm, held
//! to `dpkg --compare-versions` in the `oracle` tests.

use std::cmp::Ordering;

/// How two versions compare, as dpkg compares them.
#[must_use]
pub fn compare(one: &str, other: &str) -> Ordering {
    let (one_epoch, one_upstream, one_revision) = parts(one);
    let (other_epoch, other_upstream, other_revision) = parts(other);
    one_epoch
        .cmp(&other_epoch)
        .then_with(|| part(one_upstream.as_bytes(), other_upstream.as_bytes()))
        .then_with(|| part(one_revision.as_bytes(), other_revision.as_bytes()))
}

/// A version's epoch, upstream version and revision: `1:1.37.0-6+b9` is 1,
/// `1.37.0` and `6+b9`. No epoch is 0, no revision is empty.
fn parts(version: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match version.split_once(':') {
        Some((epoch, rest)) => (epoch.parse().unwrap_or(0), rest),
        None => (0, version),
    };
    let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
    (epoch, upstream, revision)
}

/// Where a character that is not a digit sorts: `~` before the end, the end
/// before a letter, a letter before anything else.
fn weight(character: Option<u8>) -> i32 {
    match character {
        None => 0,
        Some(b'~') => -1,
        Some(character) if character.is_ascii_digit() => 0,
        Some(character) if character.is_ascii_alphabetic() => i32::from(character),
        Some(character) => i32::from(character) + 256,
    }
}

/// One part of two versions, compared: runs of other characters by
/// [`weight`], runs of digits as numbers, in turn.
fn part(one: &[u8], other: &[u8]) -> Ordering {
    let (mut a, mut b) = (0, 0);
    while a < one.len() || b < other.len() {
        while one.get(a).is_some_and(|c| !c.is_ascii_digit())
            || other.get(b).is_some_and(|c| !c.is_ascii_digit())
        {
            let (left, right) = (weight(one.get(a).copied()), weight(other.get(b).copied()));
            if left != right {
                return left.cmp(&right);
            }
            a += 1;
            b += 1;
        }
        while one.get(a) == Some(&b'0') {
            a += 1;
        }
        while other.get(b) == Some(&b'0') {
            b += 1;
        }
        // As numbers, however long: the longer run of significant digits is
        // the larger, and of two as long the first that differs decides.
        let mut first = Ordering::Equal;
        while one.get(a).is_some_and(u8::is_ascii_digit)
            && other.get(b).is_some_and(u8::is_ascii_digit)
        {
            if first == Ordering::Equal {
                first = one[a].cmp(&other[b]);
            }
            a += 1;
            b += 1;
        }
        if one.get(a).is_some_and(u8::is_ascii_digit) {
            return Ordering::Greater;
        }
        if other.get(b).is_some_and(u8::is_ascii_digit) {
            return Ordering::Less;
        }
        if first != Ordering::Equal {
            return first;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering::{Equal, Greater, Less};

    use super::compare;

    #[test]
    fn versions_sort_as_debian_policy_says() {
        for (one, other, expected) in [
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0+b1", Less),
            ("1.0", "1.0.1", Less),
            ("1.9", "1.10", Less),
            ("1.0a", "1.0", Greater),
            ("1:0.1", "2.0", Greater),
            ("1.0-1", "1.0-2", Less),
            ("1.0-10", "1.0-9", Greater),
            ("1.0", "1.0-0", Equal),
            ("007", "7", Equal),
            ("1.0~~", "1.0~", Less),
            ("1.0~", "1.0", Less),
            ("1:1.37.0-6+b9", "1:1.37.0-6+deb13u1", Less),
            ("2.41-12", "2.41-12+deb13u1", Less),
            ("12345678901234567890", "12345678901234567891", Less),
            // The first digit that differs decides, not the last.
            ("1.20", "1.19", Greater),
        ] {
            assert_eq!(compare(one, other), expected, "{one} against {other}");
            assert_eq!(
                compare(other, one),
                expected.reverse(),
                "{other} against {one}"
            );
        }
    }
}
