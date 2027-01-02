// SPDX-License-Identifier: Apache-2.0

//! A package's version, and the order Debian puts versions in.
//!
//! **Its syntax** (Debian Policy 5.6.12) is `[epoch:]upstream[-revision]`:
//! an epoch of digits, an upstream version that holds letters, digits and
//! `.+~-`, and a revision after the last hyphen that holds letters, digits
//! and `.+~`. [`read`] refuses what the policy does not allow -- a colon in
//! an upstream version too, which dpkg still reads for the sake of packages
//! older than the rule, and a character outside the policy's set, of which
//! dpkg only warns: stricter than dpkg, by Policy -- and an epoch past the
//! largest dpkg reads. An
//! upstream version *should* start with a digit, the policy says, and dpkg
//! reads one that does not with a warning: so does [`read`], or one such
//! version in the archive's index would refuse the whole of it.
//!
//! **Its order** is the newest the archive offers: a package comes in more
//! than one suite -- `trixie`, and its updates and security suites -- and
//! the one a build takes is the newest, as apt would (Q-094). The order is
//! not a string's: `1.0~rc1` comes before `1.0`, `1.10` after `1.9`, and an
//! epoch -- `1:` -- before everything else. [`compare`] is dpkg's own
//! algorithm, held to `dpkg --compare-versions` in the oracle tests; like
//! dpkg's, it orders any two texts, a version or not.

use std::cmp::Ordering;

atomos_error::error! {
    /// Why a text is not a version.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Nothing at all.
        #[error("an empty version")]
        Empty,
        /// An epoch that is not a number, or past the largest dpkg reads.
        #[error("{0:?}: its epoch is not a number dpkg reads")]
        Epoch(String),
        /// An upstream version of nothing.
        #[error("{0:?}: its upstream version is empty")]
        Upstream(String),
        /// A character Policy does not allow where it is.
        #[error("{0:?}: a character Debian Policy 5.6.12 does not allow in a version")]
        Character(String),
        /// A hyphen with no revision after it.
        #[error("{0:?}: a hyphen with no revision after it")]
        Revision(String),
    }
}

/// A version, in its three parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version<'a> {
    /// Its epoch, nought where it writes none.
    pub epoch: u64,
    /// Its upstream version.
    pub upstream: &'a str,
    /// Its revision, empty where it writes none.
    pub revision: &'a str,
}

/// `text` as a version.
///
/// # Errors
///
/// [`Error`], naming what Policy 5.6.12 does not allow.
pub fn read(text: &str) -> Result<Version<'_>, Error> {
    if text.is_empty() {
        return Err(Error::Empty);
    }
    let refused = |error: fn(String) -> Error| Err(error(text.to_owned()));
    let (epoch, rest) = match text.split_once(':') {
        Some((epoch, rest)) => match epoch.parse::<u64>() {
            Ok(number) if number <= EPOCH && epoch.bytes().all(|byte| byte.is_ascii_digit()) => {
                (number, rest)
            }
            _ => return refused(Error::Epoch),
        },
        None => (0, text),
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((_, "")) => return refused(Error::Revision),
        Some((upstream, revision)) => (upstream, revision),
        None => (rest, ""),
    };
    if upstream.is_empty() {
        return refused(Error::Upstream);
    }
    let allowed = |part: &str, also: &[u8]| {
        part.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b".+~".contains(&byte) || also.contains(&byte)
        })
    };
    if !allowed(upstream, b"-") || !allowed(revision, b"") {
        return refused(Error::Character);
    }
    Ok(Version {
        epoch,
        upstream,
        revision,
    })
}

/// The largest epoch dpkg reads: C's `INT_MAX` ("epoch in version is too
/// big", dpkg's `parseversion`).
const EPOCH: u64 = 2_147_483_647;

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
/// before a letter, a letter before anything else. A byte past ASCII is
/// weighed as dpkg weighs it where C's `char` is signed, as on amd64: below
/// ASCII's other signs, above its letters.
fn weight(character: Option<u8>) -> i32 {
    match character {
        None => 0,
        Some(b'~') => -1,
        Some(character) if character.is_ascii_digit() => 0,
        Some(character) if character.is_ascii_alphabetic() => i32::from(character),
        Some(character) => i32::from(character.cast_signed()) + 256,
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

    use super::{Error, Version, compare, read};

    // Technique: examples of Policy 5.6.12's rules, each at its boundary;
    // oracle: the policy, and dpkg's answers for the same pairs.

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
            // A byte past ASCII: below ASCII's other signs, above its
            // letters, as dpkg 1.22 on amd64 answers.
            ("1\u{e9}", "1+", Less),
            ("1\u{e9}", "1z", Greater),
        ] {
            assert_eq!(compare(one, other), expected, "{one} against {other}");
            assert_eq!(
                compare(other, one),
                expected.reverse(),
                "{other} against {one}"
            );
        }
    }

    #[test]
    fn a_version_is_read_into_its_three_parts() {
        let version = |epoch, upstream, revision| Version {
            epoch,
            upstream,
            revision,
        };
        assert_eq!(read("1:1.37.0-6+b9"), Ok(version(1, "1.37.0", "6+b9")));
        assert_eq!(read("2.41"), Ok(version(0, "2.41", "")));
        assert_eq!(read("1.0-rc-1"), Ok(version(0, "1.0-rc", "1")));
        assert_eq!(read("0:7~a+b.c"), Ok(version(0, "7~a+b.c", "")));
        assert_eq!(read("2147483647:1"), Ok(version(2_147_483_647, "1", "")));
        // Not starting with a digit, which the policy says an upstream
        // version should and dpkg reads with a warning.
        assert_eq!(read("a1.0-1"), Ok(version(0, "a1.0", "1")));
    }

    #[test]
    fn what_policy_does_not_allow_is_refused() {
        for (text, refused) in [
            ("", Error::Empty),
            ("a:1", Error::Epoch("a:1".to_owned())),
            (":1", Error::Epoch(":1".to_owned())),
            ("+1:1", Error::Epoch("+1:1".to_owned())),
            ("1.0-", Error::Revision("1.0-".to_owned())),
            ("2147483648:1", Error::Epoch("2147483648:1".to_owned())),
            ("1:", Error::Upstream("1:".to_owned())),
            ("-1", Error::Upstream("-1".to_owned())),
            ("1 0", Error::Character("1 0".to_owned())),
            ("1:1:0", Error::Character("1:1:0".to_owned())),
            ("1.0-1_2", Error::Character("1.0-1_2".to_owned())),
        ] {
            assert_eq!(read(text), Err(refused), "{text:?}");
        }
    }
}
