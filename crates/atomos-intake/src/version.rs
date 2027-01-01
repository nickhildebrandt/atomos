// SPDX-License-Identifier: Apache-2.0

//! An upstream's version, as its project numbers its releases, read and
//! ordered.
//!
//! The form, after a source has taken a release's version out of its tag or
//! file name (`openssl-3.5.10` is `3.5.10`, `v258.1` is `258.1`):
//!
//! ```text
//! version     = number *( "." number ) [ "p" number ] [ prerelease ]
//!               [ "+" build ]
//! number      = 1*20DIGIT                    ; up to 2^64 - 1
//! prerelease  = [ "-" / "." / "~" ] ALPHA
//!               *( ALPHA / DIGIT / ( "." / "-" ) ( ALPHA / DIGIT ) )
//! build       = identifier *( "." identifier )
//! identifier  = 1*( ALPHA / DIGIT / "-" )
//! ```
//!
//! - up to [`MAX_NUMBERS`] numbers: the kernel's `6.12.41`, `OpenSSL`'s
//!   `3.5.10`, Chromium's `159.0.8154.112`, systemd's `258.1`, Rust's
//!   `1.101.0`;
//! - `p` and a number, the portable release `OpenSSH` counts after its
//!   version: `10.6p2`;
//! - a pre-release: `7.4-rc3`, `49.alpha`, `2.0.0-alpha.20261113`. A
//!   version that has one is of a development series ([`Version::is_development`]);
//! - semantic versioning's build metadata after a `+`, as a crate of a
//!   Cargo lock carries the version of what it binds: `toml`'s
//!   `1.2.3+spec-1.1.0`, `zstd-sys`'s `2.2.0+zstd.1.6.0`. It is kept in the
//!   text and is no part of the order (semantic versioning 2.0.0, item 10):
//!   `2.2.0+zstd.1.6.0` is the release `2.2.0`.
//!
//! The order is the releases' order: the numbers compared one by one, a
//! number missing read as 0 -- `6.12` and `6.12.0` are one release --
//! then the portable release, then a pre-release before its release, and
//! pre-releases by their runs of letters and of digits, digits as numbers
//! (`rc9` before `rc10`, `alpha` before `beta` before `rc`), letters
//! whatever their case (`RC1` is `rc1`). Anything else
//! is refused by what is wrong with it: no source passes on a version it
//! cannot order. Equal versions may be written apart; [`Version::canonical`]
//! is the one form they share.

use std::cmp::Ordering;
use std::fmt;

/// This reader's own source, as a program was built from it: the
/// schedule's program reads the upstream versions of the adopted crates'
/// index with it, and holds it so that it can say whether a checkout's
/// reader is the one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("version.rs");

/// The most numbers a version has: Chromium's four, with room.
pub const MAX_NUMBERS: usize = 8;

/// The longest version read, in bytes.
pub const MAX_LENGTH: usize = 64;

/// An upstream's version.
#[derive(Debug, Clone)]
pub struct Version {
    /// As it was written, which is how it is said.
    text: String,
    /// Its numbers, trailing zeros removed, so that `6.12` and `6.12.0`
    /// hold the same.
    numbers: Vec<u64>,
    /// The portable release after a `p`, 0 where there is none.
    portable: u64,
    /// A pre-release's runs of letters and of digits.
    prerelease: Vec<Run>,
}

/// A run of a pre-release: letters, or a number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Run {
    /// A number, ordered before any letters.
    Number(u64),
    /// Letters, ordered as ASCII.
    Letters(String),
}

atomos_error::error! {
    /// Why a text is no version.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unversioned {
        /// Nothing.
        #[error("an empty text is no version")]
        Empty,
        /// Longer than [`MAX_LENGTH`].
        #[error("{0} bytes are more than a version's {MAX_LENGTH}")]
        Long(usize),
        /// It does not begin with a number.
        #[error("{0:?} does not begin with a number")]
        NoNumber(String),
        /// A number past `u64`.
        #[error("{0:?} has a number past 2^64 - 1")]
        Overflow(String),
        /// More than [`MAX_NUMBERS`] numbers.
        #[error("{0:?} has more than {MAX_NUMBERS} numbers")]
        Numbers(String),
        /// It ends after a separator.
        #[error("{0:?} ends after a separator, where a pre-release begins")]
        Unfinished(String),
        /// A character no version holds, or one in no place a version holds it.
        #[error("{text:?} has {found:?} at byte {at}, where a version holds none")]
        Character {
            /// The text.
            text: String,
            /// The character.
            found: char,
            /// Its byte.
            at: usize,
        },
    }
}

/// `text` read as a version.
///
/// # Errors
///
/// [`Unversioned`]: what makes it none.
pub fn read(text: &str) -> Result<Version, Unversioned> {
    if text.is_empty() {
        return Err(Unversioned::Empty);
    }
    if text.len() > MAX_LENGTH {
        return Err(Unversioned::Long(text.len()));
    }
    // The build metadata after a `+`, read and set aside: what comes
    // before it is the release.
    let end = text.find('+').unwrap_or(text.len());
    if end < text.len() {
        build(text, end + 1)?;
    }
    let bytes = &text.as_bytes()[..end];
    let refused = |at: usize| Unversioned::Character {
        text: text.to_owned(),
        found: text[at..].chars().next().unwrap_or_default(),
        at,
    };
    if digits_at(bytes, 0) == 0 {
        return Err(Unversioned::NoNumber(text.to_owned()));
    }
    let mut at = 0;
    let mut numbers = Vec::new();
    loop {
        // A number begins here: the first, or one a dot was taken
        // before only because it does.
        let digits = digits_at(bytes, at);
        numbers.push(number(&text[at..at + digits], text)?);
        if numbers.len() > MAX_NUMBERS {
            return Err(Unversioned::Numbers(text.to_owned()));
        }
        at += digits;
        // A dot followed by a number is the next one; a dot followed
        // by letters begins a pre-release.
        if bytes.get(at) == Some(&b'.') && digits_at(bytes, at + 1) > 0 {
            at += 1;
        } else {
            break;
        }
    }
    let mut portable = 0;
    if bytes.get(at) == Some(&b'p') && digits_at(bytes, at + 1) > 0 {
        let digits = digits_at(bytes, at + 1);
        portable = number(&text[at + 1..at + 1 + digits], text)?;
        at += 1 + digits;
    }
    let prerelease = match bytes.get(at) {
        None => Vec::new(),
        Some(b'-' | b'.' | b'~') => runs(text, at + 1, end)?,
        Some(byte) if byte.is_ascii_alphabetic() => runs(text, at, end)?,
        Some(_) => return Err(refused(at)),
    };
    while numbers.len() > 1 && numbers.last() == Some(&0) {
        numbers.pop();
    }
    Ok(Version {
        text: text.to_owned(),
        numbers,
        portable,
        prerelease,
    })
}

impl Version {
    /// Whether it is of a development series: a pre-release, or, where
    /// `odd_minors` -- a project that numbers its development series by an
    /// odd second number, as `GLib` and GTK do -- an odd second number.
    #[must_use]
    pub fn is_development(&self, odd_minors: bool) -> bool {
        !self.prerelease.is_empty() || (odd_minors && self.number(1) % 2 == 1)
    }

    /// The series it is of, named by its first `depth` numbers: `6.12` of
    /// `6.12.41` at depth 2, `258` of `258.1` at depth 1.
    #[must_use]
    pub fn series(&self, depth: Depth) -> Series {
        Series((0..depth.get()).map(|index| self.number(index)).collect())
    }

    /// Its number at `index`, counted from 0, and 0 past the last: the
    /// minor number of `1.100.1` is its number at 1, 100.
    #[must_use]
    pub fn number(&self, index: usize) -> u64 {
        self.numbers.get(index).copied().unwrap_or(0)
    }

    /// As it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The one form every version equal to it is written in: its numbers
    /// without the zeros that end them (at least one number), `p` and the
    /// portable release where there is one, and a pre-release's runs
    /// after a `-`, parted by dots, its letters in lower case -- no build
    /// metadata. `6.12`, `6.12.0` and `6.12.0+x` are all `6.12`;
    /// `1.0-RC1` and `1.0~rc.1` are both `1-rc.1`.
    #[must_use]
    pub fn canonical(&self) -> String {
        let numbers: Vec<String> = self.numbers.iter().map(u64::to_string).collect();
        let mut said = numbers.join(".");
        if self.portable > 0 {
            said.push('p');
            said.push_str(&self.portable.to_string());
        }
        if !self.prerelease.is_empty() {
            let runs: Vec<String> = self
                .prerelease
                .iter()
                .map(|run| match run {
                    Run::Number(number) => number.to_string(),
                    Run::Letters(letters) => letters.clone(),
                })
                .collect();
            said.push('-');
            said.push_str(&runs.join("."));
        }
        said
    }
}

/// The number of a version's first numbers that name its series: 1 for a
/// project whose series is its first number (systemd's 258, Chromium's
/// 159), 2 for one of two (the kernel's 6.12, `OpenSSL`'s 3.5), 3 at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Depth(usize);

impl Depth {
    /// The series named by the first number.
    pub const ONE: Self = Self(1);
    /// The series named by the first two numbers.
    pub const TWO: Self = Self(2);
    /// The series named by the first three numbers.
    pub const THREE: Self = Self(3);

    /// How many numbers.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// A series: the first numbers of its versions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Series(Vec<u64>);

impl fmt::Display for Series {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said: Vec<String> = self.0.iter().map(u64::to_string).collect();
        formatter.write_str(&said.join("."))
    }
}

/// How many ASCII digits begin `bytes` at `at`.
fn digits_at(bytes: &[u8], at: usize) -> usize {
    bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count()
}

/// `digits` as a number, of the version `text`.
fn number(digits: &str, text: &str) -> Result<u64, Unversioned> {
    digits
        .parse()
        .map_err(|_| Unversioned::Overflow(text.to_owned()))
}

/// The build metadata of `text` from byte `at` on: identifiers of
/// letters, digits and hyphens, parted by dots.
fn build(text: &str, at: usize) -> Result<(), Unversioned> {
    if at >= text.len() {
        return Err(Unversioned::Unfinished(text.to_owned()));
    }
    let bytes = text.as_bytes();
    let mut identifier = 0;
    for (index, &byte) in bytes.iter().enumerate().skip(at) {
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            identifier += 1;
        } else if byte == b'.' && identifier > 0 && index + 1 < bytes.len() {
            identifier = 0;
        } else {
            return Err(Unversioned::Character {
                text: text.to_owned(),
                found: text[index..].chars().next().unwrap_or_default(),
                at: index,
            });
        }
    }
    Ok(())
}

/// The pre-release of `text` from byte `at` to `end`, as runs: it begins
/// with a letter and holds letters, digits, dots and hyphens, which only
/// part runs.
fn runs(text: &str, at: usize, end: usize) -> Result<Vec<Run>, Unversioned> {
    let bytes = &text.as_bytes()[..end];
    let refused = |at: usize| Unversioned::Character {
        text: text.to_owned(),
        found: text
            .get(at..)
            .and_then(|rest| rest.chars().next())
            .unwrap_or_default(),
        at,
    };
    if at >= bytes.len() {
        return Err(Unversioned::Unfinished(text.to_owned()));
    }
    if !bytes[at].is_ascii_alphabetic() {
        return Err(refused(at));
    }
    let mut runs = Vec::new();
    let mut index = at;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            let digits = digits_at(bytes, index);
            runs.push(Run::Number(number(&text[index..index + digits], text)?));
            index += digits;
        } else if byte.is_ascii_alphabetic() {
            let letters = bytes[index..]
                .iter()
                .take_while(|byte| byte.is_ascii_alphabetic())
                .count();
            runs.push(Run::Letters(
                text[index..index + letters].to_ascii_lowercase(),
            ));
            index += letters;
        } else if (byte == b'.' || byte == b'-')
            && bytes.get(index + 1).is_some_and(u8::is_ascii_alphanumeric)
        {
            index += 1;
        } else {
            return Err(refused(index));
        }
    }
    Ok(runs)
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let length = self.numbers.len().max(other.numbers.len());
        (0..length)
            .map(|index| self.number(index).cmp(&other.number(index)))
            .find(|order| order.is_ne())
            .unwrap_or(Ordering::Equal)
            .then(self.portable.cmp(&other.portable))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl std::str::FromStr for Version {
    type Err = Unversioned;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        read(text)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Depth, MAX_LENGTH, MAX_NUMBERS, Unversioned, Version, read};

    fn version(text: &str) -> Version {
        read(text).expect(text)
    }

    /// Verifies: REQ-DEP-12. The versions of the upstreams the base follows are read
    /// as their projects write them (roadmap M24.9; debianexit strand S
    /// §1.1). Technique: equivalence partitioning, one form each. Oracle:
    /// the grammar of the module.
    #[test]
    fn every_upstream_s_form_is_read() {
        for text in [
            "6.12.41",
            "7.4",
            "3.5.10",
            "159.0.8154.112",
            "258",
            "258.1",
            "10.6p2",
            "1.101.0",
            "7.4-rc3",
            "49.alpha",
            "49.beta.1",
            "2.0.0-alpha.20261113",
            "1.0~rc1",
            "4.25.1",
        ] {
            assert_eq!(version(text).as_str(), text);
            assert_eq!(version(text).to_string(), text);
            assert_eq!(text.parse::<Version>().expect(text), version(text));
        }
    }

    /// Verifies: REQ-DEP-12. A crate of the workspace's own Cargo lock is
    /// read as the lock writes it, build metadata and all, and ordered as
    /// the release before the `+` (semantic versioning 2.0.0, item 10;
    /// archreview of onewatch, finding 5). Technique: equivalence
    /// partitioning, the lock's seven such versions, and one breaker per
    /// cause of the metadata. Oracle: the lock and the specification.
    #[test]
    fn a_lock_s_build_metadata_is_kept_in_the_text_and_out_of_the_order() {
        for (text, release) in [
            ("0.1.13+1.0.8", "0.1.13"),
            ("1.2.3+spec-1.1.0", "1.2.3"),
            ("1.1.3+spec-1.1.0", "1.1.3"),
            ("0.25.22+spec-1.1.0", "0.25.22"),
            ("1.1.7+spec-1.1.0", "1.1.7"),
            ("1.2.0+spec-1.1.0", "1.2.0"),
            ("2.2.0+zstd.1.6.0", "2.2.0"),
            ("1.0.0-alpha+001", "1.0.0-alpha"),
        ] {
            let read = version(text);
            assert_eq!(read.as_str(), text);
            assert_eq!(read, version(release), "{text}");
            assert_eq!(read.canonical(), version(release).canonical(), "{text}");
        }
        assert!(version("2.2.0+zstd.1.6.0") < version("2.2.1"));
        assert!(version("1.0.0-alpha+001") < version("1.0.0+0"));
        for (text, cause) in [
            ("1.0+", Unversioned::Unfinished("1.0+".to_owned())),
            ("1.0+a..b", refused_at("1.0+a..b", '.', 6)),
            ("1.0+a.", refused_at("1.0+a.", '.', 5)),
            ("1.0+.a", refused_at("1.0+.a", '.', 4)),
            ("1.0+a+b", refused_at("1.0+a+b", '+', 5)),
            ("1.0+a_b", refused_at("1.0+a_b", '_', 5)),
            ("1.0+\u{e9}", refused_at("1.0+\u{e9}", '\u{e9}', 4)),
            ("1.+a", Unversioned::Unfinished("1.+a".to_owned())),
        ] {
            assert_eq!(read(text), Err(cause), "{text}");
        }
    }

    fn refused_at(text: &str, found: char, at: usize) -> Unversioned {
        Unversioned::Character {
            text: text.to_owned(),
            found,
            at,
        }
    }

    /// Verifies: REQ-DEP-12, REQ-DEP-18. Versions equal in the order share
    /// one canonical form, and unequal ones do not. Technique: equivalence
    /// partitioning of the ways one release is written. Oracle: the order's
    /// equality.
    #[test]
    fn equal_versions_share_one_canonical_form() {
        for (forms, canonical) in [
            (&["6.12", "6.12.0", "6.12.0.0", "6.12+x"][..], "6.12"),
            (&["258", "258.0"][..], "258"),
            (&["0", "0.0.0"][..], "0"),
            (&["10.6p2", "10.6.0p2"][..], "10.6p2"),
            (&["1.0-RC1", "1.0~rc.1", "1.0.0-rc-1", "1rc1"][..], "1-rc.1"),
            (&["2.0.0-alpha.20261113"][..], "2-alpha.20261113"),
        ] {
            for form in forms {
                assert_eq!(version(form).canonical(), canonical, "{form}");
            }
        }
        assert_ne!(version("6.12.1").canonical(), version("6.12").canonical());
    }

    /// Verifies: REQ-DEP-12. The releases' order is upstream's (roadmap M24.9).
    /// Technique: boundary values of each comparison. Oracle: the order the
    /// projects released them in.
    #[test]
    fn versions_are_ordered_as_their_projects_released_them() {
        let ascending = [
            "6.12",
            "6.12.1",
            "6.12.9",
            "6.12.10",
            "6.12.122",
            "6.13-rc1",
            "6.13-rc2",
            "6.13-rc10",
            "6.13",
            "10.6p1",
            "10.6p2",
            "10.7",
            "49.alpha",
            "49.beta",
            "49.rc",
            "49",
            "159.0.8154.58",
            "159.0.8154.112",
        ];
        for pair in ascending.windows(2) {
            assert!(
                version(pair[0]) < version(pair[1]),
                "{} < {}",
                pair[0],
                pair[1]
            );
            assert!(
                version(pair[1]) > version(pair[0]),
                "{} > {}",
                pair[1],
                pair[0]
            );
        }
        assert_eq!(version("1.0-RC1"), version("1.0-rc1"));
        assert!(version("1.0-beta") < version("1.0-RC1"));
        assert_eq!(version("6.12"), version("6.12.0"));
        assert_eq!(version("258"), version("258.0.0"));
        assert!(version("2.0.0-alpha.2") < version("2.0.0-alpha.10"));
        assert!(version("2.0.0-alpha") < version("2.0.0-alpha.1"));
    }

    /// Verifies: REQ-DEP-12, REQ-DEP-14. A development series is passed over (roadmap M24.9,
    /// rule 5). Technique: partition. Oracle: the projects' own rules --
    /// a pre-release, and `GLib`'s and GTK's odd second numbers.
    #[test]
    fn a_pre_release_and_an_odd_minor_where_the_project_says_so_are_development() {
        assert!(version("7.4-rc3").is_development(false));
        assert!(version("49.beta").is_development(false));
        assert!(!version("2.91.1").is_development(false));
        assert!(version("2.91.1").is_development(true));
        assert!(!version("2.90.3").is_development(true));
        assert!(!version("49").is_development(true));
    }

    /// Verifies: REQ-DEP-12. The series is named by the project's own count of
    /// numbers. Technique: partition by depth. Oracle: the projects'
    /// series (the kernel's 6.12, systemd's 258).
    #[test]
    fn a_series_is_its_first_numbers() {
        assert_eq!(version("6.12.41").series(Depth::TWO).to_string(), "6.12");
        assert_eq!(
            version("6.12").series(Depth::TWO),
            version("6.12.122").series(Depth::TWO)
        );
        assert_eq!(version("258.1").series(Depth::ONE).to_string(), "258");
        assert_eq!(version("2.42.4").series(Depth::THREE).to_string(), "2.42.4");
        assert!(version("6.12.122").series(Depth::TWO) < version("6.13").series(Depth::TWO));
    }

    /// Verifies: REQ-DEP-12. What is no version is refused by what is wrong with
    /// it, never ordered (§5d rule 39). Technique: one breaker per cause.
    /// Oracle: the grammar.
    #[test]
    fn what_is_no_version_is_refused_by_its_cause() {
        let long = "1.".repeat(MAX_LENGTH);
        let many = ["1"; MAX_NUMBERS + 1].join(".");
        let cases: [(&str, Unversioned); 10] = [
            ("", Unversioned::Empty),
            (&long, Unversioned::Long(long.len())),
            ("v1.2", Unversioned::NoNumber("v1.2".to_owned())),
            (
                "1.99999999999999999999",
                Unversioned::Overflow("1.99999999999999999999".to_owned()),
            ),
            (&many, Unversioned::Numbers(many.clone())),
            (
                "1.2 ",
                Unversioned::Character {
                    text: "1.2 ".to_owned(),
                    found: ' ',
                    at: 3,
                },
            ),
            ("1.", Unversioned::Unfinished("1.".to_owned())),
            (
                "1-rc..1",
                Unversioned::Character {
                    text: "1-rc..1".to_owned(),
                    found: '.',
                    at: 4,
                },
            ),
            ("1~", Unversioned::Unfinished("1~".to_owned())),
            (
                "1-1",
                Unversioned::Character {
                    text: "1-1".to_owned(),
                    found: '1',
                    at: 2,
                },
            ),
        ];
        for (text, cause) in cases {
            let refused = read(text).expect_err(text);
            assert_eq!(atomos_error::said(&refused), cause.to_string());
            assert_eq!(refused, cause, "{text}");
        }
        assert!(matches!(
            read("1p99999999999999999999"),
            Err(Unversioned::Overflow(_))
        ));
        assert!(matches!(
            read("1-rc99999999999999999999"),
            Err(Unversioned::Overflow(_))
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-12. The order is a total order, consistent with
        /// equality. Technique: property. Oracle: the laws of a total
        /// order.
        #[test]
        fn the_order_is_total_and_consistent(
            a in "[0-9]{1,3}(\\.[0-9]{1,3}){0,3}(p[0-9])?(-(rc|alpha|beta)[0-9]?)?",
            b in "[0-9]{1,3}(\\.[0-9]{1,3}){0,3}(p[0-9])?(-(rc|alpha|beta)[0-9]?)?",
            c in "[0-9]{1,3}(\\.[0-9]{1,3}){0,3}",
        ) {
            let (a, b, c) = (version(&a), version(&b), version(&c));
            prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
            prop_assert_eq!(a == b, a.cmp(&b).is_eq());
            if a <= b && b <= c {
                prop_assert!(a <= c);
            }
        }

        /// Verifies: REQ-DEP-12. Any text is read or refused, never a panic, and a
        /// version read says itself as it was written. Technique:
        /// property. Oracle: the round trip.
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,70}") {
            if let Ok(version) = read(&text) {
                prop_assert_eq!(version.as_str(), text.as_str());
                prop_assert_eq!(read(version.as_str()).ok(), Some(version));
            }
        }

        /// Verifies: REQ-DEP-12, REQ-DEP-18. Equal versions, and only
        /// they, share a canonical form, and the canonical form is read
        /// back as the version it names. Technique: property. Oracle: the
        /// order's equality.
        #[test]
        fn the_canonical_form_is_equality_s(
            a in "[0-9]{1,2}(\\.[0-9]{1,2}){0,3}(p[1-3])?([-.~](rc|Alpha|beta)([.-]?[0-9])?)?(\\+[a-z0-9]{1,3})?",
            b in "[0-9]{1,2}(\\.[0-9]{1,2}){0,3}(p[1-3])?([-.~](rc|Alpha|beta)([.-]?[0-9])?)?(\\+[a-z0-9]{1,3})?",
        ) {
            let (a, b) = (version(&a), version(&b));
            let same = a.canonical() == b.canonical();
            prop_assert_eq!(same, a == b);
            prop_assert_eq!(version(&a.canonical()), a);
        }
    }
}
