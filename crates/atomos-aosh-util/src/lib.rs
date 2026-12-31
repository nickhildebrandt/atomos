// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/util/src/lib.rs`; its crate paths renamed to
//! atomos's crates, its items documented, the clock's microseconds taken
//! without a cast that could wrap, `perror`'s message the C library's as the
//! standard library reads it (no `unsafe`, no `nix`), the uppercase and
//! lowercase of a character taken without an `unwrap`, the Shell's one
//! property-test helper taken in, and its tests named as the sentences they
//! prove, the test's macro a function.
//!
//! Generic utilities library.
//!
//! ```
//! use atomos_aosh_util::wcsfilecmp;
//! use atomos_aosh_widestring::{L, wstr};
//!
//! // Runs of digits compare as numbers.
//! let mut names: Vec<&wstr> = vec![L!("file12.txt"), L!("file5.txt"), L!("file1.txt")];
//! names.sort_by(|a, b| wcsfilecmp(a, b));
//! assert_eq!(names, [L!("file1.txt"), L!("file5.txt"), L!("file12.txt")]);
//! ```

#![forbid(unsafe_code)]

use std::{cmp::Ordering, fmt::Debug, io, time};

use atomos_aosh_widestring::wstr;
use rand::SeedableRng as _;

// The generator [`property`] hands each case's draw, and the methods that
// draw from it: rand's, named here so that the Shell's crates draw their
// cases from the one helper without a dependency of their own on rand; they
// go with the helper (see its line).
pub use rand::{RngExt, rngs::SmallRng};

/// Compares two wide character strings with an (arguably) intuitive ordering. This function tries
/// to order strings in a way which is intuitive to humans with regards to sorting strings
/// containing numbers.
///
/// Most sorting functions would sort the strings 'file1.txt' 'file5.txt' and 'file12.txt' as:
///
/// file1.txt
/// file12.txt
/// file5.txt
///
/// This function regards any sequence of digits as a single entity when performing comparisons, so
/// the output is instead:
///
/// file1.txt
/// file5.txt
/// file12.txt
///
/// Which most people would find more intuitive.
///
/// This won't return the optimum results for numbers in bases higher than ten, such as hexadecimal,
/// but at least a stable sort order will result.
///
/// This function performs a two-tiered sort, where difference in case and in number of leading
/// zeroes in numbers only have effect if no other differences between strings are found. This way,
/// a 'file1' and 'File1' will not be considered identical, and hence their internal sort order is
/// not arbitrary, but the names 'file1', 'File2' and 'file3' will still be sorted in the order
/// given above.
///
/// # Panics
///
/// Only on a broken invariant of its own: the comparison ends where one string is used up.
#[must_use]
pub fn wcsfilecmp(a: &wstr, b: &wstr) -> Ordering {
    let mut retval = Ordering::Equal;
    let mut ai = 0;
    let mut bi = 0;
    while ai < a.len() && bi < b.len() {
        let ac = a.as_char_slice()[ai];
        let bc = b.as_char_slice()[bi];
        if ac.is_ascii_digit() && bc.is_ascii_digit() {
            let (ad, bd);
            (retval, ad, bd) = wcsfilecmp_leading_digits(&a[ai..], &b[bi..]);
            ai += ad;
            bi += bd;
            if retval != Ordering::Equal || ai == a.len() || bi == b.len() {
                break;
            }
            continue;
        }

        // Fast path: Skip towupper.
        if ac == bc {
            ai += 1;
            bi += 1;
            continue;
        }

        let transform = |c| {
            // Sort dashes after Z - see fish-shell issue 5634
            if c == '-' {
                return '[';
            }
            if c == '/' {
                return '\0';
            }
            c
        };
        let ac = transform(ac);
        let bc = transform(bc);
        // TODO Compare the tail (enabled by Rust's Unicode support).
        // A character's uppercase is one character or more, never none.
        let ac = ac.to_uppercase().next().unwrap_or(ac);
        let bc = bc.to_uppercase().next().unwrap_or(bc);

        match ac.cmp(&bc) {
            Ordering::Equal => {
                ai += 1;
                bi += 1;
            }
            o => {
                retval = o;
                break;
            }
        }
    }

    if retval != Ordering::Equal {
        return retval; // we already know the strings aren't logically equal
    }

    if ai == a.len() {
        if bi == b.len() {
            // The strings are logically equal. They may or may not be the same length depending on
            // whether numbers were present but that doesn't matter. Disambiguate strings that
            // differ by letter case or length. We don't bother optimising the case where the file
            // names are literally identical because that won't occur given how this function is
            // used. And even if it were to occur (due to being reused in some other context) it
            // would be so rare that it isn't worth optimising for.
            a.cmp(b)
        } else {
            Ordering::Less // string a is a prefix of b and b is longer
        }
    } else {
        assert_eq!(bi, b.len());
        Ordering::Greater // string b is a prefix of a and a is longer
    }
}

/// [`wcsfilecmp`], but frozen in time for glob usage: the order of a glob's matches and of
/// `path sort`, runs of digits compared as numbers and letters without regard to case.
///
/// # Panics
///
/// Only on a broken invariant of its own: the comparison ends where one string is used up.
#[must_use]
pub fn wcsfilecmp_glob(a: &wstr, b: &wstr) -> Ordering {
    let mut retval = Ordering::Equal;
    let mut ai = 0;
    let mut bi = 0;
    while ai < a.len() && bi < b.len() {
        let ac = a.as_char_slice()[ai];
        let bc = b.as_char_slice()[bi];
        if ac.is_ascii_digit() && bc.is_ascii_digit() {
            let (ad, bd);
            (retval, ad, bd) = wcsfilecmp_leading_digits(&a[ai..], &b[bi..]);
            ai += ad;
            bi += bd;
            // If we know the strings aren't logically equal or we've reached the end of one or both
            // strings we can stop iterating over the chars in each string.
            if retval != Ordering::Equal || ai == a.len() || bi == b.len() {
                break;
            }
            continue;
        }

        // Fast path: Skip towlower.
        if ac == bc {
            ai += 1;
            bi += 1;
            continue;
        }

        // TODO Compare the tail (enabled by Rust's Unicode support).
        // A character's lowercase is one character or more, never none.
        let ac = ac.to_lowercase().next().unwrap_or(ac);
        let bc = bc.to_lowercase().next().unwrap_or(bc);
        match ac.cmp(&bc) {
            Ordering::Equal => {
                ai += 1;
                bi += 1;
            }
            o => {
                retval = o;
                break;
            }
        }
    }

    if retval != Ordering::Equal {
        return retval; // we already know the strings aren't logically equal
    }

    if ai == a.len() {
        if bi == b.len() {
            // The strings are logically equal. They may or may not be the same length depending on
            // whether numbers were present but that doesn't matter. Disambiguate strings that
            // differ by letter case or length. We don't bother optimising the case where the file
            // names are literally identical because that won't occur given how this function is
            // used. And even if it were to occur (due to being reused in some other context) it
            // would be so rare that it isn't worth optimising for.
            a.cmp(b)
        } else {
            Ordering::Less // string a is a prefix of b and b is longer
        }
    } else {
        assert_eq!(bi, b.len());
        Ordering::Greater // string b is a prefix of a and a is longer
    }
}

/// Get the current time in microseconds since Jan 1, 1970, negative before it. A time beyond
/// what an `i64` of microseconds holds (some 292,000 years from 1970) reads as its bound.
#[must_use]
pub fn get_time() -> i64 {
    microseconds_since_epoch(time::SystemTime::now())
}

/// The microseconds from the Unix epoch to `now`, negative before it and at the bound beyond what
/// an `i64` holds: [`get_time`]'s count, apart from the clock for its tests.
fn microseconds_since_epoch(now: time::SystemTime) -> i64 {
    match now.duration_since(time::UNIX_EPOCH) {
        Ok(difference) => i64::try_from(difference.as_micros()).unwrap_or(i64::MAX),
        Err(until_epoch) => -i64::try_from(until_epoch.duration().as_micros()).unwrap_or(i64::MAX),
    }
}

/// Helper to get a small RNG with a seed.
/// This should only be used for testing, where a PRNG which always produces the same output for a
/// given seed is useful, e.g. to reproduce a failing test.
/// In cases where reproducible results are not important, prefer `rand::rng()`.
#[must_use]
pub fn get_seeded_rng(seed: u64) -> SmallRng {
    SmallRng::seed_from_u64(seed)
}

// Compare the strings to see if they begin with an integer that can be compared and return the
// result of that comparison.
fn wcsfilecmp_leading_digits(a: &wstr, b: &wstr) -> (Ordering, usize, usize) {
    // Ignore leading 0s.
    let mut ai = a.as_char_slice().iter().take_while(|c| **c == '0').count();
    let mut bi = b.as_char_slice().iter().take_while(|c| **c == '0').count();

    let mut ret = Ordering::Equal;
    loop {
        let ac = a.as_char_slice().get(ai).unwrap_or(&'\0');
        let bc = b.as_char_slice().get(bi).unwrap_or(&'\0');
        if ac.is_ascii_digit() && bc.is_ascii_digit() {
            // We keep the cmp value for the
            // first differing digit.
            //
            // If the numbers have the same length, that's the value.
            if ret == Ordering::Equal {
                // Comparing the string value is the same as numerical
                // for wchar_t digits!
                ret = ac.cmp(bc);
            }
        } else {
            // We don't have negative numbers and we only allow ints,
            // and we have already skipped leading zeroes,
            // so the longer number is larger automatically.
            if ac.is_ascii_digit() {
                ret = Ordering::Greater;
            }
            if bc.is_ascii_digit() {
                ret = Ordering::Less;
            }
            break;
        }
        ai += 1;
        bi += 1;
    }

    // For historical reasons, we skip trailing whitespace
    // like fish_wcstol does!
    // This is used in sorting globs, and that's supposed to be stable.
    ai += a
        .as_char_slice()
        .iter()
        .skip(ai)
        .take_while(|c| c.is_whitespace())
        .count();
    bi += b
        .as_char_slice()
        .iter()
        .skip(bi)
        .take_while(|c| c.is_whitespace())
        .count();
    (ret, ai, bi)
}

/// Prints the provided string, followed by a colon, space, and the text of the error the last
/// failed system call of this thread left (its `errno`), as `perror(3)` does: the C library's
/// message for the number, which the standard library reads (`std::io::Error::last_os_error`).
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell's own error output, where perror says a failed system call's errno, as C's perror(3) does"
)]
pub fn perror(s: &str) {
    write_last_error(s, || std::io::stderr().lock());
}

/// Writes [`perror`]'s line for the error the last failed system call of this thread left to
/// the output `open` hands: `context: <the C library's message>` and a newline, or the message
/// alone for no context. The error is read before `open` runs, since taking standard error's
/// lock may wait and leave its own `errno` (`EINTR` under a signal). A failed write is dropped,
/// as `perror(3)` drops it: there is nowhere left to say it.
fn write_last_error<W: io::Write>(context: &str, open: impl FnOnce() -> W) {
    let error = io::Error::last_os_error();
    let mut output = open();
    if !context.is_empty() {
        _ = write!(output, "{context}: ");
    }
    // The standard library says the C library's message and " (os error N)" after it; perror(3)
    // says the message alone.
    let said = error.to_string();
    let message = error
        .raw_os_error()
        .and_then(|code| said.strip_suffix(&format!(" (os error {code})")))
        .unwrap_or(&said);
    _ = writeln!(output, "{message}");
}

/// The number of cases a property test draws where `ATOMOS_PROPTEST_CASES`
/// is unset (the line's lead's ruling 3 of 2026-12-29).
const DEFAULT_CASES: u64 = 256;

/// The FNV-1a offset basis, the hash a test's name starts its seed from.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// The FNV-1a prime each byte of a test's name is multiplied in by.
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// The number of cases a property test draws: `written` (the value of
/// `ATOMOS_PROPTEST_CASES`), or [`DEFAULT_CASES`] where it is unset or no
/// number.
fn cases_from(written: Option<String>) -> u64 {
    written
        .and_then(|count| count.parse().ok())
        .unwrap_or(DEFAULT_CASES)
}

/// The seed of a property test's first case: `written` (the value of
/// `ATOMOS_PROPTEST_SEED`), or the FNV-1a hash of the test's `name`, so
/// that a run is repeated by running it again.
fn seed_from(written: Option<String>, name: &str) -> u64 {
    written
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            name.bytes().fold(FNV_OFFSET_BASIS, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
            })
        })
}

// Until 00-sharedlicence2 (2026-12-30, the coordinator's ruling on B3): every caller then
// moves onto proptest under atomos_testkit::properties::configuration(), and this helper, its
// seed and its hash go.
/// The Shell's one property-test helper (the line's lead's ruling 8 of
/// 2026-12-29, kept here so that every crate of the Shell's tests reach
/// it): the property `holds` over cases `draw` makes, each from a
/// generator seeded by the test's seed and the case's number.
///
/// # Panics
///
/// Where `holds` refuses a case: the test fails with the case, its seed
/// and its number, which `ATOMOS_PROPTEST_SEED` and
/// `ATOMOS_PROPTEST_CASES` repeat.
pub fn property<Case: Debug>(
    name: &str,
    mut draw: impl FnMut(&mut SmallRng) -> Case,
    mut holds: impl FnMut(&Case) -> Result<(), String>,
) {
    let first = seed_from(std::env::var("ATOMOS_PROPTEST_SEED").ok(), name);
    for number in 0..cases_from(std::env::var("ATOMOS_PROPTEST_CASES").ok()) {
        let seed = first.wrapping_add(number);
        let case = draw(&mut get_seeded_rng(seed));
        if let Err(why) = holds(&case) {
            panic!(
                "{name}: case {number} refused, seed {seed} (ATOMOS_PROPTEST_SEED={first}): \
                 {why}\n{case:#?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cmp::Ordering, time};

    use atomos_aosh_widestring::{L, wstr};

    use super::{
        DEFAULT_CASES, FNV_OFFSET_BASIS, cases_from, get_time, microseconds_since_epoch, perror,
        property, seed_from, wcsfilecmp, wcsfilecmp_glob, write_last_error,
    };

    /// Asserts that `wcsfilecmp` orders `left` against `right` as `expected`.
    fn validate(left: &wstr, right: &wstr, expected: Ordering) {
        assert_eq!(wcsfilecmp(left, right), expected, "{left} against {right}");
    }

    /// Asserts that `wcsfilecmp_glob` orders `left` against `right` as `expected`.
    fn validate_glob(left: &wstr, right: &wstr, expected: Ordering) {
        assert_eq!(
            wcsfilecmp_glob(left, right),
            expected,
            "{left} against {right}"
        );
    }

    /// Verifies: REQ-SHELL-53. Technique: partition, boundary. Oracle: specification.
    ///
    /// Names compare with runs of digits as numbers, letters without case and dashes after
    /// `Z`; only names otherwise equal are told apart by case, leading zeroes and length.
    #[test]
    fn file_names_compare_with_digit_runs_as_numbers_and_case_last() {
        validate(L!(""), L!(""), Ordering::Equal);
        validate(L!(""), L!("def"), Ordering::Less);
        validate(L!("abc"), L!(""), Ordering::Greater);
        validate(L!("abc"), L!("def"), Ordering::Less);
        validate(L!("abc"), L!("DEF"), Ordering::Less);
        validate(L!("DEF"), L!("abc"), Ordering::Greater);
        validate(L!("abc"), L!("abc"), Ordering::Equal);
        validate(L!("ABC"), L!("ABC"), Ordering::Equal);
        validate(L!("AbC"), L!("abc"), Ordering::Less);
        validate(L!("AbC"), L!("ABC"), Ordering::Greater);
        validate(L!("def"), L!("abc"), Ordering::Greater);
        validate(L!("1ghi"), L!("1gHi"), Ordering::Greater);
        validate(L!("1ghi"), L!("2ghi"), Ordering::Less);
        validate(L!("1ghi"), L!("01ghi"), Ordering::Greater);
        validate(L!("1ghi"), L!("02ghi"), Ordering::Less);
        validate(L!("01ghi"), L!("1ghi"), Ordering::Less);
        validate(L!("1ghi"), L!("002ghi"), Ordering::Less);
        validate(L!("002ghi"), L!("1ghi"), Ordering::Greater);
        validate(L!("abc01def"), L!("abc1def"), Ordering::Less);
        validate(L!("abc1def"), L!("abc01def"), Ordering::Greater);
        validate(L!("abc12"), L!("abc5"), Ordering::Greater);
        validate(L!("51abc"), L!("050abc"), Ordering::Greater);
        validate(L!("abc5"), L!("abc12"), Ordering::Less);
        validate(L!("5abc"), L!("12ABC"), Ordering::Less);
        validate(L!("abc0789"), L!("abc789"), Ordering::Less);
        validate(L!("abc0xA789"), L!("abc0xA0789"), Ordering::Greater);
        validate(L!("abc002"), L!("abc2"), Ordering::Less);
        validate(L!("abc002g"), L!("abc002"), Ordering::Greater);
        validate(L!("abc002g"), L!("abc02g"), Ordering::Less);
        validate(L!("abc002.txt"), L!("abc02.txt"), Ordering::Less);
        validate(L!("abc005"), L!("abc012"), Ordering::Less);
        validate(L!("abc02"), L!("abc002"), Ordering::Greater);
        validate(L!("abc002.txt"), L!("abc02.txt"), Ordering::Less);
        validate(L!("GHI1abc2.txt"), L!("ghi1abc2.txt"), Ordering::Less);
        validate(L!("a0"), L!("a00"), Ordering::Less);
        validate(L!("a00b"), L!("a0b"), Ordering::Less);
        validate(L!("a0b"), L!("a00b"), Ordering::Greater);
        validate(L!("a-b"), L!("azb"), Ordering::Greater);
        validate(L!("a"), L!("a b"), Ordering::Less);
        validate(L!("a/"), L!("a b/"), Ordering::Less);
        validate(L!("a/b"), L!("a b"), Ordering::Less); // Note this is arbitrary.
        // Runs of one length compare by their first differing digit.
        validate(L!("a12"), L!("a21"), Ordering::Less);
        validate(L!("a29"), L!("a18"), Ordering::Greater);
    }

    /// Verifies: REQ-SHELL-174. Technique: partition, boundary. Oracle: specification.
    ///
    /// Glob order is alphabetical with runs of digits compared as numbers (`path sort`'s
    /// `2-bar` before `10-foo`), letters without case, and a dash and a slash by their own code
    /// points; only names otherwise equal are told apart by case, leading zeroes and length.
    #[test]
    fn glob_order_compares_digit_runs_as_numbers_and_letters_without_case() {
        validate_glob(L!("2-bar"), L!("10-foo"), Ordering::Less);
        validate_glob(L!("10-foo"), L!("2-bar"), Ordering::Greater);
        validate_glob(L!("file5"), L!("file12"), Ordering::Less);
        validate_glob(L!("abc"), L!("ABD"), Ordering::Less);
        validate_glob(L!("ABC"), L!("abc"), Ordering::Less);
        validate_glob(L!("abc"), L!("abc"), Ordering::Equal);
        validate_glob(L!("a01"), L!("a1"), Ordering::Less);
        validate_glob(L!("a1b"), L!("a01c"), Ordering::Less);
        validate_glob(L!("a"), L!("ab"), Ordering::Less);
        validate_glob(L!("ab"), L!("a"), Ordering::Greater);
        validate_glob(L!("a-b"), L!("azb"), Ordering::Less);
        validate_glob(L!("a/b"), L!("a b"), Ordering::Greater);
    }

    /// Verifies: REQ-SHELL-461. Technique: boundary values (the epoch, a
    /// time on either side of it, one past what an `i64` of microseconds
    /// holds). Oracle: specification (the microseconds signed by the side of
    /// the epoch, at the bound beyond it).
    #[test]
    fn a_time_counts_its_microseconds_from_the_epoch_on_either_side_and_stops_at_the_bound() {
        let epoch = time::UNIX_EPOCH;
        let off = time::Duration::from_micros(1_500_002);
        assert_eq!(microseconds_since_epoch(epoch), 0);
        assert_eq!(microseconds_since_epoch(epoch + off), 1_500_002);
        assert_eq!(microseconds_since_epoch(epoch - off), -1_500_002);
        let beyond = time::Duration::from_secs(10_000_000_000_000);
        assert_eq!(microseconds_since_epoch(epoch + beyond), i64::MAX);
        assert_eq!(microseconds_since_epoch(epoch - beyond), -i64::MAX);
    }

    /// Verifies: REQ-SHELL-461. Technique: boundary. Oracle: observation.
    ///
    /// The time is the system clock's microseconds since the Unix epoch, read between two
    /// readings of the clock taken around it.
    #[test]
    fn the_time_is_the_clocks_microseconds_since_the_epoch() {
        let micros = |instant: time::SystemTime| {
            i64::try_from(
                instant
                    .duration_since(time::UNIX_EPOCH)
                    .expect("the clock reads after 1970")
                    .as_micros(),
            )
            .expect("the clock reads within an i64 of microseconds")
        };
        let before = micros(time::SystemTime::now());
        let now = get_time();
        let after = micros(time::SystemTime::now());
        assert!(
            before <= now && now <= after,
            "{before} <= {now} <= {after}"
        );
    }

    /// Verifies: REQ-SHELL-475. Technique: partition (a context and none,
    /// after a failed call; a call that fails while the output is opened).
    /// Oracle: specification (POSIX `perror(3)`: the string, a colon and a
    /// space, then the C library's message for the `errno` the failed call
    /// left, `ENOENT` here, and a newline).
    #[test]
    fn perror_says_the_message_of_the_error_the_last_failed_call_left() {
        let mut line = Vec::new();
        assert!(std::fs::File::open("/nonexistent/aosh-perror").is_err());
        let output = &mut line;
        write_last_error("open", move || output);
        assert_eq!(
            String::from_utf8_lossy(&line),
            "open: No such file or directory\n"
        );
        line.clear();
        assert!(std::fs::File::open("/nonexistent/aosh-perror").is_err());
        let output = &mut line;
        write_last_error("", move || output);
        assert_eq!(
            String::from_utf8_lossy(&line),
            "No such file or directory\n"
        );
        // The error is read before the output is opened: a call that fails
        // while it is opened (as standard error's lock may, interrupted)
        // leaves its own errno, ENOTDIR here, which is not the one said.
        line.clear();
        assert!(std::fs::File::open("/nonexistent/aosh-perror").is_err());
        let output = &mut line;
        write_last_error("open", move || {
            assert!(std::fs::read_dir("/dev/null").is_err());
            output
        });
        assert_eq!(
            String::from_utf8_lossy(&line),
            "open: No such file or directory\n"
        );
        // perror writes the same line to standard error.
        assert!(std::fs::File::open("/nonexistent/aosh-perror").is_err());
        perror("open");
    }

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the lead's
    /// ruling 3 of 2026-12-29 (`ATOMOS_PROPTEST_CASES`, 256 by default).
    #[test]
    fn the_case_count_is_the_variables_or_256() {
        assert_eq!(cases_from(None), DEFAULT_CASES);
        assert_eq!(cases_from(Some("many".to_owned())), DEFAULT_CASES);
        assert_eq!(cases_from(Some("7".to_owned())), 7);
    }

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the FNV-1a
    /// specification (the empty name hashes to the offset basis) and the
    /// lead's ruling 3 (a seed given is the seed used).
    #[test]
    fn the_seed_is_the_variables_or_the_names_hash() {
        assert_eq!(seed_from(None, ""), FNV_OFFSET_BASIS);
        assert_eq!(seed_from(Some("x".to_owned()), ""), FNV_OFFSET_BASIS);
        assert_eq!(seed_from(Some("42".to_owned()), "name"), 42);
        // FNV-1a of "a", as the specification's test vectors give it.
        assert_eq!(seed_from(None, "a"), 0xaf63_dc4c_8601_ec8c);
    }

    /// Verifies: REQ-SHELL-334. Technique: property. Oracle: an invariant
    /// (a property that holds draws every case and passes).
    #[test]
    fn a_property_that_holds_passes_over_every_case() {
        let mut drawn = 0_u64;
        property(
            "a_property_that_holds",
            |_| {
                drawn += 1;
                drawn
            },
            |_| Ok(()),
        );
        assert_eq!(
            drawn,
            cases_from(std::env::var("ATOMOS_PROPTEST_CASES").ok())
        );
    }

    /// Verifies: REQ-SHELL-334. Technique: partition. Oracle: the lead's
    /// ruling 3 (a refused case fails the test, naming its seed).
    #[test]
    #[should_panic(expected = "a_property_that_fails: case 0 refused, seed")]
    fn a_refused_case_fails_the_test_with_its_seed() {
        property(
            "a_property_that_fails",
            |_| 1,
            |_| Err("refused".to_owned()),
        );
    }
}
