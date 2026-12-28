// SPDX-License-Identifier: Apache-2.0

//! What a refusal withholds, judged (CONTRIBUTING §6, rule C-SECRET-1;
//! D-20261225-0413-6): a reader of a text format names what it refused by
//! its kind, its place and what was expected, never by the value or the
//! word it read, which may be a secret written in the wrong place. The one
//! oracle the property tests and fuzz targets of atomos-json, atomos-yaml
//! and their callers hold their refusals to.
//!
//! A property test seeds a [`secret`] -- or a [`secret_number`] -- where a
//! refusal follows, and asks [`part_said`] whether the refusal's text holds
//! any part of it. A fuzz target has no secret of its own to seed; it asks
//! [`run_said`] whether the refusal holds a run of the input's letters and
//! digits too long and too mixed to be any of the reader's own words.

use proptest::prelude::{Strategy, prop};

/// How many characters of a secret in a row make a part of it: fewer than
/// a word a refusal says of its own could share with a secret by chance
/// are no evidence, more would miss a secret cut short.
pub const PART: usize = 6;

/// The characters a [`secret`] is made of after its first two: capitals
/// and digits, of which no refusal's own words hold six in a row, so that a
/// part found is the secret said and never a word that shares it by chance.
const ALPHABET: [char; 36] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S',
    'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
];

/// A secret a property test seeds where a refusal follows: an upper-case
/// letter and a digit, then 14 to 29 capitals and digits -- a password or a
/// token pasted where a value goes, of no word a refusal says itself, and
/// written as it is in JSON's and YAML's strings alike.
pub fn secret() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&ALPHABET[..]), 14..30).prop_map(|characters| {
        let mut secret = String::from("Q7");
        secret.extend(characters);
        secret
    })
}

/// A number a property test seeds where a refusal follows: of eight digits
/// at least, more than any line or column a refusal names in a test's text,
/// so that its digits found in a refusal are the number said.
pub fn secret_number() -> impl Strategy<Value = u64> {
    10_000_000..u64::MAX
}

/// The first part of `secret` -- [`PART`] characters of it in a row, or
/// the whole of a shorter one -- that `said` holds, if it holds one.
#[must_use]
pub fn part_said<'a>(secret: &'a str, said: &str) -> Option<&'a str> {
    let starts: Vec<usize> = secret.char_indices().map(|(start, _)| start).collect();
    let ends = starts.iter().skip(PART).copied().chain([secret.len()]);
    starts
        .iter()
        .zip(ends)
        .map(|(&start, end)| &secret[start..end])
        .find(|part| said.contains(part))
}

/// The first run of `input`'s letters and digits that `said` holds where
/// the run is no word of a reader's own: longer than `longest` characters
/// and of letters and digits both -- a reader's own words hold no digit,
/// its numbers no letter, and what it names back of the input, where a rule
/// lets it, is no longer than `longest`.
#[must_use]
pub fn run_said<'a>(input: &'a str, said: &str, longest: usize) -> Option<&'a str> {
    input
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|run| run.len() > longest)
        .filter(|run| run.bytes().any(|byte| byte.is_ascii_digit()))
        .filter(|run| run.bytes().any(|byte| byte.is_ascii_alphabetic()))
        .find(|run| said.contains(run))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, proptest};
    use proptest::test_runner::TestRunner;

    use super::{PART, part_said, run_said, secret, secret_number};

    /// A part of a secret is found wherever a refusal says one, its start,
    /// its middle or its end, and nowhere else.
    #[test]
    fn a_part_of_the_secret_is_found_wherever_it_is_said() {
        let seeded = "Q7abcdefghijklmn";
        assert_eq!(part_said(seeded, "found text"), None);
        assert_eq!(
            part_said(seeded, "invalid type: string \"Q7abcdefghijklmn\""),
            Some("Q7abcd")
        );
        assert_eq!(part_said(seeded, "the end: jklmn"), None);
        assert_eq!(part_said(seeded, "the end: ijklmn"), Some("ijklmn"));
        assert_eq!(part_said(seeded, "fghijk"), Some("fghijk"));
        assert_eq!(part_said("Q7ab", "said Q7ab"), Some("Q7ab"));
        assert_eq!(part_said("Q7ab", "said Q7a"), None);
        assert_eq!(
            part_said("Q7\u{e9}\u{e9}\u{e9}\u{e9}x", "\u{e9}\u{e9}\u{e9}\u{e9}x"),
            None
        );
        assert_eq!(
            part_said("Q7\u{e9}\u{e9}\u{e9}\u{e9}x", "7\u{e9}\u{e9}\u{e9}\u{e9}x"),
            Some("7\u{e9}\u{e9}\u{e9}\u{e9}x")
        );
    }

    /// A run of letters and digits is found where it is said and too long
    /// and too mixed to be a reader's own word; never a word, a number or a
    /// run as short as a rule lets a reader name.
    #[test]
    fn a_run_of_the_input_is_found_where_it_can_be_no_word_of_the_reader() {
        let input =
            r#"{"key": "a1b2c3d4e5", "port": 123456789012, "word": "expected", "short": "x1y2"}"#;
        assert_eq!(run_said(input, "found text at line 1", 8), None);
        assert_eq!(
            run_said(input, "invalid type: string \"a1b2c3d4e5\"", 8),
            Some("a1b2c3d4e5")
        );
        assert_eq!(run_said(input, "integer `123456789012`", 8), None);
        assert_eq!(run_said(input, "expected u8", 8), None);
        assert_eq!(run_said(input, "the word `x1y2`", 3), Some("x1y2"));
        assert_eq!(run_said(input, "the word `x1y2`", 4), None);
        assert_eq!(run_said(input, "a1b2c3d4e5", 10), None);
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]

        /// Every secret drawn is a run of letters and digits of both, longer
        /// than [`PART`], so that each oracle finds it said whole.
        #[test]
        fn a_secret_is_found_by_either_oracle_where_it_is_said(secret in secret()) {
            let said = format!("invalid type: string \"{secret}\", expected u8");
            assert!(secret.len() > PART);
            assert_eq!(part_said(&secret, &said), Some(&secret[..PART]));
            assert_eq!(run_said(&secret, &said, 8), Some(secret.as_str()));
            assert_eq!(part_said(&secret, "invalid type: text, expected u8"), None);
        }
    }

    /// A secret number has eight digits at least.
    #[test]
    fn a_secret_number_has_eight_digits_at_least() {
        let mut runner = TestRunner::deterministic();
        for _ in 0..64 {
            let number = secret_number()
                .new_tree(&mut runner)
                .map(|tree| proptest::strategy::ValueTree::current(&tree))
                .expect("a number drawn");
            assert!(number.to_string().len() >= 8, "{number}");
        }
    }

    /// A secret is `Q7` and then 14 to 29 capitals and digits, drawn by a
    /// runner of its own as well as by the property above.
    #[test]
    fn a_secret_is_q7_and_capitals_and_digits() {
        let mut runner = TestRunner::deterministic();
        for _ in 0..64 {
            let drawn = secret()
                .new_tree(&mut runner)
                .map(|tree| proptest::strategy::ValueTree::current(&tree))
                .expect("a secret drawn");
            let rest = drawn.strip_prefix("Q7").expect("Q7 first");
            assert!((14..30).contains(&rest.len()), "{drawn}");
            assert!(
                rest.bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()),
                "{drawn}"
            );
        }
    }
}
