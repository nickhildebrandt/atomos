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

/// `secret` with each of its letters and digits the next of its kind: a
/// secret's twin, of its length and its characters' classes, each letter
/// and digit of it other -- what does not depend on a secret's bytes is the
/// same of both, so that two refusals of a secret and its twin that differ
/// say something of it. Every other character, beyond ASCII too, is kept.
#[must_use]
pub fn twin(secret: &str) -> String {
    secret
        .chars()
        .map(|character| match character {
            'A'..='Y' | 'a'..='y' | '0'..='8' => {
                char::from_u32(u32::from(character) + 1).unwrap_or(character)
            }
            'Z' => 'A',
            'z' => 'a',
            '9' => '0',
            other => other,
        })
        .collect()
}

/// A secret pasted into a field of text, as a person pastes it, and its
/// twin: one of the partition [`pasted`] draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pasted {
    /// Its lines, as its own file holds them.
    pub lines: Vec<String>,
    /// Its twin's lines: a secret of the same kind and length whose body
    /// differs in every letter and digit ([`twin`]).
    pub twin: Vec<String>,
    /// The kind a refusal names it by.
    pub kind: &'static str,
    /// A part of its body that no refusal may say.
    pub part: String,
    /// Whether it is pasted as a block of lines as well as on one: a key,
    /// which has lines of its own; a token among words has one line.
    pub block: bool,
}

/// The opening and the closing of an armour, written in parts, so that this
/// file holds no key whole.
const ARMOUR: (&str, &str) = ("-----BEGIN", "-----END");

/// An armoured key of `label` whose body is `body`'s two lines of Base64.
fn armoured(label: &str, body: [&str; 2], kind: &'static str) -> Pasted {
    let (begin, end) = ARMOUR;
    let lines = |body: [String; 2]| {
        let [first, second] = body;
        vec![
            format!("{begin} {label}-----"),
            first,
            second,
            format!("{end} {label}-----"),
        ]
    };
    Pasted {
        lines: lines(body.map(str::to_owned)),
        twin: lines(body.map(twin)),
        kind,
        part: body[0][..24].to_owned(),
        block: true,
    }
}

/// A token of `prefix` and `body` among words, on one line.
fn among_words(prefix: &str, body: &str, kind: &'static str) -> Pasted {
    let line = |body: &str| vec![format!("the old one is {prefix}{body}, revoked since")];
    Pasted {
        lines: line(body),
        twin: line(&twin(body)),
        kind,
        part: body[body.len() - 12..].to_owned(),
        block: false,
    }
}

/// The one partition of secrets pasted where text goes: an OpenSSH key, a
/// PKCS #8 key and an age identity -- as `age-keygen` writes its file, its
/// comment lines and the identity -- each to be pasted on one line and as a
/// block, and a token of each form among words. Every secret is built in
/// parts, so that no file holds one whole.
#[must_use]
pub fn pasted() -> Vec<Pasted> {
    let age_prefix = ["AGE-SECRET", "-KEY-1"].concat();
    let age_body = &"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".repeat(2)[..58];
    let age_file = |body: &str| {
        vec![
            "# created: 2026-12-31T22:00:00+01:00".to_owned(),
            "# public key: age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z"
                .to_owned(),
            format!("{age_prefix}{body}"),
        ]
    };
    let mut every = vec![
        armoured(
            "OPENSSH PRIVATE KEY",
            [
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
                "QyNTUxOQAAACBvZXhhbXBsZWtleWRvbm90dXNlYW55d2hlcmVyZWFsAAAAkGV4YW1wbGVr",
            ],
            "an OpenSSH private key",
        ),
        armoured(
            "PRIVATE KEY",
            [
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7exampleexampleexam",
                "pleexampleexampleexampleexampleexampleexampleexampleexampleexampleexam",
            ],
            "a PKCS #8 private key",
        ),
        Pasted {
            lines: age_file(age_body),
            twin: age_file(&twin(age_body)),
            kind: "an age identity",
            part: age_body[..24].to_owned(),
            block: true,
        },
    ];
    for (prefix, body, kind) in [
        (["gh", "p_"].concat(), "A1b2".repeat(9), "a GitHub token"),
        (
            ["github", "_pat_"].concat(),
            "A1_b".repeat(15),
            "a GitHub token",
        ),
        (["glp", "at-"].concat(), "a1-B".repeat(5), "a GitLab token"),
        (["xo", "xb-"].concat(), "12-ab".repeat(4), "a Slack token"),
        (["AK", "IA"].concat(), "Q7".repeat(8), "an AWS access key"),
        (
            ["sk-", "ant-"].concat(),
            "a1-B".repeat(6),
            "an Anthropic API key",
        ),
        (
            ["sk-", "proj-"].concat(),
            "a1B2".repeat(9),
            "an OpenAI API key",
        ),
    ] {
        every.push(among_words(&prefix, &body, kind));
    }
    every
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, proptest};
    use proptest::test_runner::TestRunner;

    use super::{PART, part_said, pasted, run_said, secret, secret_number, twin};

    /// A twin keeps a secret's length and each character's class, and
    /// every letter and digit of it differs: the last of each class wraps
    /// to the first.
    #[test]
    fn a_twin_differs_in_every_letter_and_digit_and_keeps_their_classes() {
        let secret = "AZaz09-_ /+=\u{e9}";
        let other = twin(secret);
        assert_eq!(other, "BAba10-_ /+=\u{e9}");
        assert_eq!(other.len(), secret.len());
        for (one, two) in secret.chars().zip(other.chars()) {
            if one.is_ascii_alphanumeric() {
                assert_ne!(one, two);
                assert_eq!(one.is_ascii_uppercase(), two.is_ascii_uppercase());
                assert_eq!(one.is_ascii_lowercase(), two.is_ascii_lowercase());
                assert_eq!(one.is_ascii_digit(), two.is_ascii_digit());
            } else {
                assert_eq!(one, two);
            }
        }
    }

    /// Every secret of the partition is one to the judgements of keys and
    /// tokens, its twin one of the same kind, and its part is in its lines
    /// and not in its twin's: three keys pasted as blocks, seven tokens on
    /// one line.
    #[test]
    fn every_pasted_secret_is_judged_one_of_its_kind_and_so_is_its_twin() {
        let judged = |lines: &[String]| {
            let text = lines.join("\n");
            atomos_secret_patterns::private_key(text.as_bytes())
                .map(|kind| kind.to_string())
                .or_else(|| atomos_secret_patterns::token(&text).map(ToString::to_string))
        };
        let every = pasted();
        for secret in &every {
            assert_eq!(judged(&secret.lines).as_deref(), Some(secret.kind));
            assert_eq!(judged(&secret.twin).as_deref(), Some(secret.kind));
            assert_eq!(secret.lines.len(), secret.twin.len());
            assert!(
                secret.lines.concat().contains(&secret.part),
                "{}",
                secret.kind
            );
            assert!(
                !secret.twin.concat().contains(&secret.part),
                "{}",
                secret.kind
            );
        }
        assert_eq!(every.iter().filter(|secret| secret.block).count(), 3);
        assert_eq!(every.iter().filter(|secret| !secret.block).count(), 7);
    }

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
