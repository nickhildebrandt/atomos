// SPDX-License-Identifier: Apache-2.0

//! A change of a port's upstream classified as a security fix or other
//! upkeep by upstream's own markers (desktop rule R19.3; the owner,
//! 2026-12-22 21:40: security fixes never wait), each kept as the evidence
//! of the class:
//!
//! - an advisory's identifier in its message: a CVE's (`CVE-2026-1234`,
//!   MITRE's form, four digits of the year and four or more of the
//!   number) or a GitHub security advisory's (`GHSA-xxxx-xxxx-xxxx`, three
//!   groups of four of GitHub's alphabet);
//! - a label naming security on the merge or pull request that brought it
//!   (GNOME's GitLab writes `1. Security`; others `security`,
//!   `type::security`);
//! - a line of its message that names no advisory and speaks of security
//!   by decision 0125 §6's words and measurement 0178's -- the one
//!   predicate the watch judges every upstream's lines by
//!   ([`super::security::speaks_of_security`], said as a statement) -- in
//!   its prose alone: a code span and a word that is a name of code
//!   (`wp_security_context_v1`, `meta::security`, `SecurityContext`,
//!   `security.c`) are none of it (the coordinator's ruling of 2026-12-29
//!   on portwatch's review, 3).
//!
//! A change none of these mark is upkeep, which roadmap M22.34 counts from
//! 1.0.

use super::feeds::Request;
use super::security::{Said, speaks_of_security};

/// What marks a change as a security fix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Marker {
    /// An advisory's identifier its message names, in upper case.
    Advisory(String),
    /// A label naming security on the request that brought it.
    Label {
        /// The request's number on its forge.
        request: u64,
        /// The label.
        label: String,
    },
    /// A line of its message that speaks of security.
    Words(String),
}

impl std::fmt::Display for Marker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Advisory(identifier) => write!(formatter, "it names {identifier}"),
            Self::Label { request, label } => {
                write!(formatter, "request {request} is labelled {label:?}")
            }
            Self::Words(line) => write!(formatter, "it says {line:?}"),
        }
    }
}

/// The class of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// A security fix, by what marks it; never empty.
    Security(Vec<Marker>),
    /// Upkeep: nothing marks it.
    Upkeep,
}

/// The longest piece of a message's line a marker quotes.
const QUOTED: usize = 120;

/// The class of a change whose message is `message` and that `requests`
/// brought.
#[must_use]
pub fn classify(message: &str, requests: &[Request]) -> Class {
    let mut markers: Vec<Marker> = advisories(message)
        .into_iter()
        .map(Marker::Advisory)
        .collect();
    for request in requests {
        markers.extend(
            request
                .labels
                .iter()
                .filter(|label| names_security(label))
                .map(|label| Marker::Label {
                    request: request.number,
                    label: label.clone(),
                }),
        );
    }
    markers.extend(
        message
            .lines()
            .filter(|line| {
                advisories(line).is_empty()
                    && prose(line)
                        .iter()
                        .any(|stretch| speaks_of_security(stretch, Said::Statement))
            })
            .map(|line| Marker::Words(line.trim().chars().take(QUOTED).collect())),
    );
    if markers.is_empty() {
        Class::Upkeep
    } else {
        Class::Security(markers)
    }
}

/// The stretches of prose of the message's line `line`, in their order:
/// its words but code spans (`` `...` ``) and names of code, each of which
/// ends a stretch, so that no run of words is read across one.
#[must_use]
pub fn prose(line: &str) -> Vec<String> {
    let mut stretches = Vec::new();
    let mut stretch: Vec<&str> = Vec::new();
    // Outside a code span at the even pieces between backticks.
    for (index, piece) in line.split('`').enumerate() {
        if index % 2 == 1 {
            stretches.push(std::mem::take(&mut stretch).join(" "));
            continue;
        }
        for word in piece.split_whitespace() {
            if names_code(word) {
                stretches.push(std::mem::take(&mut stretch).join(" "));
            } else {
                stretch.push(word);
            }
        }
    }
    stretches.push(stretch.join(" "));
    stretches.retain(|stretch| !stretch.is_empty());
    stretches
}

/// Whether the word `word` is a name of code: a call or an index (a
/// bracket straight after a letter or digit), or -- its punctuation at
/// either end aside -- it holds `_`, `::`, `/`, `=`, `#`, `<`, `>`, a `.`
/// between two letters or digits, or a capital after a small letter.
fn names_code(word: &str) -> bool {
    let called = word
        .as_bytes()
        .windows(2)
        .any(|two| two[0].is_ascii_alphanumeric() && matches!(two[1], b'(' | b'[' | b'{' | b'<'));
    let word = word.trim_matches(|character: char| {
        matches!(
            character,
            '"' | '\'' | ',' | ';' | ':' | '.' | '!' | '?' | '(' | ')' | '[' | ']'
        )
    });
    let bytes = word.as_bytes();
    called
        || word.contains(['_', '/', '=', '#', '<', '>'])
        || word.contains("::")
        || bytes.windows(3).any(|three| {
            three[1] == b'.' && three[0].is_ascii_alphanumeric() && three[2].is_ascii_alphanumeric()
        })
        || bytes
            .windows(2)
            .any(|two| two[0].is_ascii_lowercase() && two[1].is_ascii_uppercase())
}

/// Whether the label `label` names security: one of its words, any case,
/// is `security` or begins `vulnerab`.
fn names_security(label: &str) -> bool {
    label
        .split(|character: char| !character.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .any(|word| word == "security" || word.starts_with("vulnerab"))
}

/// The alphabet of a GitHub security advisory's identifier.
const GHSA_ALPHABET: &[u8] = b"23456789cfghjmpqrvwx";

/// Every advisory's identifier `text` names, in upper case, each once in
/// the order first named: a CVE's, `CVE-<year>-<number>`, the year four
/// digits and the number four or more; a GitHub security advisory's,
/// `GHSA-` and three groups of four of its alphabet, joined by `-`. An
/// identifier is a whole word: no letter or digit stands against it.
#[must_use]
pub fn advisories(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found: Vec<String> = Vec::new();
    let word = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_alphanumeric);
    for start in 0..bytes.len() {
        if start > 0 && word(start - 1) {
            continue;
        }
        let rest = &bytes[start..];
        let length = cve(rest).or_else(|| ghsa(rest));
        if let Some(length) = length
            && !word(start + length)
        {
            let identifier = text[start..start + length].to_ascii_uppercase();
            if !found.contains(&identifier) {
                found.push(identifier);
            }
        }
    }
    found
}

/// The length of the CVE identifier `bytes` begins with.
fn cve(bytes: &[u8]) -> Option<usize> {
    let rest = strip_prefix_folded(bytes, b"cve-")?;
    let year = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if year != 4 || rest.get(4) != Some(&b'-') {
        return None;
    }
    let number = rest[5..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    (number >= 4).then_some(4 + 5 + number)
}

/// The length of the GitHub advisory identifier `bytes` begins with.
fn ghsa(bytes: &[u8]) -> Option<usize> {
    let mut rest = strip_prefix_folded(bytes, b"ghsa")?;
    for _ in 0..3 {
        let group = rest.strip_prefix(b"-")?;
        let letters = group.get(..4)?;
        if !letters
            .iter()
            .all(|byte| GHSA_ALPHABET.contains(&byte.to_ascii_lowercase()))
        {
            return None;
        }
        rest = &group[4..];
    }
    Some(4 + 3 * 5)
}

/// `bytes` after `prefix`, in any case.
fn strip_prefix_folded<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = bytes.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &bytes[prefix.len()..])
}

#[cfg(test)]
mod tests {
    //! The classifier, by partition of what marks a change upstream (the
    //! brief's three markers and decision 0125 §6's words) and over
    //! recorded upstream histories, its fixtures in `tests/fixtures/ports/`
    //! of the crate; the oracle is each marker's published form -- MITRE's
    //! CVE identifier syntax, GitHub's advisory identifiers, GNOME's
    //! GitLab's `1. Security` label -- and decision 0125 §6's words.

    use proptest::prelude::*;

    use super::{Class, Marker, advisories, classify, prose};
    use crate::feeds::{Request, changes, gitlab_requests};

    fn request(number: u64, labels: &[&str]) -> Request {
        Request {
            number,
            labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- a CVE named in the message, a label alone,
    /// words alone, an ordinary change, and all three at once. Oracle:
    /// the markers' published forms; decision 0125 §6.
    #[test]
    fn a_change_is_a_security_fix_by_upstream_s_own_markers() {
        assert_eq!(
            classify("thumbnail: Bound the read\n\nFixes CVE-2025-46836.", &[]),
            Class::Security(vec![Marker::Advisory("CVE-2025-46836".to_owned())])
        );
        assert_eq!(
            classify(
                "polkitAgent: Clear the password",
                &[request(3456, &["1. Security", "8. Translation"])]
            ),
            Class::Security(vec![Marker::Label {
                request: 3456,
                label: "1. Security".to_owned()
            }])
        );
        assert_eq!(
            classify("archive: refuse an entry out of bounds", &[]),
            Class::Security(vec![Marker::Words(
                "archive: refuse an entry out of bounds".to_owned()
            )])
        );
        assert_eq!(
            classify(
                "window: Round the corners\n\nCloses: #812",
                &[request(9, &["4. Enhancement", "securityish"])]
            ),
            Class::Upkeep
        );
        let Class::Security(all) = classify(
            "Fix CVE-2026-0001\n\na use after free",
            &[request(1, &["type::security"])],
        ) else {
            panic!("a security fix");
        };
        assert_eq!(
            all.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "it names CVE-2026-0001",
                "request 1 is labelled \"type::security\"",
                "it says \"a use after free\""
            ]
        );
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- the words of security in prose, and in a
    /// name of code of each form (`_`, `::`, a capital inside, a file's
    /// `.`, a call's brackets, a code span): only the prose marks a change;
    /// a run of words is not read across a name of code. Oracle: the
    /// coordinator's ruling of 2026-12-29 (portwatch's review, 3).
    #[test]
    fn the_words_of_security_mark_a_change_in_its_prose_alone() {
        for code in [
            "wayland: Add wp_security_context_v1",
            "core: Move meta::security::check",
            "wayland: Bind SecurityContext early",
            "build: Rename security.c",
            "tests: Call security() once",
            "x11: Read `security` of the window",
            "core: Name vulnerable_windows()",
            "core: use `x` after free_list",
        ] {
            assert_eq!(classify(code, &[]), Class::Upkeep, "{code}");
        }
        for said in [
            "wayland: Check the security context, not its name",
            "archive: A use after free in wp_x reading",
            "keyring: \"security\" was wrong",
            "core: (a security fix)",
        ] {
            assert!(matches!(classify(said, &[]), Class::Security(_)), "{said}");
        }
        assert_eq!(
            prose("a `b` c_d e f::g h"),
            ["a", "e", "h"].map(str::to_owned)
        );
        assert_eq!(prose("``"), Vec::<String>::new());
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: boundary and partition -- a CVE's number of four digits
    /// and of three, a year of three digits and of five, a lower-case one,
    /// one inside a word, a GitHub advisory's identifier of its alphabet
    /// and of a letter outside it, a group short; each named once. Oracle:
    /// MITRE's CVE ID syntax (`CVE-YYYY-NNNN...`, four or more digits) and
    /// GitHub's advisory identifiers (`GHSA-` and three groups of four of
    /// `23456789cfghjmpqrvwx`).
    #[test]
    fn an_advisory_is_named_by_its_identifier_s_published_form() {
        assert_eq!(
            advisories(
                "CVE-2024-1234, cve-2024-12345, CVE-2024-123, CVE-202-1234, CVE-20245-1234, \
                 xCVE-2024-5555, CVE-2024-6666x, (CVE-2024-1234)"
            ),
            ["CVE-2024-1234", "CVE-2024-12345"]
        );
        assert_eq!(
            advisories(
                "GHSA-2c8v-h9r4-wx5m; ghsa-2c8v-h9r4-wx5m; GHSA-abcd-h9r4-wx5m; GHSA-2c8v-h9r4-wx5"
            ),
            ["GHSA-2C8V-H9R4-WX5M"]
        );
        assert_eq!(advisories("no advisory: CVE- GHSA-"), Vec::<String>::new());
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition over upstream histories in Git's and the
    /// forge's forms -- each fixture a listing as Git writes it in the
    /// watch's form beside the forge's answer of the requests that brought
    /// it, as GitLab's interface writes it: one change naming a CVE in its
    /// body, one whose request alone is labelled, one ordinary. Oracle:
    /// each fixture's head says its class, as the upstream marked the
    /// change.
    #[test]
    fn upstream_histories_are_classified_as_upstream_marked_them() {
        for (listing, answer, wanted) in [
            (
                include_bytes!("../tests/fixtures/ports/cve-in-the-message.log").as_slice(),
                include_bytes!("../tests/fixtures/ports/cve-in-the-message.requests.json")
                    .as_slice(),
                "security",
            ),
            (
                include_bytes!("../tests/fixtures/ports/label-only.log").as_slice(),
                include_bytes!("../tests/fixtures/ports/label-only.requests.json").as_slice(),
                "security",
            ),
            (
                include_bytes!("../tests/fixtures/ports/ordinary.log").as_slice(),
                include_bytes!("../tests/fixtures/ports/ordinary.requests.json").as_slice(),
                "upkeep",
            ),
        ] {
            let text = String::from_utf8_lossy(listing);
            let mut lines = String::new();
            for line in text.lines().filter(|line| !line.starts_with('#')) {
                lines.push_str(line);
                lines.push('\n');
            }
            let read = changes(lines.as_bytes()).expect("a listing in the watch's form");
            assert_eq!(read.len(), 1, "{text}");
            let requests = gitlab_requests(answer).expect("an answer in GitLab's form");
            let class = classify(&read[0].message(), &requests);
            let said = match class {
                Class::Security(_) => "security",
                Class::Upkeep => "upkeep",
            };
            assert_eq!(said, wanted, "{text}");
        }
        // The label alone marks the second: its message says nothing.
        let label_only =
            String::from_utf8_lossy(include_bytes!("../tests/fixtures/ports/label-only.log"));
        assert!(!label_only.contains("CVE-"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-279.
        /// Technique: metamorphic -- a CVE identifier added to any message
        /// makes it a security fix naming that identifier; labels of no
        /// security word added to an upkeep change leave it upkeep, and so
        /// do the words of security in names of code.
        #[test]
        fn an_advisory_named_makes_any_change_a_security_fix(
            message in "[a-z :\\n]{0,40}",
            year in 1999_u32..2100,
            number in 1000_u32..99_999_999,
            labels in proptest::collection::vec("[0-9]\\. [A-Z][a-z]{2,8}", 0..3),
        ) {
            let identifier = format!("CVE-{year}-{number:04}");
            let marked = classify(&format!("{message}\n{identifier}"), &[]);
            prop_assert!(
                matches!(&marked, Class::Security(markers) if markers.contains(&Marker::Advisory(identifier.clone()))),
                "{marked:?}"
            );
            let plain = classify(&message, &[]);
            prop_assume!(plain == Class::Upkeep);
            let labelled: Vec<Request> = labels
                .iter()
                .filter(|label| !label.to_ascii_lowercase().contains("secur") && !label.to_ascii_lowercase().contains("vulnerab"))
                .map(|label| Request { number: 1, labels: vec![label.clone()] })
                .collect();
            prop_assert_eq!(classify(&message, &labelled), Class::Upkeep);
            // The words of security in names of code leave it upkeep.
            let coded = format!("{message} `security` wp_security_context_v1 SecurityContext");
            prop_assert_eq!(classify(&coded, &[]), Class::Upkeep);
        }
    }
}
