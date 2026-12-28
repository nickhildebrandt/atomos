// SPDX-License-Identifier: MIT OR Apache-2.0

//! The journal's part of the one catalogue (decision 0256 §2, amended
//! 2026-12-29): the identifier a running program's entry carries in the
//! journal ([`MessageId`], `MESSAGE_ID`), the text of an entry that is a
//! message a program logs ([`Logged`]), and the one writer of systemd's
//! message catalogue ([`catalogue`]), which every image carries under
//! `/usr/lib/systemd/catalog/` so that `journalctl -x` explains an entry of
//! atomos's as it explains one of systemd's.
//!
//! An entry is said in the journal with its identifier and nothing else
//! names one: `atomos-journal` writes `MESSAGE_ID` only from an entry's
//! [`Entry::message_id`], so that no second declaration can carry one. A
//! message that is no finding -- a program's start, a connection accepted --
//! is an entry of the [`Kind::Information`](crate::Kind::Information) kind;
//! every other kind is a finding, and decision 0154's kinds govern it.
//!
//! systemd's own messages that atomos reads or imitates are entries too,
//! foreign ones ([`systemd`]): systemd's identifier and subject, and no text
//! of atomos's -- systemd's catalogue explains them, so atomos writes no
//! stanza and no page of them.

pub mod systemd;

use std::fmt::{self, Write as _};

use crate::Entry;
use crate::runtime::Action;

/// The identifier of an entry in the journal: 128 bits drawn at random once
/// and kept, never derived from the entry's text and never reused, written
/// as `sd-id128(3)` writes one -- 32 lower-case hexadecimal digits. Made in
/// a `const`, the identifier nought, which no draw gives and the journal
/// reads as none, fails the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(u128);

impl MessageId {
    /// `bits` as an identifier.
    ///
    /// # Panics
    ///
    /// Where `bits` is nought, which is the source's mistake: identifiers
    /// are written in the source.
    #[must_use]
    pub const fn new(bits: u128) -> Self {
        assert!(bits != 0, "a message's identifier is never nought");
        Self(bits)
    }

    /// Its 128 bits.
    #[must_use]
    pub const fn bits(self) -> u128 {
        self.0
    }

    /// `field` as an identifier, where it is one exactly as `sd-id128(3)`
    /// writes one: 32 hexadecimal digits, in either case, and nothing else
    /// -- never a surrounding space, a sign, a dash or a digit too few or
    /// too many, some of which the radix reader alone would take. None too
    /// for nought, which is no identifier. The one reader of an
    /// identifier's digits: [`is`](Self::is) reads by it.
    #[must_use]
    pub fn read(field: &str) -> Option<Self> {
        if field.len() != 32 || !field.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(field, 16)
            .ok()
            .filter(|bits| *bits != 0)
            .map(Self)
    }

    /// Whether `field`, a `MESSAGE_ID` as the journal holds it, is this
    /// identifier: its digits in either case, surrounding space ignored --
    /// [`read`](Self::read) of what the space surrounds.
    #[must_use]
    pub fn is(self, field: &str) -> bool {
        Self::read(field.trim()) == Some(self)
    }
}

/// As the journal writes it: 32 lower-case hexadecimal digits.
impl fmt::Display for MessageId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:032x}", self.0)
    }
}

/// What the catalogue says of an entry that is a message a running program
/// logs, where no check of a running machine says it ([`Entry::check`]):
/// each a line, which systemd's catalogue and the journal's page say.
#[derive(Debug, PartialEq, Eq)]
pub struct Logged {
    /// What it means.
    pub explanation: &'static str,
    /// What to do about it.
    pub remedy: &'static str,
    /// The finding of the configuration's catalogue that says the same
    /// state before the machine runs, by its identifier, where there is
    /// one: the message names it rather than explaining it again.
    pub finding: Option<&'static str>,
}

/// A text of an entry that systemd's catalogue cannot say as its own: one
/// with a line break, which would end a header or split the text, or one
/// that begins with `--`, which `journalctl` reads as the start of another
/// stanza where it begins a line (`catalog.c`, systemd 257). Refused, never
/// mended: the entry's text is its producer's to write again. A record of
/// the refusal, not an error type: the crate is a leaf on nothing, and its
/// caller says it in its own error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsayable {
    /// The entry's identifier.
    pub entry: &'static str,
    /// Which of its texts: `title`, `meaning`, `finding` or `remedy`.
    pub part: &'static str,
}

/// `text`, the `part` of `entry`, where the catalogue can say it as it is.
fn sayable<'a>(entry: &Entry, part: &'static str, text: &'a str) -> Result<&'a str, Unsayable> {
    if text.contains(['\n', '\r']) || text.starts_with("--") {
        Err(Unsayable {
            entry: entry.id,
            part,
        })
    } else {
        Ok(text)
    }
}

/// systemd's message catalogue of `entries`, as `journalctl(1)`'s
/// `--catalog` reads it ("Journal Message Catalogs"): a head, then for each
/// entry with an identifier its stanza ([`stanza`]), in the order given.
///
/// # Errors
///
/// [`Unsayable`] where a text of an entry is not one the catalogue can say.
pub fn catalogue<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Result<String, Unsayable> {
    let mut text = String::from(
        "#  SPDX-License-Identifier: Apache-2.0\n#\n\
         #  atomos's messages, as journalctl -x explains them (decision 0256).\n",
    );
    for entry in entries {
        if let Some(stanza) = stanza(entry)? {
            text.push_str(&stanza);
        }
    }
    Ok(text)
}

/// What the catalogue says an entry the journal carries means: a logged
/// entry's explanation, a check's. None for an entry with neither, a
/// finding a command raises, whose page says it.
#[must_use]
pub fn meaning(entry: &Entry) -> Option<&'static str> {
    match (entry.logged(), entry.check()) {
        (Some(logged), _) => Some(logged.explanation),
        (None, Some(check)) => Some(check.explanation),
        (None, None) => None,
    }
}

/// What the catalogue says to do about an entry the journal carries, each
/// a line: a logged entry's one remedy; a check's at each problem verdict,
/// `<verdict>: <what to do>` -- `<verdict>, <state>: ` where its source
/// names the state -- and where its source cannot be read. Empty for an
/// entry with neither.
#[must_use]
pub fn remedies(entry: &Entry) -> Vec<String> {
    match (entry.logged(), entry.check()) {
        (Some(logged), _) => vec![logged.remedy.to_owned()],
        (None, Some(check)) => check
            .rule
            .remedies()
            .into_iter()
            .map(|remedy| match remedy.state {
                Some(state) => {
                    format!(
                        "{}, {state}: {}",
                        remedy.verdict.word(),
                        said(remedy.action)
                    )
                }
                None => format!("{}: {}", remedy.verdict.word(), said(remedy.action)),
            })
            .chain(std::iter::once(format!(
                "unknown: {}",
                said(check.unreadable)
            )))
            .collect(),
        (None, None) => Vec::new(),
    }
}

/// What to do, `action`, as the catalogue says it: one line, as each of
/// its remedies is ([`Unsayable`]) -- its text, and after it, past a colon,
/// the command it names as "this", where it names one, whole.
fn said(action: Action) -> String {
    match action.run {
        Some(run) => format!("{}: {run}", action.text.trim_end_matches('.')),
        None => action.text.to_owned(),
    }
}

/// The stanza of `entry` in systemd's message catalogue: an empty line,
/// `-- ` and its identifier, its headers -- `Subject`, its title, and
/// `Defined-By` -- an empty line and its text: what it means
/// ([`meaning`]), the finding it names, and what to do ([`remedies`]), on
/// the line of `What to do:` where it is one, else each a line beneath it.
/// None for an entry without an identifier, which the journal never
/// carries, and for a foreign one ([`systemd`]), with no text of atomos's,
/// whose own catalogue explains it.
///
/// # Errors
///
/// [`Unsayable`] where its title, its meaning, the finding it names or a
/// remedy is not one line the catalogue can say.
pub fn stanza(entry: &Entry) -> Result<Option<String>, Unsayable> {
    let (Some(id), Some(meaning)) = (entry.message_id, meaning(entry)) else {
        return Ok(None);
    };
    let mut text = format!(
        "\n-- {id}\nSubject: {}\nDefined-By: atomos\n\n",
        sayable(entry, "title", entry.title)?
    );
    let _ = writeln!(text, "{}", sayable(entry, "meaning", meaning)?);
    if let Some(finding) = entry.logged().and_then(|logged| logged.finding) {
        let finding = sayable(entry, "finding", finding)?;
        let _ = write!(
            text,
            "\nThe build says the same as the finding {finding}, \
             which atomos's documentation explains.\n"
        );
    }
    // An entry with a meaning has a remedy at the least: a log message's
    // own, or a check's for what cannot be read.
    let remedies = remedies(entry);
    for remedy in &remedies {
        sayable(entry, "remedy", remedy)?;
    }
    match remedies.as_slice() {
        [remedy] => {
            let _ = writeln!(text, "\nWhat to do: {remedy}");
        }
        several => {
            let _ = writeln!(text, "\nWhat to do:");
            for remedy in several {
                let _ = writeln!(text, "- {remedy}");
            }
        }
    }
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Logged, MessageId, Unsayable, catalogue, meaning, remedies, stanza};
    use crate::runtime::entries::TEMPERATURE_HIGH;
    use crate::{Category, Entry, Kind, Known};

    static LOGGED: Entry = Entry {
        id: "entries-left-out",
        category: Category::Reliability,
        kind: Kind::Operational,
        known: Known::Operation,
        subject: None,
        title: "Entries left out for their number",
        impact: None,
        explanation: crate::Explanation::Logged(&Logged {
            explanation: "One line said more than it may.",
            remedy: "Read the line's entries before.",
            finding: None,
        }),
        message_id: Some(MessageId::new(0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10)),
    };

    static NAMING: Entry = Entry {
        id: "pool-member-external",
        category: Category::Reliability,
        kind: Kind::Operational,
        known: Known::Operation,
        subject: None,
        title: "A pool's member is an external disk",
        impact: None,
        explanation: crate::Explanation::Logged(&Logged {
            explanation: "It is.",
            remedy: "Move it.",
            finding: Some("pool-on-external-disks"),
        }),
        message_id: Some(MessageId::new(1)),
    };

    /// Verifies: decision 0028 (a command printed whole). Technique:
    /// partition -- an action with a command and one without. Oracle: the
    /// catalogue's one line a remedy is, the command whole after the text.
    #[test]
    fn a_remedy_s_command_follows_its_text_whole_on_its_one_line() {
        assert_eq!(
            super::said(crate::runtime::Action::run(
                "The unit's journal, which this shows, says why.",
                "journalctl -u atomos-time.service"
            )),
            "The unit's journal, which this shows, says why: journalctl -u atomos-time.service"
        );
        assert_eq!(
            super::said(crate::runtime::Action::said("Nothing.")),
            "Nothing."
        );
    }

    /// Requirement: an identifier is written as `sd-id128(3)` writes one and
    /// read back in either case (oracle: systemd's form); nought is no
    /// identifier.
    #[test]
    fn an_identifier_is_thirty_two_hexadecimal_digits_read_in_either_case() {
        let id = MessageId::new(0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10);
        assert_eq!(id.to_string(), "fdace22a75b84508b6bb5001fb225e10");
        assert_eq!(
            MessageId::new(1).to_string(),
            format!("{}1", "0".repeat(31))
        );
        assert!(id.is("FDACE22A75B84508B6BB5001FB225E10"));
        assert!(id.is(" fdace22a75b84508b6bb5001fb225e10\n"));
        for other in [
            "fdace22a75b84508b6bb5001fb225e11",
            "fdace22a75b84508b6bb5001fb225e1",
            "+dace22a75b84508b6bb5001fb225e10",
            "",
        ] {
            assert!(!id.is(other), "{other}");
        }
        assert_eq!(id.bits(), 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10);
    }

    /// Requirement: an identifier read strictly is one exactly as
    /// `sd-id128(3)` writes it, in either case, and nothing around it -- a
    /// reader that must not take a field `is` would take after trimming it.
    /// Technique: boundary values -- a digit too few and too many, a sign, a
    /// space before and after, a UUID's dashes, nought. Oracle: systemd's
    /// form.
    #[test]
    fn an_identifier_read_strictly_is_its_thirty_two_digits_and_nothing_else() {
        let id = MessageId::new(0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10);
        let written = id.to_string();
        assert_eq!(MessageId::read(&written), Some(id));
        assert_eq!(MessageId::read(&written.to_ascii_uppercase()), Some(id));
        for said in [
            format!("+{}", &written[1..]),
            format!(" {}", &written[1..]),
            format!("{written} "),
            format!(" {written}"),
            written[1..].to_owned(),
            format!("{written}0"),
            format!("{}-{}", &written[..8], &written[9..]),
            "0".repeat(32),
            String::new(),
        ] {
            assert_eq!(MessageId::read(&said), None, "{said:?}");
        }
        assert!(id.is(&format!(" {written}\n")));
    }

    #[test]
    #[should_panic(expected = "never nought")]
    fn nought_is_no_identifier() {
        let bits = u128::from(u8::MIN);
        let _ = MessageId::new(bits);
    }

    /// Requirement: a logged entry's stanza is systemd's form -- its
    /// identifier, `Subject` its title, `Defined-By`, its explanation, the
    /// finding it names and what to do (oracle: `journalctl(1)`'s catalogue
    /// format, and the text the catalogue said before it was one type).
    #[test]
    fn a_logged_entry_s_stanza_says_its_title_its_meaning_and_what_to_do() {
        assert_eq!(
            stanza(&LOGGED).ok().flatten().as_deref(),
            Some(
                "\n-- fdace22a75b84508b6bb5001fb225e10\nSubject: Entries left out for their \
                 number\nDefined-By: atomos\n\nOne line said more than it may.\n\nWhat to do: \
                 Read the line's entries before.\n"
            )
        );
        assert_eq!(
            stanza(&NAMING).ok().flatten().as_deref(),
            Some(
                "\n-- 00000000000000000000000000000001\nSubject: A pool's member is an external \
                 disk\nDefined-By: atomos\n\nIt is.\n\nThe build says the same as the finding \
                 pool-on-external-disks, which atomos's documentation explains.\n\nWhat to do: \
                 Move it.\n"
            )
        );
    }

    /// Requirement: a check's stanza says its explanation and what to do at
    /// each problem verdict and where it cannot be read; an entry without an
    /// identifier has none, nor has a foreign one, and the catalogue leaves
    /// them out (partition: a logged entry, a check, neither, a foreign
    /// entry).
    #[test]
    fn a_check_s_stanza_says_each_verdict_s_remedy_and_an_entry_without_an_id_none() {
        let of = |message_id| Entry {
            id: TEMPERATURE_HIGH.id,
            category: TEMPERATURE_HIGH.category,
            kind: TEMPERATURE_HIGH.kind,
            known: TEMPERATURE_HIGH.known,
            subject: TEMPERATURE_HIGH.subject,
            title: TEMPERATURE_HIGH.title,
            impact: TEMPERATURE_HIGH.impact,
            explanation: TEMPERATURE_HIGH.explanation,
            message_id,
        };
        let check = of(Some(MessageId::new(2)));
        let unidentified = of(None);
        let said = stanza(&check).ok().flatten().unwrap_or_default();
        let rule = check.check().expect("the temperature's entry is a check");
        assert!(said.starts_with(
            "\n-- 00000000000000000000000000000002\nSubject: A part of the machine is too hot\n"
        ));
        assert!(said.contains(rule.explanation));
        for remedy in rule.rule.remedies() {
            assert!(said.contains(&super::said(remedy.action)), "{remedy:?}");
        }
        assert!(said.ends_with(&format!("- unknown: {}\n", super::said(rule.unreadable))));
        assert_eq!(stanza(&unidentified), Ok(None));
        assert_eq!(stanza(&super::systemd::UNIT_STARTED), Ok(None));
        assert_eq!(meaning(&super::systemd::UNIT_STARTED), None);
        assert_eq!(
            remedies(&super::systemd::UNIT_STARTED),
            Vec::<String>::new()
        );
        let text = catalogue([
            &LOGGED,
            &unidentified,
            &NAMING,
            &super::systemd::UNIT_STARTED,
        ])
        .unwrap_or_default();
        assert!(text.starts_with("#  SPDX-License-Identifier: Apache-2.0\n#\n"));
        assert_eq!(text.matches("\n-- ").count(), 2);
        // A check by its source's states says each state's remedy by its
        // verdict and its word.
        let states = remedies(&crate::runtime::entries::FAN_ALARM);
        assert!(
            states
                .iter()
                .any(|remedy| remedy.starts_with("fault, critical: A fan turns too slowly")),
            "{states:?}"
        );
    }

    /// A text of an entry as a property draws it: words, or one of the
    /// forms systemd's catalogue cannot say -- a line break, a carriage
    /// return, a line that begins with `--` and so with another stanza's
    /// head.
    fn any_text() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[A-Za-z][A-Za-z ,.:'-]{0,40}",
            1 => "[A-Za-z ]{0,8}\n-- [0-9a-f]{32}\n[A-Za-z ]{0,8}",
            1 => "[A-Za-z ]{0,8}\r[A-Za-z ]{0,8}",
            1 => "-- [0-9a-f]{32}",
        ]
    }

    /// Whether `text` is one the catalogue can say.
    fn sayable(text: &str) -> bool {
        !text.contains(['\n', '\r']) && !text.starts_with("--")
    }

    /// An entry the journal carries, drawn: the `index`th, with a
    /// `MESSAGE_ID` where `identified`, and a logged entry's title,
    /// explanation, remedy and finding drawn -- each leaked, as entries are
    /// `'static`.
    fn drawn(
        index: usize,
        identified: bool,
        (title, explanation, remedy, finding): (String, String, String, Option<String>),
    ) -> &'static Entry {
        let leak = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
        let id = leak(format!("drawn-{index}"));
        Box::leak(Box::new(Entry {
            id,
            category: Category::Reliability,
            kind: Kind::Operational,
            known: Known::Operation,
            subject: None,
            title: leak(title),
            impact: None,
            explanation: crate::Explanation::Logged(Box::leak(Box::new(Logged {
                explanation: leak(explanation),
                remedy: leak(remedy),
                finding: finding.map(leak),
            }))),
            message_id: identified.then(|| MessageId::new(u128::try_from(index).unwrap_or(0) + 1)),
        }))
    }

    /// The stanzas of `catalogue` as `journalctl --update-catalog` reads
    /// them (systemd 257's `catalog.c`, `catalog_import_file`): a line
    /// `-- ` and 32 hexadecimal digits begins one, its headers -- `Key:
    /// value` -- run to the first empty line, and its text to the next
    /// stanza's head. Each its identifier, its `Subject` and its text.
    fn read_back(catalogue: &str) -> Vec<(String, String, String)> {
        let mut stanzas: Vec<(String, String, String)> = Vec::new();
        let mut in_headers = false;
        for line in catalogue.lines() {
            let head = line
                .strip_prefix("-- ")
                .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
            if let Some(id) = head {
                stanzas.push((id.to_owned(), String::new(), String::new()));
                in_headers = true;
                continue;
            }
            let Some(stanza) = stanzas.last_mut() else {
                continue;
            };
            if in_headers {
                if line.is_empty() {
                    in_headers = false;
                } else if let Some(subject) = line.strip_prefix("Subject: ") {
                    subject.clone_into(&mut stanza.1);
                }
            } else {
                stanza.2.push_str(line);
                stanza.2.push('\n');
            }
        }
        stanzas
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: review onecatalogue 1, finding 4. Technique: property.
        /// Oracle: systemd's catalogue format, read back as journalctl
        /// reads it. Every entry with an identifier and a text gives one
        /// stanza, in the order given, with its identifier and its title as
        /// its `Subject`, its text holding its explanation and its remedy;
        /// one without an identifier none; the identifiers are unique. Any
        /// text the format cannot say -- a line break, a line that begins
        /// with `--` -- is refused with the entry and the part named, and
        /// no catalogue is written.
        #[test]
        fn the_catalogue_reads_back_as_one_stanza_per_identified_entry(
            drawn_entries in proptest::collection::vec(
                (
                    any::<bool>(),
                    (any_text(), any_text(), any_text(), proptest::option::of(any_text())),
                ),
                0..8,
            )
        ) {
            let entries: Vec<&'static Entry> = drawn_entries
                .into_iter()
                .enumerate()
                .map(|(index, (identified, texts))| drawn(index, identified, texts))
                .collect();
            let refused = entries.iter().find_map(|entry| {
                let logged = entry.logged()?;
                let parts = [
                    ("title", Some(entry.title)),
                    ("meaning", Some(logged.explanation)),
                    ("finding", logged.finding),
                    ("remedy", Some(logged.remedy)),
                ];
                entry.message_id?;
                parts
                    .into_iter()
                    .find(|(_, text)| text.is_some_and(|text| !sayable(text)))
                    .map(|(part, _)| Unsayable { entry: entry.id, part })
            });
            let written = catalogue(entries.iter().copied());
            if let Some(unsayable) = refused {
                prop_assert_eq!(written.as_ref().err(), Some(&unsayable));
            } else {
                let text = written.unwrap_or_default();
                let identified: Vec<&&Entry> =
                    entries.iter().filter(|entry| entry.message_id.is_some()).collect();
                let stanzas = read_back(&text);
                prop_assert_eq!(stanzas.len(), identified.len());
                let ids: BTreeSet<&str> =
                    stanzas.iter().map(|(id, _, _)| id.as_str()).collect();
                prop_assert_eq!(ids.len(), stanzas.len());
                for ((id, subject, said), entry) in stanzas.iter().zip(identified) {
                    let written = entry.message_id.map(|id| id.to_string());
                    prop_assert_eq!(Some(id.clone()), written);
                    prop_assert_eq!(subject.as_str(), entry.title);
                    let logged = entry.logged().map(|logged| (logged.explanation, logged.remedy));
                    let says = logged.is_some_and(|(explanation, remedy)| {
                        said.contains(explanation) && said.contains(remedy)
                    });
                    prop_assert!(says, "{}", said);
                }
            }
        }
    }

    /// Verifies: review onecatalogue 1, finding 4. Technique: exhaustive.
    /// Oracle: systemd's format. Every entry of the runtime catalogue
    /// with an identifier is said: its texts are lines the catalogue can
    /// say, and its stanza reads back with its identifier.
    #[test]
    fn every_runtime_entry_with_an_identifier_reads_back() {
        let entries = crate::runtime::entries::ENTRIES;
        let text = catalogue(entries.iter().copied());
        let stanzas = read_back(text.as_deref().unwrap_or_default());
        let identified: Vec<String> = entries
            .iter()
            .filter_map(|entry| entry.message_id.map(|id| id.to_string()))
            .collect();
        assert!(identified.len() >= 9, "{identified:?}");
        assert_eq!(
            stanzas.into_iter().map(|(id, _, _)| id).collect::<Vec<_>>(),
            identified
        );
    }
}
