// SPDX-License-Identifier: Apache-2.0

//! The project's metadata (Q-504, [decision 0314](../../../../docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)):
//! the organisation the project is of, its title, the organisation's
//! language and whom to reach in an emergency -- what the release document
//! of every version says on its first page.
//!
//! ```yaml
//! organisation: Example Studio
//! title: The studio's network and its machines
//! language: en
//! emergency_contacts:
//!   - duty: IT service desk
//!     phone: +49 30 1234567
//!     mail: desk@example.org
//! ```
//!
//! The organisation and the title are facts only the project knows, and the
//! language a choice, `en` recommended: each written in every project a
//! person wrote ([`crate::choices`]). The emergency contacts are optional,
//! and each is written by the duty it holds, never by a person's name: the
//! project's history keeps every version, and holds no person's name
//! (Q-489). A duty that reads like one is warned of
//! ([`crate::warnings::CONTACT_NAMED_LIKE_A_PERSON`]).

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Project, refused};
use crate::error::Error;
use crate::schema::at;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::schema::text::TextField;
use crate::warnings::{self, Warning};

/// Whom to reach in an emergency: by the duty they hold, never by a
/// person's name (Q-504, Q-489), with a telephone number, a mailbox or both.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyContact {
    /// The duty whoever is reached holds -- `IT service desk`, `Network
    /// operations on call` -- on one line.
    pub duty: Spanned<String>,
    /// A telephone number that reaches whoever holds the duty, as ITU-T
    /// E.164 writes it: `+` and its digits, `+49 30 1234567`.
    #[serde(default)]
    pub phone: Option<Spanned<String>>,
    /// A mailbox that reaches whoever holds the duty, a plain address as an
    /// administrator's `mail` is written.
    #[serde(default)]
    pub mail: Option<Spanned<String>>,
}

impl Described for EmergencyContact {
    const BLOCK: &'static Block = {
        let (duty, phone, mail) = match None::<&Self> {
            Some(Self { duty, phone, mail }) => (Some(duty), Some(phone), Some(mail)),
            None => (None, None, None),
        };
        &Block {
            name: "EmergencyContact",
            help: "Whom to reach in an emergency: by the duty they hold, never by a person's name \
                -- with a telephone number, a mailbox or both.",
            closed: true,
            fields: &[
                Field::of(
                    duty,
                    "duty",
                    Kind::Identity,
                    Absence::Refused("the duty whoever is reached holds, on one line"),
                    "The duty whoever is reached holds -- `IT service desk`, `Network operations \
                        on call` -- on one line.",
                ),
                Field::of(
                    phone,
                    "phone",
                    Kind::Fact,
                    Absence::Nothing("no telephone number: the duty is reached by its mailbox"),
                    "A telephone number that reaches whoever holds the duty, as ITU-T E.164 \
                        writes it: `+` and its digits, `+49 30 1234567`.",
                ),
                Field::of(
                    mail,
                    "mail",
                    Kind::Fact,
                    Absence::Nothing("no mailbox: the duty is reached by its telephone number"),
                    "A mailbox that reaches whoever holds the duty, a plain address as an \
                        administrator's `mail` is written.",
                ),
            ],
        }
    };
}

/// The most characters an organisation, a title or a duty may have: the
/// bound the Management API holds a display name to (docs/api/standard.md,
/// API-309), so that the same text passes there -- long enough for any
/// organisation's registered name, and short enough for the release
/// document's first line.
pub const LONGEST_METADATA: usize = 256;

/// The fewest digits a telephone number has: a country code and a
/// subscriber's number of at least seven digits between them, which no
/// shorter number reaches across a border.
pub const PHONE_DIGITS_FEWEST: usize = 8;

/// The most digits a telephone number has: ITU-T E.164's fifteen, its
/// country code counted.
pub const PHONE_DIGITS_MOST: usize = 15;

/// The project's metadata on its own terms: the organisation and the title
/// each one line of text, and neither the placeholder a refusal proposes;
/// the language a well-formed tag; each emergency contact a duty with a way
/// to reach it, each duty once.
///
/// # Errors
///
/// [`Error::Invalid`] at the value that is wrong.
pub(super) fn check(project: &Project, path: &str) -> Result<(), Error> {
    if let Some(organisation) = &project.organisation {
        text(
            path,
            TextField::Organisation,
            organisation,
            Some(crate::choices::ORGANISATION),
        )?;
    }
    if let Some(title) = &project.title {
        text(path, TextField::Title, title, Some(crate::choices::TITLE))?;
    }
    if let Some(language) = &project.language {
        language_tag(path, language)?;
    }
    for contact in &project.emergency_contacts {
        contact.check(path)?;
    }
    let duties: Vec<Spanned<String>> = project
        .emergency_contacts
        .iter()
        .map(|contact| contact.duty.clone())
        .collect();
    crate::schema::once(path, &duties, "emergency_contacts.duty", "duty")
}

impl EmergencyContact {
    /// Its duty one line of text, and a way to reach it: a telephone number
    /// as E.164 writes one, a mailbox, or both.
    fn check(&self, path: &str) -> Result<(), Error> {
        text(path, TextField::Duty, &self.duty, None)?;
        if self.phone.is_none() && self.mail.is_none() {
            return Err(refused(
                path,
                at(&self.duty),
                "emergency_contacts.duty",
                (
                    "an emergency contact with no way to reach it",
                    "a `phone`, a `mail` or both beside the duty",
                ),
                format!("{:?}, with neither", self.duty.value),
                "write how whoever holds the duty is reached: a contact nobody can reach is no \
                 contact in an emergency",
            ));
        }
        if let Some(phone) = self.phone.as_ref().filter(|phone| !is_phone(&phone.value)) {
            return Err(refused(
                path,
                at(phone),
                "emergency_contacts.phone",
                (
                    "not a telephone number as ITU-T E.164 writes one",
                    "`+`, then 8 to 15 digits, the country code first and never 0, a space \
                     allowed between two groups of them",
                ),
                format!("{:?}", phone.value),
                "write the number as it is dialled from abroad, `+49 30 1234567`: a number \
                 without its country code reaches nobody from another country",
            ));
        }
        if let Some(mail) = self
            .mail
            .as_ref()
            .filter(|mail| !crate::schema::units::is_mail(&mail.value))
        {
            return Err(refused(
                path,
                at(mail),
                "emergency_contacts.mail",
                (
                    "not a mail address",
                    "local@domain: atoms joined by dots, `@`, and a domain of two labels or \
                     more in lowercase ASCII",
                ),
                format!("{:?}", mail.value),
                "the address alone, as `desk@example.org`: no name around it, no quotes, no \
                 comment",
            ));
        }
        Ok(())
    }
}

/// `written`, the value of the field of text `field`, read
/// ([`crate::schema::text::read`]): one line of text for a person, neither
/// empty nor longer than [`LONGEST_METADATA`], with no control character
/// and none that turns the direction of the text -- and not `placeholder`,
/// the text a refusal proposes for a fact only the project knows, which is
/// no fact.
fn text(
    path: &str,
    field: TextField,
    written: &Spanned<String>,
    placeholder: Option<&str>,
) -> Result<(), Error> {
    let value = crate::schema::text::read(path, field, written)?;
    let wrong = if placeholder == Some(value) {
        Some("the placeholder a refusal proposes, left in")
    } else if atomos_doc_model::Text::new(value).is_err() {
        // The model's one predicate of a text with something in it --
        // ECMA-262's white space, U+FEFF among it -- so that what validate
        // takes the release document holds (Q-461).
        Some("no text")
    } else if value.contains(['\n', '\r']) {
        Some("more than one line")
    } else if value.chars().any(char::is_control) {
        Some("a tab or another control character")
    } else if value.chars().any(turns_direction) {
        Some("a character that turns the direction of the text")
    } else if value.chars().count() > LONGEST_METADATA {
        Some("longer than a line of the release document")
    } else {
        None
    };
    let Some(problem) = wrong else {
        return Ok(());
    };
    Err(refused(
        path,
        at(written),
        field.word(),
        (problem, &field.expected()),
        format!("{value:?}"),
        "write it as the release document is to say it (Q-504): one line, in the project's own \
         words",
    ))
}

/// Whether `letter` is one of Unicode's controls of the direction of text
/// -- the embeddings and overrides U+202A to U+202E, the isolates U+2066 to
/// U+2069 -- which make a text read otherwise than it is stored
/// (CVE-2021-42574), and which RFC 8264's free-form class refuses.
fn turns_direction(letter: char) -> bool {
    matches!(letter, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The project's `language` a language tag of RFC 5646 in the forms a
/// language is written for a document, `language[-Script][-REGION]`, each
/// subtag one the IANA Language Subtag Registry holds, and neither a
/// subtag nor a tag it deprecates, in the case RFC 5646 recommends.
///
/// # Errors
///
/// [`Error::Invalid`] at the value, saying why by the model's refusal --
/// the form, the subtag the registry lacks, or the tag to write where the
/// tag is deprecated or in another case.
fn language_tag(path: &str, language: &Spanned<String>) -> Result<(), Error> {
    // The model's one predicate of a tag, which the release document holds
    // its language to.
    let Err(refusal) = atomos_doc_model::language_tag(&language.value) else {
        return Ok(());
    };
    let problem = refusal.to_string();
    Err(refused(
        path,
        at(language),
        "language",
        (&problem, LANGUAGE_TAG),
        format!("{:?}", language.value),
        "write the language the organisation's documents are in, as RFC 5646 tags it: `en`, `de` \
         -- not a POSIX locale such as `de_DE.UTF-8`, which is a machine's `locale`",
    ))
}

/// What the project's `language` takes, as its refusal and its help say it.
const LANGUAGE_TAG: &str = "a language tag of RFC 5646's form `language[-Script][-REGION]`, each \
                            subtag one the IANA Language Subtag Registry holds, and neither a \
                            subtag nor a tag it deprecates: en, de-DE, sr-Latn-RS, es-419";

/// Whether `text` is a telephone number as ITU-T E.164 writes it for a
/// person: `+`, then [`PHONE_DIGITS_FEWEST`] to [`PHONE_DIGITS_MOST`]
/// digits, the first -- the country code's -- never 0, in groups joined by
/// one space each.
#[must_use]
pub fn is_phone(text: &str) -> bool {
    let Some(number) = text.strip_prefix('+') else {
        return false;
    };
    let grouped = number
        .split(' ')
        .all(|group| !group.is_empty() && group.bytes().all(|byte| byte.is_ascii_digit()));
    let digits = number.bytes().filter(u8::is_ascii_digit).count();
    grouped
        && !number.starts_with('0')
        && (PHONE_DIGITS_FEWEST..=PHONE_DIGITS_MOST).contains(&digits)
}

/// Whether `duty` reads like a person's name, which a contact's duty never
/// is (Q-489): two or three words, each a capital followed by small letters
/// alone -- `Anna Weber`, `Maria Lopez Garcia`. A heuristic, and a warning
/// rather than a refusal for it: a duty written in capitals of each word,
/// `Network Operations`, is caught too, and acknowledged or written as a
/// sentence is; a name with a small particle, `Jan de Vries`, or of one word
/// or four, is not caught; `IT Service Desk` is not, as `IT` is all
/// capitals.
#[must_use]
pub fn named_like_a_person(duty: &str) -> bool {
    let words: Vec<&str> = duty.split_whitespace().collect();
    (2..=3).contains(&words.len())
        && words.iter().all(|word| {
            let mut letters = word.chars();
            letters.next().is_some_and(char::is_uppercase) && {
                let rest: Vec<char> = letters.collect();
                !rest.is_empty() && rest.iter().all(|letter| letter.is_lowercase())
            }
        })
}

/// Whether a mail address's mailbox reads like a person's name, which a
/// contact's address is never to hold either (Q-489): two or three words
/// of letters alone, of two letters at least each, joined by dots --
/// `anna.weber@`, `maria.lopez.garcia@`. A heuristic, as
/// [`named_like_a_person`] is: `it-desk@` and `noc@` are not caught,
/// `network.operations@` is, and is acknowledged; `a.weber@` and `anna@`
/// are not caught.
#[must_use]
pub(super) fn mailbox_named_like_a_person(mail: &str) -> bool {
    let mailbox = mail.split_once('@').map_or(mail, |(mailbox, _)| mailbox);
    let words: Vec<&str> = mailbox.split('.').collect();
    (2..=3).contains(&words.len())
        && words
            .iter()
            .all(|word| word.chars().count() >= 2 && word.chars().all(char::is_alphabetic))
}

/// Each emergency contact whose duty reads like a person's name
/// ([`named_like_a_person`]), or whose mail address's mailbox does
/// (`mailbox_named_like_a_person`): said at that value's line, one
/// finding for each value, held until the project acknowledges it (Q-489).
#[must_use]
pub fn contacts_named_like_people(contacts: &[EmergencyContact]) -> Vec<Warning> {
    let mut warned = Vec::new();
    for contact in contacts {
        if named_like_a_person(&contact.duty.value) {
            warned.push(named(&contact.duty, "emergency_contacts.duty"));
        }
        if let Some(mail) = &contact.mail
            && mailbox_named_like_a_person(&mail.value)
        {
            warned.push(named(mail, "emergency_contacts.mail"));
        }
    }
    warned
}

/// The finding that `value`, the contact's `field`, reads like a person's
/// name.
fn named(value: &Spanned<String>, field: &str) -> Warning {
    Warning::held(
        &warnings::CONTACT_NAMED_LIKE_A_PERSON,
        format!("{field}: {}", value.value),
        format!(
            "the emergency contact's {:?} ({field}, line {} of the project's file) reads like \
             a person's name: a contact is written by the duty it holds -- `IT service desk`, \
             `Network operations on call`, `it-desk@example.org` -- so that the project's \
             history, which keeps every version, holds no person's name (Q-489), and the \
             contact stays right when the person moves on",
            value.value,
            value.defined.line()
        ),
    )
    .at(field, at(value))
    .of(value.value.clone())
}

#[cfg(test)]
mod tests {
    use super::{
        contacts_named_like_people, is_phone, mailbox_named_like_a_person, named_like_a_person,
    };

    /// The project `metadata` lines make, beside a name and one machine.
    fn project(metadata: &str) -> Result<super::Project, crate::error::Error> {
        crate::project::read(
            crate::project::FILE,
            &format!("name: solo\n{metadata}machines:\n  - name: solo\n    instances: one\n"),
        )
    }

    /// The refusal of the project `metadata` lines make: its field, line
    /// and problem.
    fn refused(metadata: &str) -> (String, u64, String) {
        match project(metadata) {
            Err(crate::error::Error::Invalid(invalid)) => {
                (invalid.field, invalid.location.line, invalid.problem)
            }
            Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
            Ok(_) => panic!("taken: {metadata}"),
        }
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: partition, boundary. Oracle: specification.
    /// A tag of each form is taken and a POSIX locale refused at its line,
    /// naming RFC 5646 -- by the release document's model's one predicate,
    /// whose every edge its own tests hold.
    #[test]
    fn a_language_is_a_tag_of_bcp_47_and_anything_else_is_refused() {
        for tag in ["en", "gsw", "de-DE", "sr-Latn-RS", "es-419"] {
            assert!(project(&format!("language: {tag}\n")).is_ok(), "{tag}");
        }
        let (field, line, _) = refused("language: de_DE.UTF-8\n");
        assert_eq!((field.as_str(), line), ("language", 2));
        let said = |metadata: &str| match project(metadata) {
            Err(error) => atomos_error::said(&error),
            Ok(_) => panic!("taken"),
        };
        assert!(said("language: de_DE.UTF-8\n").contains("RFC 5646"));
        // Verifies: REQ-DOCUMENT-22. A tag written in another case is told
        // the tag to write, one the registry lacks or deprecates which
        // subtag, or which tag where the whole tag is deprecated (the
        // model's own tests hold every record of the registry).
        for (metadata, says) in [
            ("language: EN\n", "write `en`"),
            ("language: en-de\n", "write `en-DE`"),
            ("language: xx\n", "`xx` is no language subtag"),
            ("language: iw\n", "write `he`"),
            ("language: sgn-BR\n", "write `bzs`"),
        ] {
            let (field, line, problem) = refused(metadata);
            assert_eq!((field.as_str(), line), ("language", 2), "{metadata}");
            assert!(problem.contains(says), "{metadata}: {problem}");
        }
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: boundary, partition. Oracle: specification.
    /// 7 and 8 digits, 15 and 16, and the forms: groups, the plus, the
    /// country code's first digit, what stands between groups, as ITU-T
    /// E.164 bounds them.
    #[test]
    fn a_telephone_number_has_eight_to_fifteen_digits_after_its_plus() {
        assert!(!is_phone("+4930123"), "7 digits");
        assert!(is_phone("+49301234"), "8 digits");
        assert!(is_phone("+493012345678901"), "15 digits");
        assert!(!is_phone("+4930123456789012"), "16 digits");
        assert!(is_phone("+49 30 1234567"));
        assert!(is_phone("+1 212 555 0100"));
        for wrong in [
            "4930 1234567",
            "+49  30 1234567",
            "+49 30 1234567 ",
            "+ 49 30 1234567",
            "+49-30-1234567",
            "+049 30 1234567",
            "+49 (30) 1234567",
            "",
            "+",
        ] {
            assert!(!is_phone(wrong), "{wrong:?}");
        }
    }

    /// Verifies: REQ-DOCUMENT-7. Technique: partition. Oracle: specification.
    /// Two and three capitalised words; a word all capitals, a sentence's
    /// case, four words, a particle in small letters.
    #[test]
    fn a_duty_of_two_or_three_capitalised_words_reads_like_a_person_s_name() {
        for name in ["Anna Weber", "Maria Lopez Garcia", "J\u{f6}rg M\u{fc}ller"] {
            assert!(named_like_a_person(name), "{name}");
        }
        for duty in [
            "IT Service Desk",
            "Network operations on call",
            "IT service desk",
            "Facilities",
            "Jan de Vries",
            "Anna",
            "On Call Network Team",
            "A B",
        ] {
            assert!(!named_like_a_person(duty), "{duty}");
        }
    }

    /// Verifies: REQ-DOCUMENT-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_mailbox_of_two_or_three_words_of_letters_reads_like_a_name() {
        for mail in [
            "anna.weber@example.org",
            "maria.lopez.garcia@example.org",
            "J\u{f6}rg.M\u{fc}ller@example.org",
        ] {
            assert!(mailbox_named_like_a_person(mail), "{mail}");
        }
        for mail in [
            "it-desk@example.org",
            "noc@example.org",
            "a.weber@example.org",
            "on.call.24x7@example.org",
            "one.two.three.four@example.org",
        ] {
            assert!(!mailbox_named_like_a_person(mail), "{mail}");
        }
    }

    /// Verifies: REQ-DOCUMENT-7. Technique: partition. Oracle: specification.
    /// A duty named like a person, a mailbox named like one, and two that
    /// are duties; the catalogue's entry is raised at each value's line
    /// with the value its subject.
    #[test]
    fn a_contact_named_like_a_person_is_warned_of_at_its_duty_and_a_duty_is_not() {
        let read = project(
            "emergency_contacts:\n  - duty: Anna Weber\n    phone: +49 30 1234567\n  - duty: IT \
             Service Desk\n    mail: desk@example.org\n  - duty: Network operations on call\n    \
             phone: +49 30 7654321\n  - duty: Backup on call\n    mail: \
             anna.weber@example.org\n",
        )
        .expect("it reads");
        let warned = contacts_named_like_people(&read.emergency_contacts);
        assert_eq!(warned.len(), 2, "{warned:?}");
        let (field, location) = warned[1].at.as_ref().expect("at its line");
        assert_eq!(
            (field.as_str(), location.line, warned[1].subject.as_deref()),
            (
                "emergency_contacts.mail",
                10,
                Some("anna.weber@example.org")
            )
        );
        let warning = &warned[0];
        assert_eq!(warning.id(), "contact-named-like-a-person");
        assert_eq!(warning.subject.as_deref(), Some("Anna Weber"));
        let (field, location) = warning.at.as_ref().expect("at its line");
        assert_eq!(
            (field.as_str(), location.line),
            ("emergency_contacts.duty", 3)
        );
        assert!(warning.text.contains("Q-489"), "{}", warning.text);
    }

    /// Verifies: REQ-DOCUMENT-7. Technique: partition. Oracle: specification.
    /// A contact with neither way to reach it, each way wrong, a duty twice,
    /// and each written well, judged by the refusal's field and line.
    #[test]
    fn a_contact_without_a_phone_or_a_mail_is_refused_at_its_duty() {
        let (field, line, problem) = refused("emergency_contacts:\n  - duty: IT service desk\n");
        assert_eq!(
            (field.as_str(), line, problem.as_str()),
            (
                "emergency_contacts.duty",
                3,
                "an emergency contact with no way to reach it"
            )
        );
        let (field, line, _) =
            refused("emergency_contacts:\n  - duty: IT service desk\n    phone: 030 1234567\n");
        assert_eq!((field.as_str(), line), ("emergency_contacts.phone", 4));
        let (field, line, _) = refused(
            "emergency_contacts:\n  - duty: IT service desk\n    mail: Desk <desk@example.org>\n",
        );
        assert_eq!((field.as_str(), line), ("emergency_contacts.mail", 4));
        let (field, line, _) = refused(
            "emergency_contacts:\n  - duty: Desk\n    mail: a@example.org\n  - duty: Desk\n    \
             mail: b@example.org\n",
        );
        assert_eq!((field.as_str(), line), ("emergency_contacts.duty", 5));
        let read = project(
            "emergency_contacts:\n  - duty: IT service desk\n    phone: +49 30 1234567\n    mail: \
             desk@example.org\n  - duty: Facilities\n    mail: facilities@example.org\n",
        )
        .expect("it reads");
        assert_eq!(read.emergency_contacts.len(), 2);
    }

    /// Verifies: REQ-DOCUMENT-6. Technique: partition, boundary. Oracle: specification.
    /// One line, empty, white space of ECMA-262's alone, two lines, a tab,
    /// a direction override, the placeholder left in, 256 characters and
    /// 257, judged by the refusal's field and problem.
    #[test]
    fn an_organisation_and_a_title_are_one_line_of_text_and_never_the_placeholder() {
        let read = project("organisation: Example Studio\ntitle: The studio's network\n")
            .expect("it reads");
        assert_eq!(
            read.organisation.map(|written| written.value).as_deref(),
            Some("Example Studio")
        );
        for (written, problem) in [
            (
                "organisation: <organisation>\n",
                "the placeholder a refusal proposes, left in",
            ),
            ("organisation: \"  \"\n", "no text"),
            // U+FEFF is white space to ECMA-262, whose reading the release
            // document's model and its schema take, and neither White_Space
            // nor a control to Unicode: one predicate judges it.
            ("organisation: \"\\uFEFF\"\n", "no text"),
            ("title: \"\\u3000 \\u2029\"\n", "no text"),
            ("organisation: \"Example\\nStudio\"\n", "more than one line"),
            (
                "organisation: \"Example\\tStudio\"\n",
                "a tab or another control character",
            ),
            (
                "organisation: \"Example \\u202eoidutS\"\n",
                "a character that turns the direction of the text",
            ),
            (
                "title: <title>\n",
                "the placeholder a refusal proposes, left in",
            ),
        ] {
            let (_, line, said) = refused(written);
            assert_eq!((line, said.as_str()), (2, problem), "{written:?}");
        }
        let longest = "x".repeat(super::LONGEST_METADATA);
        assert!(project(&format!("title: {longest}\n")).is_ok());
        let (field, _, problem) = refused(&format!("title: {longest}x\n"));
        assert_eq!(
            (field.as_str(), problem.as_str()),
            ("title", "longer than a line of the release document")
        );
    }
}
