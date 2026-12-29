// SPDX-License-Identifier: Apache-2.0

//! Which message of the catalogue an entry of the journal is an instance
//! of, as a reader finds it: the one function every reader of an entry's
//! identity goes through (decision 0256 as amended 2026-12-27, the
//! coordinator's ruling on the kept stream).
//!
//! An entry reaches journald in one of two forms. Said by journald's native
//! protocol, it carries its message's identifier in its `MESSAGE_ID` field.
//! Said on a stream -- a unit whose processes end by themselves withholds
//! `JOURNAL_STREAM` ([`crate::STREAM`]), and its program writes text on its
//! standard error -- it carries no field but its priority, and names its
//! message at the head of its text instead, `[keyring-periods] ...`
//! ([`Entry::text`](crate::entry::Entry::text)). Both are the same entry.
//! The text form counts only from a program of atomos's own, by the
//! identifier journald gives the line (`SYSLOG_IDENTIFIER`), and only for a
//! message that program says, or one every program or a library says: a
//! foreign program's bracketed text is its own words, never an identity.

use crate::message;

/// An entry as a reader has it from the journal: the fields that tell its
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read<'a> {
    /// Its `MESSAGE_ID` field, where it has one.
    pub id: Option<&'a str>,
    /// Its `SYSLOG_IDENTIFIER` field: the program that said it, where
    /// journald knows it.
    pub identifier: Option<&'a str>,
    /// Its `MESSAGE` field: its text.
    pub text: &'a str,
}

/// An entry's message, and its text without the name a stream's entry
/// carries at its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identified<'a> {
    /// The message of the catalogue it is an instance of.
    pub message: &'static atomos_catalogue::Entry,
    /// What it says beside its identity.
    pub text: &'a str,
}

/// The message `entry` is an instance of, and its own text: by its
/// `MESSAGE_ID` where it has one -- an identifier the catalogue does not
/// hold is no identity of atomos's --, else by the name at the head of its
/// text where a program of atomos's said it: its own message, or one
/// every program, every app or a library says. None for an entry of no
/// message, and for one of a program not atomos's.
#[must_use]
pub fn identity<'a>(entry: &Read<'a>) -> Option<Identified<'a>> {
    if let Some(id) = entry.id {
        return message::all()
            .find(|(_, message)| message.message_id.is_some_and(|known| known.is(id)))
            .map(|(_, message)| Identified {
                message,
                text: entry.text,
            });
    }
    let identifier = entry.identifier?;
    atomos_programs::program(identifier)?;
    let rest = entry.text.strip_prefix('[')?;
    let (name, text) = rest.split_once("] ")?;
    message::all()
        .find(|(program, message)| message.id == name && own_name(program.name, identifier))
        .map(|(_, message)| Identified { message, text })
}

/// Whether `entry` is an instance of `message`, as [`identity`] finds it.
#[must_use]
pub fn is(entry: &Read<'_>, message: &atomos_catalogue::Entry) -> bool {
    identity(entry).is_some_and(|found| found.message.id == message.id)
}

/// Whether a message of the catalogue's program `program` may be said by
/// the program `identifier`: its own, or one that every program, every app
/// or a library says -- a name of the catalogue that is no program of
/// atomos's.
fn own_name(program: &str, identifier: &str) -> bool {
    program == identifier || atomos_programs::program(program).is_none()
}

#[cfg(test)]
mod tests {
    use super::{Identified, Read, identity, is};
    use crate::message::journal::ENTRIES_LEFT_OUT;
    use crate::message::keyring::{KEYRING_PERIODS, KEYRING_STOPPED};

    /// Requirement: an entry's message found by its `MESSAGE_ID`, or by
    /// the name at the head of a text a program of atomos's wrote on its
    /// stream, one function for both; a foreign program's bracketed text
    /// and a name not of its program's never count. Technique: partition
    /// of the form (field, text) by the sayer (its own program, another of
    /// atomos's, a foreign one, none) and the name (its own, shared,
    /// unknown, none). Oracle: the catalogue.
    #[test]
    fn an_entry_s_message_is_found_by_its_field_or_by_its_own_program_s_text() {
        let id = crate::message::id(&KEYRING_PERIODS);
        let by_field = Read {
            id: Some(&id),
            identifier: None,
            text: "the keyring keeps the periods an image ships",
        };
        assert_eq!(
            identity(&by_field),
            Some(Identified {
                message: &KEYRING_PERIODS,
                text: "the keyring keeps the periods an image ships",
            })
        );
        // Upper case is the same identifier.
        let upper = crate::message::id(&KEYRING_PERIODS).to_ascii_uppercase();
        assert!(is(
            &Read {
                id: Some(&upper),
                ..by_field
            },
            &KEYRING_PERIODS
        ));
        let by_text = Read {
            id: None,
            identifier: Some("atomos-keyring"),
            text: "[keyring-periods] the keyring keeps the periods an image ships",
        };
        assert_eq!(identity(&by_text), identity(&by_field));
        assert!(is(&by_text, &KEYRING_PERIODS));
        assert!(!is(&by_text, &KEYRING_STOPPED));
        // A message every program says, said by one of atomos's.
        assert!(is(
            &Read {
                id: None,
                identifier: Some("atomos-keyring"),
                text: "[entries-left-out] 3 left out",
            },
            &ENTRIES_LEFT_OUT
        ));
    }

    /// Requirement: the refusals -- a foreign program's bracketed text, a
    /// program of atomos's naming another's message, a name the catalogue
    /// does not hold, a text with no name, an identifier the catalogue does
    /// not hold, and a text of no known sayer -- are no identity.
    /// Technique: one case per refusal. Oracle: the catalogue.
    #[test]
    fn a_foreign_or_unknown_name_is_no_identity() {
        for (identifier, text) in [
            (Some("sshd-session"), "[keyring-periods] the keyring keeps"),
            (Some("atomos-time"), "[keyring-periods] the keyring keeps"),
            (Some("atomos-keyring"), "[no-such-message] a text"),
            (Some("atomos-keyring"), "the keyring keeps, said plainly"),
            (Some("atomos-keyring"), "[keyring-periods]no space"),
            (None, "[keyring-periods] the keyring keeps"),
        ] {
            let entry = Read {
                id: None,
                identifier,
                text,
            };
            assert_eq!(identity(&entry), None, "{entry:?}");
        }
        let unknown = Read {
            id: Some("0123456789abcdef0123456789abcdef"),
            identifier: Some("atomos-keyring"),
            text: "[keyring-periods] a text",
        };
        assert_eq!(identity(&unknown), None);
    }
}
