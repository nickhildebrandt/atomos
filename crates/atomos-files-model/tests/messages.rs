// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model says: every message listed once, every message a
//! function of the browsing modules returns listed, each as upstream wrote
//! it, and a text filled as a translation is.

use std::collections::BTreeSet;
use std::path::PathBuf;

use atomos_files_model::listing::Error as ListingError;
use atomos_files_model::location::Error as LocationError;
use atomos_files_model::messages::{self, Text, all};
use atomos_files_model::naming::{Subject, judge};
use atomos_files_model::{listing, search, trash};
use atomos_gettext::Message;

#[test]
fn the_listing_holds_every_message_once() {
    let listed = all();
    let unique: BTreeSet<Message> = listed.iter().copied().collect();
    assert_eq!(unique.len(), listed.len(), "a message is listed twice");
    let identifiers: BTreeSet<(Option<&str>, &str)> = listed
        .iter()
        .map(|message| (message.context, message.identifier))
        .collect();
    assert_eq!(
        identifiers.len(),
        listed.len(),
        "an identifier is listed twice"
    );
}

#[test]
fn every_message_a_name_is_judged_by_is_listed() {
    let listed = all();
    let taken_file = |_: &str| Some(Subject::File);
    let taken_folder = |_: &str| Some(Subject::Folder);
    let typed = ["a/b", ".", &"x".repeat(256), ".hidden", "name"];
    let mut said = BTreeSet::new();
    for subject in [Subject::File, Subject::Folder] {
        for taken in [
            &taken_file as &dyn Fn(&str) -> Option<Subject>,
            &taken_folder,
        ] {
            for text in typed {
                let verdict = judge(text, subject, taken);
                said.extend(verdict.error);
                said.extend(verdict.warning);
            }
        }
    }
    assert_eq!(
        said.len(),
        10,
        "each of the validator's ten messages is said"
    );
    for message in said {
        assert!(listed.contains(&message), "{message:?} is listed");
    }
}

#[test]
fn every_message_a_failure_says_is_listed() {
    let listed = all();
    let path = PathBuf::from("/x");
    let failures = [
        ListingError::NotFound { path: path.clone() }.text(),
        ListingError::NotAFolder { path: path.clone() }.text(),
        ListingError::PermissionDenied { path: path.clone() }.text(),
        ListingError::Io {
            path,
            source: std::io::Error::other("broken"),
        }
        .text(),
        LocationError::Scheme {
            scheme: "smb".to_owned(),
        }
        .text(),
        LocationError::Malformed { why: "x" }.text(),
    ];
    for text in failures.into_iter().flatten() {
        assert!(
            listed.contains(&text.message),
            "{:?} is listed",
            text.message
        );
    }
    assert!(listed.contains(&messages::TROUBLE));
    assert!(listed.contains(&messages::NOT_FOUND));
}

#[test]
fn messages_are_upstreams_byte_for_byte() {
    assert_eq!(
        messages::FILE_SLASH.identifier,
        "File names cannot contain \u{201c}/\u{201d}"
    );
    assert_eq!(
        messages::FOLDER_DOTS.identifier,
        "A folder cannot be called \u{201c}.\u{201d} or \u{201c}..\u{201d}"
    );
    assert_eq!(
        messages::NOT_A_FOLDER.identifier,
        "This location doesn\u{2019}t appear to be a folder."
    );
    // The validator's and the window slot's have neither context nor
    // plural; the copy's appendices have a context, the undo labels plurals.
    assert!(
        all()
            .iter()
            .take(18)
            .all(|message| message.context.is_none() && message.plural.is_none())
    );
    assert!(all().iter().any(|message| message.context == Some("Noun")));
    assert!(all().iter().any(|message| message.plural.is_some()));
    // Each message is listed once.
    let mut keys: Vec<(Option<&str>, &str)> = all()
        .iter()
        .map(|message| (message.context, message.identifier))
        .collect();
    let listed = keys.len();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), listed);
}

#[test]
fn a_text_fills_its_english_original() {
    let named = Text::with(messages::NOT_FOUND_NAMED, &["/srv/x"]);
    assert_eq!(
        named.to_string(),
        "Unable to find \u{201c}/srv/x\u{201d}. Please check the spelling and try again."
    );
    let plain = Text::of(messages::TROUBLE);
    assert_eq!(plain.arguments, Vec::<String>::new());
    assert_eq!(plain.to_string(), "Oops! Something went wrong.");
    // A person's text fills a placeholder and never becomes one.
    assert_eq!(
        Text::with(messages::UNHANDLED_ERROR, &["%s"]).to_string(),
        "Unhandled error message: %s"
    );
}

/// Verifies: R9.5. Technique: boundary. Oracle: specification.
///
/// A plural text takes the form its count chooses, the count its first
/// placeholder and the arguments the rest, as `ngettext` and the desktop's
/// filler make it without a catalogue; and every message new in the port
/// with a placeholder says to its translator what it stands for. Inputs:
/// the counts 1, 0 and 2; the messages new in the port with placeholders.
/// Judged by: English's two forms, and each note naming each placeholder.
#[test]
fn a_counted_text_takes_the_form_of_its_count() {
    let passed = |count: u64| Text::counted(search::PASSED_OVER, count, &["locked"]).to_string();
    assert_eq!(
        passed(1),
        "1 folder could not be searched: \u{201c}locked\u{201d}."
    );
    assert_eq!(
        passed(0),
        "0 folders could not be searched, among them \u{201c}locked\u{201d}."
    );
    assert_eq!(
        passed(2),
        "2 folders could not be searched, among them \u{201c}locked\u{201d}."
    );
    assert_eq!(Text::of(messages::TROUBLE).count, None);
    let placed = [
        search::RESULTS,
        search::FIRST_RESULTS,
        search::FOLDERS_HELD,
        search::STOPPED_SO_FAR,
        search::STOPPED_EMPTY,
        search::PASSED_OVER,
        listing::MORE_ENTRIES,
        trash::MORE_TRASHED,
    ];
    for message in placed {
        let note = messages::note(message).unwrap_or_else(|| panic!("{message:?} has a note"));
        for placeholder in ["%d", "%s"] {
            assert_eq!(
                note.contains(placeholder),
                message.identifier.contains(placeholder),
                "{message:?}: {note}"
            );
        }
    }
    assert_eq!(messages::note(search::NOT_ASKED), None);
}
