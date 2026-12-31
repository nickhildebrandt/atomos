// SPDX-License-Identifier: Apache-2.0

//! A domain's catalogues laid as a machine lays them, under
//! `<directory>/<language>/LC_MESSAGES/<domain>.mo`, and looked up in Rust
//! for a session's list of languages ([`translation::Domain`]), as GNU
//! gettext's `dcigettext.c` looks a message up: the most particular
//! catalogue of the first language first, then its successors, then the
//! next language's, the original last; an untranslated locale ends the
//! list.

#[path = "common/built.rs"]
mod built;

use std::path::Path;

use atomos_gettext::translation::{Domain, Error};
use atomos_gettext::{Catalogue, Message, mo};

use crate::built::{catalogue, entry, locales};

const UTF_8: &str = "Content-Type: text/plain; charset=UTF-8\n";

fn german() -> Catalogue {
    catalogue(
        &format!("{UTF_8}Plural-Forms: nplurals=2; plural=(n != 1);\n"),
        vec![
            entry(None, "File", None, &["Datei"]),
            entry(Some("verb"), "Open", None, &["\u{d6}ffnen"]),
            entry(
                None,
                "%d file",
                Some("%d files"),
                &["%d Datei", "%d Dateien"],
            ),
        ],
    )
}

fn written(directory: &Path, language: &str, domain: &str, bytes: &[u8]) {
    let place = directory.join(language).join("LC_MESSAGES");
    std::fs::create_dir_all(&place)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(place.join(format!("{domain}.mo")), bytes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: R9.1. Technique: scenario -- a domain's catalogues laid in
/// two languages' directories, the more particular holding one message
/// alone, and lists of languages. Oracle: GNU gettext's lookup
/// (`dcigettext.c`, `l10nflist.c`): the most particular catalogue first,
/// then its successors, then the next language, the original last; an
/// untranslated locale ends the list.
#[test]
fn a_message_is_answered_by_the_first_catalogue_of_the_languages_that_holds_it() {
    let directory = tempfile::Builder::new()
        .prefix("domain-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let place = directory.path();
    written(place, "de", "files", &german().mo());
    let austrian = catalogue(UTF_8, vec![entry(None, "File", None, &["Akt"])]);
    written(place, "de_AT", "files", &austrian.mo());
    let french = catalogue(UTF_8, vec![entry(None, "Folder", None, &["Dossier"])]);
    written(place, "fr", "files", &french.mo());
    let file = Message::new("File");
    let files = Message::counted("%d file", "%d files");
    let (domain, passed) = Domain::open("files", place, &locales(&["de_AT.UTF-8", "fr"]));
    assert!(passed.is_empty(), "{passed:?}");
    assert_eq!(domain.message(&file), "Akt");
    assert_eq!(
        domain.message(&Message::in_context("verb", "Open")),
        "\u{d6}ffnen"
    );
    assert_eq!(domain.message(&Message::new("Folder")), "Dossier");
    assert_eq!(domain.message(&Message::new("Edit")), "Edit");
    // The plural rule is the catalogue's that holds the message: de's.
    assert_eq!(domain.counted(&files, 1), "%d Datei");
    assert_eq!(domain.counted(&files, 2), "%d Dateien");
    // A language past an untranslated locale is never asked.
    let (stopped, passed) = Domain::open("files", place, &locales(&["C.UTF-8", "de"]));
    assert!(passed.is_empty(), "{passed:?}");
    assert_eq!(stopped.message(&file), "File");
    assert_eq!(stopped.counted(&files, 2), "%d files");
    assert_eq!(stopped.counted(&files, 1), "%d file");
    // A language listed twice is looked up as listed once.
    let (twice, passed) = Domain::open("files", place, &locales(&["de", "de_DE", "de"]));
    assert!(passed.is_empty(), "{passed:?}");
    assert_eq!(twice.message(&file), "Datei");
    // A catalogue that is there and refused is passed over, and said.
    written(place, "fr", "broken", b"no catalogue");
    written(place, "de", "broken", &german().mo());
    let (broken, passed) = Domain::open("broken", place, &locales(&["fr", "de"]));
    assert_eq!(broken.message(&file), "Datei");
    let refused = place.join("fr").join("LC_MESSAGES").join("broken.mo");
    assert!(
        matches!(
            passed.as_slice(),
            [Error::Refused { path, source: mo::Error::Magic { .. } }] if *path == refused
        ),
        "{passed:?}"
    );
    // A directory in a catalogue's place: off the verified layer it is
    // read, which fails, and said.
    std::fs::create_dir_all(place.join("it").join("LC_MESSAGES").join("files.mo"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (_, passed) = Domain::open("files", place, &locales(&["it"]));
    assert!(
        matches!(passed.as_slice(), [Error::Unread { .. }]),
        "{passed:?}"
    );
}
