// SPDX-License-Identifier: Apache-2.0

//! The run-time lookup in Rust ([`translation::Domain`]) held to the C
//! library's, the one it replaces (decision 0393): every catalogue of the
//! programs `PROGRAMS` names -- each program of the tree that ships one, a
//! row each, and a program that gains a `po/` must gain its row -- each
//! message of it looked up by both, and every plural message for counts
//! across its rule's cases -- and the walk of a session's
//! languages, the untranslated locales and a header that names its rule
//! twice (norms-r14's points 1 to 3, measured against glibc 2.41).
//!
//! The oracle is glibc's `gettext(3)`, `pgettext` and `ngettext(3)`, asked
//! by GNU gettext's programs `gettext` and `ngettext` -- Debian's
//! gettext-base and libc6, pinned in `ci/oracles/packages.lock` and laid
//! over the machine's own in a namespace of the test's own (decision 0077,
//! norms-r14). Each catalogue is laid out as a machine lays one, as
//! `<directory>/<locale>/LC_MESSAGES/<domain>.mo`, written by the pinned
//! `msgfmt` from its PO file -- the file both lookups read is GNU
//! gettext's own -- and the program runs in a messages locale of that
//! name, the pinned C library's `C.UTF-8` in all but its name, found where
//! `LOCPATH` says, as the desktop's test harness runs its apps (the
//! desktop's rulebook, R9.6).

#[path = "common/built.rs"]
mod built;

use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_gettext::translation::Domain;
use atomos_gettext::{Catalogue, Message};

use crate::built::{catalogue, entry, locales};

/// The messages category of the C library's own `C.UTF-8` locale, where
/// Debian's `libc-bin` installs it: the pinned package's.
const MESSAGES: &str = "/usr/lib/locale/C.utf8/LC_MESSAGES/SYS_LC_MESSAGES";

/// The domain every catalogue is laid out as.
const DOMAIN: &str = "oracle";

/// The counts every plural message is asked for: each small count, where
/// the rules' cases lie, and their next decades and centuries.
const COUNTS: [u64; 21] = [
    0, 1, 2, 3, 4, 5, 6, 10, 11, 12, 14, 20, 21, 22, 25, 101, 102, 103, 111, 1001, 1_000_000,
];

/// A word quoted for the shell, whole.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// A directory of the test's own.
fn directory(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A place laid out for the oracle: the catalogues under `catalogues`, and
/// the messages locales under `locales`.
struct Place {
    root: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        Self {
            root: directory("libc-"),
        }
    }

    fn catalogues(&self) -> PathBuf {
        self.root.path().join("catalogues")
    }

    fn locales(&self) -> PathBuf {
        self.root.path().join("locales")
    }

    /// The PO file `po` laid out as the domain's catalogue of the directory
    /// `name`, written by the pinned `msgfmt`, with a messages locale of
    /// that name.
    fn laid(&self, name: &str, domain: &str, po: &[u8]) {
        let place = self.catalogues().join(name).join("LC_MESSAGES");
        std::fs::create_dir_all(&place)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let source = place.join(format!("{domain}.po"));
        std::fs::write(&source, po)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let output = atomos_testkit::run::pinned("msgfmt")
            .arg("-o")
            .arg(place.join(format!("{domain}.mo")))
            .arg(&source)
            .output()
            .unwrap_or_else(|error| panic!("msgfmt: {}", atomos_error::said(&error)));
        assert!(
            output.status.success(),
            "msgfmt refused {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        self.locale(name);
    }

    /// A messages locale of the name `name`: `C.UTF-8`'s.
    fn locale(&self, name: &str) {
        let place = self.locales().join(name).join("LC_MESSAGES");
        std::fs::create_dir_all(&place)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::copy(
            atomos_testkit::oracle::path(MESSAGES),
            place.join("SYS_LC_MESSAGES"),
        )
        .unwrap_or_else(|error| panic!("{MESSAGES}: {}", atomos_error::said(&error)));
    }

    /// What `script` writes to its standard output, run by the pinned
    /// shell -- whose `gettext` and `ngettext` are the pinned ones -- with
    /// the messages locale `messages` and `LANGUAGE` set to `language`
    /// where one is given, the domain `domain` laid out here.
    fn said(&self, script: &str, messages: &str, language: Option<&str>, domain: &str) -> String {
        let mut command = atomos_testkit::run::pinned("dash");
        command
            .args(["-c", script])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .env("LC_MESSAGES", messages)
            .env("LOCPATH", self.locales())
            .env("TEXTDOMAINDIR", self.catalogues())
            .env("TEXTDOMAIN", domain);
        if let Some(language) = language {
            command.env("LANGUAGE", language);
        }
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("dash: {}", atomos_error::said(&error)));
        assert!(
            output.status.success(),
            "the script failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }
}

/// The command that asks `message` of the C library, its translation
/// followed by `NUL`: `gettext`, with its context where it has one, and
/// `ngettext` for each count of a plural message.
fn asked(script: &mut String, message: &Message, counts: &[u64]) {
    let context = message.context.map_or_else(String::new, |context| {
        format!(" --context={}", quoted(context))
    });
    match message.plural {
        None => {
            let _ = writeln!(
                script,
                "gettext{context} -- {}; printf '\\0'",
                quoted(message.identifier)
            );
        }
        Some(plural) => {
            for count in counts {
                let _ = writeln!(
                    script,
                    "ngettext{context} -- {} {} {count}; printf '\\0'",
                    quoted(message.identifier),
                    quoted(plural)
                );
            }
        }
    }
}

/// What `domain` answers for `message`, as [`asked`] asks it.
fn answered(domain: &Domain, message: &Message, counts: &[u64]) -> Vec<String> {
    match message.plural {
        None => vec![domain.message(message).to_owned()],
        Some(_) => counts
            .iter()
            .map(|count| domain.counted(message, *count).to_owned())
            .collect(),
    }
}

/// Each message of `catalogue` but its header, as a [`Message`] whose
/// texts live as long as the test.
fn messages(catalogue: &Catalogue) -> Vec<Message> {
    let kept = |text: &str| -> &'static str { Box::leak(text.to_owned().into_boxed_str()) };
    catalogue
        .entries
        .iter()
        .filter(|entry| !entry.identifier.is_empty())
        .map(|entry| Message {
            context: entry.context.as_deref().map(kept),
            identifier: kept(&entry.identifier),
            plural: entry.plural.as_deref().map(kept),
        })
        .collect()
}

/// Every message of `asked` looked up by the C library, with the messages
/// locale `messages` and `LANGUAGE` as `language` names it, and by
/// `domain`: the messages whose answers differ, each with both.
fn differing(
    place: &Place,
    (messages, language): (&str, Option<&str>),
    domain: &Domain,
    asked_of: &[Message],
) -> Vec<String> {
    let mut script = String::new();
    for message in asked_of {
        asked(&mut script, message, &COUNTS);
    }
    let theirs = place.said(&script, messages, language, DOMAIN);
    let mut theirs = theirs.split('\0');
    let mut found = Vec::new();
    for message in asked_of {
        for ours in answered(domain, message, &COUNTS) {
            let libc = theirs.next().unwrap_or_default();
            if libc != ours {
                found.push(format!(
                    "{message:?}: the C library {libc:?}, Rust {ours:?}"
                ));
            }
        }
    }
    found
}

/// The `po/` directory of each program of the tree that ships catalogues,
/// each named, so that a change to one asks this test again (roadmap
/// M0.27): a program that gains a `po/` gains its row here.
const PROGRAMS: [&str; 15] = [
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-archive-manager/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-calculator/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-camera/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-clocks/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-console/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-document-scanner/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-files/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-greeter/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-polkit-agent/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-shell/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-sound-recorder/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-system-monitor/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-system-settings/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-text-editor/po"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../atomos-weather/po"),
];

/// The PO files of the programs [`PROGRAMS`] names: each one's `*.po`.
fn tree_s_catalogues() -> Vec<PathBuf> {
    let mut found = Vec::new();
    for po in PROGRAMS {
        let mut files: Vec<PathBuf> = std::fs::read_dir(po)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .map(|file| {
                file.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    .path()
            })
            .filter(|file| file.extension().is_some_and(|extension| extension == "po"))
            .collect();
        files.sort();
        found.extend(files);
    }
    found
}

/// Verifies: R9.1. Technique: differential -- every catalogue of the
/// programs [`PROGRAMS`] names (on 2026-12-31 all 15 of the tree that ship
/// one; a program that gains a `po/` is compared only once it gains its
/// row there), every message of it, and every plural message for the
/// counts across its rule's cases. Oracle: glibc's `gettext(3)`,
/// `pgettext` and `ngettext(3)` (GNU gettext's programs, Debian's, pinned),
/// over the file the pinned `msgfmt` writes of each.
#[test]
#[ignore = "an oracle: needs Debian's gettext, ngettext and msgfmt, pinned, and the mechanism stage runs it"]
fn every_catalogue_of_the_tree_is_looked_up_as_the_c_library_looks_it_up() {
    let files = tree_s_catalogues();
    assert!(
        files.len() > 100,
        "{} catalogues of the named programs",
        files.len()
    );
    let mut found = Vec::new();
    for file in &files {
        let bytes =
            std::fs::read(file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let catalogue = atomos_gettext::read(&bytes)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let language = file
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_else(|| panic!("{} has a name", file.display()));
        let place = Place::new();
        place.laid(language, DOMAIN, &bytes);
        let (domain, passed) = Domain::open(DOMAIN, &place.catalogues(), &locales(&[language]));
        assert!(passed.is_empty(), "{}: {passed:?}", file.display());
        found.extend(
            differing(&place, (language, None), &domain, &messages(&catalogue))
                .into_iter()
                .map(|differs| format!("{}: {differs}", file.display())),
        );
    }
    assert_eq!(found, Vec::<String>::new());
}

const UTF_8: &str = "Content-Type: text/plain; charset=UTF-8\n";

/// Verifies: R9.1. Technique: decision table -- a list of languages, a
/// regional locale and its language's catalogue, an untranslated locale
/// with a list and with a catalogue under its own name, and a header that
/// names its rule before its field. Oracle: glibc 2.41's `gettext(3)` and
/// `ngettext(3)` (norms-r14, locale-summary 4, 5 and 8; run1, run2 e1).
#[test]
#[ignore = "an oracle: needs Debian's gettext, ngettext and msgfmt, pinned, and the mechanism stage runs it"]
fn the_languages_and_the_locales_are_walked_as_the_c_library_walks_them() {
    let place = Place::new();
    let german = catalogue(
        &format!("{UTF_8}Plural-Forms: nplurals=2; plural=(n != 1);\n"),
        vec![
            entry(None, "File", None, &["Datei"]),
            entry(None, "Folder", None, &["Ordner"]),
            entry(None, "Edit", None, &["Bearbeiten"]),
            entry(
                None,
                "%d file",
                Some("%d files"),
                &["%d Datei", "%d Dateien"],
            ),
            // A later form left empty, and a plural message with fewer
            // forms than its rule: msgfmt writes both, and the C library
            // skips to a form as its length says.
            entry(None, "%d window", Some("%d windows"), &["%d Fenster", ""]),
            entry(None, "%d tab", Some("%d tabs"), &["%d Reiter"]),
        ],
    );
    let austrian = catalogue(UTF_8, vec![entry(None, "File", None, &["Akt"])]);
    let french = catalogue(
        &format!("{UTF_8}Plural-Forms: nplurals=2; plural=(n > 1);\n"),
        vec![
            entry(None, "Folder", None, &["Dossier"]),
            entry(
                None,
                "%d file",
                Some("%d files"),
                &["%d fichier", "%d fichiers"],
            ),
        ],
    );
    // A note before the field: the C library reads the note's rule, one
    // form (norms-r14 run2 e1); the build refuses such a header.
    let noted = catalogue(
        &format!(
            "{UTF_8}X-Note: nplurals=1; plural=0;\nPlural-Forms: nplurals=2; plural=(n != 1);\n"
        ),
        vec![entry(
            None,
            "%d file",
            Some("%d files"),
            &["%d Ding", "%d Dinge"],
        )],
    );
    place.laid("de", DOMAIN, &german.po());
    place.laid("de_AT", DOMAIN, &austrian.po());
    place.laid("fr", DOMAIN, &french.po());
    place.laid("C.UTF-8", DOMAIN, &german.po());
    place.laid("nl", "noted", &noted.po());
    for name in ["de_AT.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8"] {
        place.locale(name);
    }
    let asked_of = [
        Message::new("File"),
        Message::new("Folder"),
        Message::new("Edit"),
        Message::new("Absent"),
        Message::counted("%d file", "%d files"),
        Message::counted("%d window", "%d windows"),
        Message::counted("%d tab", "%d tabs"),
    ];
    // Each row: the messages locale, LANGUAGE, and the list the session's
    // resolver hands the domain for them.
    let rows: [(&str, Option<&str>, &[&str]); 7] = [
        ("de_AT.UTF-8", None, &["de_AT.UTF-8"]),
        ("de_DE.UTF-8", Some("fr:de_DE"), &["fr", "de_DE"]),
        ("fr_FR.UTF-8", Some("de_AT:fr"), &["de_AT", "fr"]),
        ("de_DE.UTF-8", Some("fr:C:de"), &["fr", "C", "de"]),
        // LANGUAGE is not read where the messages locale is untranslated,
        // and nothing is translated there, the catalogue under its own name
        // not either.
        ("C.UTF-8", Some("de"), &["C.UTF-8"]),
        ("C.UTF-8", None, &["C.UTF-8"]),
        ("C", Some("fr"), &["C"]),
    ];
    let mut found = Vec::new();
    for (messages, language, list) in rows {
        let (domain, passed) = Domain::open(DOMAIN, &place.catalogues(), &locales(list));
        assert!(passed.is_empty(), "{passed:?}");
        found.extend(
            differing(&place, (messages, language), &domain, &asked_of)
                .into_iter()
                .map(|differs| format!("{messages} {language:?}: {differs}")),
        );
    }
    let mut script = String::new();
    let counted = Message::counted("%d file", "%d files");
    asked(&mut script, &counted, &COUNTS);
    let theirs = place.said(&script, "nl", None, "noted");
    let (domain, _) = Domain::open("noted", &place.catalogues(), &locales(&["nl"]));
    let ours: Vec<String> = answered(&domain, &counted, &COUNTS)
        .into_iter()
        .map(|answer| format!("{answer}\0"))
        .collect();
    assert_eq!(theirs, ours.concat(), "the header's note");
    assert!(
        theirs
            .split('\0')
            .all(|answer| answer.is_empty() || answer == "%d Ding")
    );
    assert_eq!(found, Vec::<String>::new());
}
