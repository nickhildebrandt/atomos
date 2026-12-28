// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-files.pot` made from the sources, every language's catalogue
//! `po/<language>.po` holding exactly the template's messages, the messages
//! new in the port listed in `po/untranslated.tsv`, and `po/LINGUAS` naming
//! every language that translates all the others.
//!
//! The template is made, as `xgettext` would make it, from these sources in
//! this order, a message keeping the place of its first occurrence and the
//! notes of the first occurrence that has any:
//!
//! 1. the interface definitions `data/ui/*.ui`, in the order of their names,
//!    each element marked `translatable="yes"` in document order, with its
//!    `context` and its `comments`;
//! 2. the kit's messages, [`atomos_desktop_kit::translation::MESSAGES`], with
//!    their notes ([`atomos_desktop_kit::translation::note`]);
//! 3. the program's own, [`atomos_files::messages::all`], with their notes
//!    ([`atomos_files::messages::note`]);
//! 4. the model's, [`atomos_files_model::messages::all`] -- every message the
//!    engine can return, whatever modules it gains;
//! 5. the desktop entry's `Name`, `GenericName`, `Comment` and `Keywords`,
//!    its actions' names among them -- the keywords as one message, the list
//!    whole, as `xgettext` extracts it;
//! 6. the metainfo's name, summary, captions, keywords and the paragraphs and
//!    items of its descriptions, its whitespace collapsed as `xgettext`'s
//!    rules for AppStream collapse it, what is marked `translate="no"` left
//!    out;
//! 7. the settings schema's summaries and descriptions, collapsed alike.
//!
//! An XML comment just before an element is a note of its message, as
//! `xgettext` takes it, and so is a `comments` attribute of an interface
//! definition's; a comment just before a desktop entry's key is one of the
//! key's.
//!
//! Every catalogue is a language's translations taken over from GNOME
//! Files's by context and identifier, a fuzzy one left behind -- 52.alpha's,
//! and where it leaves a message untranslated the latest stable release's,
//! 51.2 (`ATTRIBUTION.md`); a message no upstream catalogue translates is
//! translated from another GNOME catalogue that has its context and
//! identifier, else by atomos, each with a translator's comment saying which
//! (R9.5); `untranslated.tsv` holds, one row each, `context`, `identifier`
//! and the release that translates it, a message new in the port only until
//! the next release; and a language is complete, and listed in `LINGUAS`,
//! when it translates every message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-files --test translations` writes
//! the template, merges every catalogue with it -- a translation kept by its
//! context and identifier, a new message added untranslated, a message no
//! longer in the template dropped, the header kept -- writes each in the
//! canonical form `atomos_gettext` writes, and writes `LINGUAS`. The list of
//! untranslated messages is written by hand, and holds a message only until
//! the next release (R9.5).
//!
//! The menus whose access keys are held are the interface definitions',
//! the selection's and the background's context menus with the "More
//! Actions" submenu the program adds in code
//! ([`atomos_files::messages::MORE_ACTIONS`]); the actions' own names in it
//! show every `_` as it is, and take no key (R9.5).
//!
//! The checks, and the reading of every source, are the desktop's test
//! kit's, [`atomos_desktop_testkit::translations`]; this file names the
//! sources, in their order.

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_files::application::PROGRAM;
use atomos_files::messages;

/// The catalogues hold to every check of the desktop's test kit
/// ([`Catalogues::findings`]): the template, each catalogue's messages and
/// form, the untranslated list, `LINGUAS`, the plural rules and the access
/// keys.
/// Verifies: R9.4, R9.5. Technique: property over every shipped catalogue of
/// the app. Oracle: the test kit's checks, each finding named.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv): the access keys two items of a menu share, a note for the translator"
)]
fn the_catalogues_keep_the_rulebook() {
    let catalogues = catalogues();
    for note in catalogues.access_key_notes() {
        eprintln!("note: {note}");
    }
    assert_eq!(catalogues.findings(), Vec::<String>::new());
}

#[test]
fn a_command_s_label_ends_in_no_ellipsis_in_any_language() {
    assert_eq!(catalogues().ellipsized_commands(), Vec::<String>::new());
}

/// The crate's `po/` directory, read against the template its sources make
/// once, before any test reads it -- and under blessing written then.
fn catalogues() -> &'static Catalogues {
    static CATALOGUES: OnceLock<Catalogues> = OnceLock::new();
    CATALOGUES.get_or_init(|| {
        read_against_the_sources().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

/// The template made from the sources in the order this file's
/// documentation names them, and the `po/` directory read against it.
fn read_against_the_sources() -> Result<Catalogues, Error> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let data = directory.join("data");
    let mut template = Template::new(PROGRAM.domain);
    template
        .interface_definitions(&data.join("ui"))?
        .program(&PROGRAM)?
        .messages("the program's messages", messages::all(), messages::note)?
        .labels("the program's labels", messages::LABELS)?
        .messages(
            "the model's messages",
            atomos_files_model::messages::all(),
            |_| None,
        )?
        .labels(
            "the shortcuts' names",
            PROGRAM.keys.iter().map(|row| row.title),
        )?
        .items(
            "the file actions' submenu",
            "selection_menu",
            [messages::MORE_ACTIONS],
        )?
        .items(
            "the file actions' submenu",
            "background_menu",
            [messages::MORE_ACTIONS],
        )?
        .descriptions(&data, PROGRAM.identifier.word())?;
    Catalogues::load(&directory.join("po"), &template)
}
