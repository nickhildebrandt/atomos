// SPDX-License-Identifier: GPL-3.0-or-later

//! The greeter's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-greeter.pot` made from the sources, every language's
//! catalogue `po/<language>.po` holding exactly the template's messages,
//! the messages new in the port listed in `po/untranslated.tsv`, and
//! `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made from the model's messages,
//! [`atomos_greeter_model::text::messages`], in their order, each with the
//! note [`atomos_greeter_model::text::note`] gives it: the window's
//! interface definitions hold no translatable string, and the program has
//! no desktop entry, metainfo or settings of its own -- it is the login
//! screen, not an app.
//!
//! Every catalogue is a language's translations taken over by context and
//! identifier, a fuzzy one left behind, from gnome-shell 48.7's catalogue
//! and, for the clock's format, gnome-desktop 44.1's (Debian's
//! `gnome-shell.mo` and `gnome-desktop-3.0.mo`, read back with `msgunfmt` as
//! a developer's step), as the shell's are; a message no upstream catalogue
//! translates is translated from another GNOME catalogue that has its
//! context and identifier, else by atomos, each with a translator's comment
//! saying which (R9.5); `untranslated.tsv` holds, one row each, `context`,
//! `identifier` and the release that translates it, a message new in the
//! port only until the next release; and a language is complete, and listed
//! in `LINGUAS`, when it translates every message the list does not name.
//! The greeter's labels, [`atomos_greeter::messages::LABELS`], end in no
//! ellipsis in any language, as every command's label (the desktop's
//! rulebook, R23.6): gnome-shell's "Power Off…" and "Restart…" are taken
//! over without it.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-greeter --test translations` writes
//! the template, merges every catalogue with it -- a translation kept by its
//! context and identifier, a new message added untranslated, a message no
//! longer in the template dropped, the header kept -- writes each in the
//! canonical form `atomos_gettext` writes, and writes `LINGUAS`. The list of
//! untranslated messages is written by hand, and holds a message only until
//! the next release (R9.5).
//!
//! The checks, and the reading of every source, are the desktop's test
//! kit's, [`atomos_desktop_testkit::translations`]; this file names the
//! sources.

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_greeter::messages::DOMAIN;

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

/// The template made from the model's messages, and the `po/` directory
/// read against it.
fn read_against_the_sources() -> Result<Catalogues, Error> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut template = Template::new(DOMAIN);
    template
        .messages(
            "the model's messages",
            atomos_greeter_model::text::messages(),
            atomos_greeter_model::text::note,
        )?
        .labels("the greeter's labels", atomos_greeter::messages::LABELS)?;
    Catalogues::load(&directory.join("po"), &template)
}
