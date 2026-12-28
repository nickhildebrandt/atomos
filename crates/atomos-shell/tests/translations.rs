// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-shell.pot` made from the sources, every language's catalogue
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
//! 2. the engine's messages, [`atomos_shell_model::text::messages`], with
//!    their notes ([`atomos_shell_model::text::note`]): gnome-shell's
//!    calendar and gnome-desktop's clock formats;
//! 3. the program's own, [`atomos_shell::messages::ALL`], with their notes;
//! 4. the commands' labels its code sets, [`atomos_shell::messages::LABELS`]:
//!    the desktop's session acts, whose catalogues end them in no ellipsis
//!    in any language.
//!
//! The shell shows none of the kit's messages, and has no desktop entry or
//! metainfo: it is no app a person starts. Its settings schema names no
//! gettext domain, so its summary is no message of the shell's.
//!
//! An XML comment just before an element is a note of its message, as
//! `xgettext` takes it, and so is a `comments` attribute of an interface
//! definition's.
//!
//! Every catalogue is a language's translations taken over by context and
//! identifier, a fuzzy one left behind, from gnome-shell 48.7's catalogue
//! and, for the clock's formats, gnome-desktop 44.1's (Debian's
//! `gnome-shell.mo` and `gnome-desktop-3.0.mo`, read back with `msgunfmt`
//! as a developer's step); `untranslated.tsv` lists, one row each,
//! `context`, `identifier` and why, the messages neither has; and a
//! language is complete, and listed in `LINGUAS`, when it translates every
//! message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-shell --test translations` writes
//! the template, merges every catalogue with it -- a translation kept by its
//! context and identifier, a new message added untranslated, a message no
//! longer in the template dropped, the header kept -- writes each in the
//! canonical form `atomos_gettext` writes, and writes `LINGUAS`. The list of
//! untranslated messages is written by hand: it only shrinks.
//!
//! The checks, and the reading of every source, are the desktop's test
//! kit's, [`atomos_desktop_testkit::translations`]; this file names the
//! sources, in their order.

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_shell::messages;

#[test]
fn the_template_is_the_one_the_sources_make() {
    assert_eq!(catalogues().template_differences(), Vec::<String>::new());
}

#[test]
fn every_catalogue_holds_exactly_the_template_s_messages() {
    assert_eq!(catalogues().catalogue_differences(), Vec::<String>::new());
}

#[test]
fn every_catalogue_is_written_in_the_canonical_form() {
    assert_eq!(catalogues().uncanonical(), Vec::<String>::new());
}

#[test]
fn the_untranslated_list_names_template_messages_in_their_order() {
    assert_eq!(catalogues().misplaced_rows(), Vec::<String>::new());
}

#[test]
fn linguas_names_every_complete_language() {
    assert_eq!(catalogues().linguas_differences(), Vec::<String>::new());
}

#[test]
fn a_listed_language_leaves_nothing_unlisted_untranslated() {
    assert_eq!(catalogues().incomplete_languages(), Vec::<String>::new());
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
    let mut template = Template::new(messages::DOMAIN);
    template
        .interface_definitions(&data.join("ui"))?
        .messages(
            "the engine's messages",
            atomos_shell_model::text::messages(),
            |message| atomos_shell_model::text::note(&message),
        )?
        .messages("the program's messages", messages::ALL, |message| {
            messages::note(&message)
        })?
        .labels("the program's labels", messages::LABELS)?;
    Catalogues::load(&directory.join("po"), &template)
}
