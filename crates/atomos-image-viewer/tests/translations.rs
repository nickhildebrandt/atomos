// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer's translations (the rulebook, R9.4 and R9.5): the
//! template `po/atomos-image-viewer.pot` made from the sources, every
//! language's catalogue `po/<language>.po` holding exactly the template's
//! messages, the messages new in the port listed in `po/untranslated.tsv`,
//! and `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made, as `xgettext` would make it, from these sources in
//! this order, a message keeping the place of its first occurrence and the
//! notes of the first occurrence that has any:
//!
//! 1. the interface definitions `data/ui/*.ui`, in the order of their names,
//!    each element marked `translatable="yes"` in document order, with its
//!    `context` and its `comments`;
//! 2. the kit's messages, [`atomos_desktop_kit::translation::MESSAGES`],
//!    with the notes [`atomos_desktop_kit::translation::note`] gives them;
//! 3. the program's own, [`atomos_image_viewer::messages::all`] -- the
//!    model says nothing a person reads;
//! 4. the desktop entry's `Name`, `Comment` and `Keywords` -- the keywords
//!    as one message, the list whole, as `xgettext` extracts it;
//! 5. the metainfo's name, summary and the paragraphs and items of its
//!    description, its whitespace collapsed as `xgettext`'s rules for
//!    AppStream collapse it, what is marked `translate="no"` left out;
//! 6. the settings schema's summaries and descriptions, collapsed alike.
//!
//! Every catalogue is a language's translations taken over from Loupe
//! 48.1's by context and identifier; `untranslated.tsv` lists, one row
//! each, `context`, `identifier` and why, the messages Loupe's template
//! does not have; and a language is complete, and listed in `LINGUAS`, when
//! it translates every message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-image-viewer --test translations`
//! writes the template, merges every catalogue with it -- a translation kept
//! by its context and identifier, a new message added untranslated, a
//! message no longer in the template dropped, the header kept -- writes each
//! in the canonical form `atomos_gettext` writes, and writes `LINGUAS`. The
//! list of untranslated messages is written by hand: it grows only by
//! messages new in the port, the app's own or the kit's (R9.5).
//!
//! The checks, and the reading of every source, are the desktop's test
//! kit's, [`atomos_desktop_testkit::translations`]; this file names the
//! sources, in their order.

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_image_viewer::application::PROGRAM;
use atomos_image_viewer::messages;
use atomos_testkit::golden::Mode;

/// Verifies: R9.4. Technique: exhaustive. Oracle: approved (the committed
/// `po/atomos-image-viewer.pot`).
#[test]
fn the_template_is_the_one_the_sources_make() {
    assert_eq!(catalogues().template_differences(), Vec::<String>::new());
}

/// Verifies: M22.27, R9.4. Technique: exhaustive. Oracle: specification
/// (the template's messages, by context and identifier).
#[test]
fn every_catalogue_holds_exactly_the_template_s_messages() {
    assert_eq!(catalogues().catalogue_differences(), Vec::<String>::new());
}

/// Verifies: R9.4. Technique: exhaustive. Oracle: reference (the
/// canonical form `atomos_gettext` writes).
#[test]
fn every_catalogue_is_written_in_the_canonical_form() {
    assert_eq!(catalogues().uncanonical(), Vec::<String>::new());
}

/// Verifies: R9.5. Technique: exhaustive. Oracle: specification (the
/// template's messages in their order).
#[test]
fn the_untranslated_list_names_template_messages_in_their_order() {
    assert_eq!(catalogues().misplaced_rows(), Vec::<String>::new());
}

/// Verifies: R9.5. Technique: exhaustive. Oracle: specification (the
/// languages that translate every message `po/untranslated.tsv` does not
/// name).
#[test]
fn linguas_names_every_complete_language() {
    assert_eq!(catalogues().linguas_differences(), Vec::<String>::new());
}

/// Verifies: M22.27, R9.5. Technique: exhaustive. Oracle: specification
/// (`po/untranslated.tsv`).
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
    let mut template = Template::new(PROGRAM.domain);
    template
        .interface_definitions(&data.join("ui"))?
        .kit_messages()?
        .messages("the program's messages", messages::all(), messages::note)?
        .labels("the program's labels", messages::LABELS)?
        .labels(
            "the shortcuts' names",
            PROGRAM.keys.iter().map(|row| row.title),
        )?
        .descriptions(&data, PROGRAM.identifier)?;
    Catalogues::load(&directory.join("po"), &template, Mode::asked())
}
