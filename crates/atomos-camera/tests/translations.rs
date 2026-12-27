// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-camera.pot` made from the sources, every language's
//! catalogue `po/<language>.po` holding exactly the template's messages, the
//! messages new in the port listed in `po/untranslated.tsv`, and
//! `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made, as `xgettext` would make it, from these sources in
//! this order, a message keeping the place of its first occurrence and the
//! notes of the first occurrence that has any:
//!
//! 1. the interface definitions `data/ui/*.ui`, in the order of their names,
//!    each element marked `translatable="yes"` in document order, with its
//!    `context` and its `comments`;
//! 2. the model's messages, [`atomos_camera_model::text::messages`], then
//!    the catalogue of encodings' sentences, labels and facts,
//!    [`atomos_encoding::explanation::messages`], with their notes;
//! 3. the kit's, [`atomos_desktop_kit::translation::MESSAGES`], with the
//!    notes [`atomos_desktop_kit::translation::note`] gives them;
//! 4. the program's own, [`atomos_camera::messages::all`];
//! 5. the desktop entry's `Name`, `Comment` and `Keywords` -- the keywords as
//!    one message, the list whole, as `xgettext` extracts it;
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
//! Camera's (its main branch at 6a81ba8) by context and identifier, a fuzzy
//! one left behind; `untranslated.tsv` lists, one row each, `context`,
//! `identifier` and why, the messages upstream's template does not have;
//! and a language is
//! complete, and listed in `LINGUAS`, when it translates every message the
//! list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-camera --test translations`
//! writes the template, merges every catalogue with it -- a translation kept
//! by its context and identifier, a new message added untranslated, a
//! message no longer in the template dropped, the header kept -- writes each
//! in the canonical form `atomos_gettext` writes, and writes `LINGUAS`. The
//! list of untranslated messages is written by hand: it only shrinks.
//!
//! The checks, and the reading of every source, are the desktop's test
//! kit's, [`atomos_desktop_testkit::translations`]; this file names the
//! sources, in their order.

use std::path::Path;
use std::sync::OnceLock;

use atomos_camera::application::PROGRAM;
use atomos_camera::messages;
use atomos_desktop_testkit::translations::{Catalogues, Error, Template};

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

/// The countdown menu's items, data of the interface definition, are each
/// countdown's length as the desktop's one writer of spans writes it
/// (roadmap M22.352): `3 s`, `10 s`, a no-break space before the second's
/// symbol.
#[test]
fn each_countdown_item_is_its_length_as_the_writer_writes_it() {
    let window = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/data/ui/window.ui"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let lengths: Vec<String> = atomos_camera_model::countdown::Countdown::ALL
        .into_iter()
        .filter(|countdown| countdown.seconds() > 0)
        .map(|countdown| {
            atomos_time_notation::duration::span(
                countdown.duration(),
                atomos_time_notation::duration::Precision::Seconds,
                &atomos_gettext::English,
                '.',
            )
        })
        .collect();
    assert_eq!(lengths, ["3\u{a0}s", "10\u{a0}s"]);
    for length in lengths {
        let item = format!(">{}</attribute>", length.replace('\u{a0}', "&#160;"));
        assert_eq!(window.matches(&item).count(), 1, "{item}");
    }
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
        .messages(
            "the model's messages",
            atomos_camera_model::text::messages(),
            messages::note,
        )?
        .messages(
            "the catalogue of encodings' messages",
            atomos_encoding::explanation::messages(),
            atomos_encoding::explanation::note,
        )?
        .kit_messages()?
        .messages("the program's messages", messages::all(), messages::note)?
        .labels("the program's labels", messages::LABELS)?
        .labels(
            "the shortcuts' names",
            PROGRAM.keys.iter().map(|row| row.title),
        )?
        .descriptions(&data, PROGRAM.identifier)?;
    Catalogues::load(&directory.join("po"), &template)
}
