// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-console.pot` made from the sources, every language's
//! catalogue `po/<language>.po` holding exactly the template's messages, the
//! messages new in the port listed in `po/untranslated.tsv`, and
//! `po/LINGUAS` naming every language that translates all the others.
//!
//! The template is made, as `xgettext` would make it, from these sources in
//! this order, a message keeping the place of its first occurrence and the
//! notes of the first occurrence that has any:
//!
//! 1. the interface definitions `data/ui/*.ui`, in the order of their names,
//!    each element marked `translatable="yes"` in document order -- the menus
//!    and objects outside a `template` as well as those in it -- with its
//!    `context` and its `comments`;
//! 2. the kit's, [`atomos_desktop_kit::translation::MESSAGES`], with the
//!    notes [`atomos_desktop_kit::translation::note`] gives them;
//! 3. the program's own, [`atomos_console::messages::all`], with the notes
//!    [`atomos_console::messages::note`] gives them;
//! 4. the desktop entry's `Name`, `Comment` and `Keywords`, in every group --
//!    the `Name` of each `[Desktop Action ...]` too, as `xgettext` extracts
//!    it -- the keywords as one message, the list whole;
//! 5. the metainfo's name, summary, captions, keywords and the paragraphs and
//!    items of its descriptions, its whitespace collapsed as `xgettext`'s
//!    rules for AppStream collapse it, what is marked `translate="no"` left
//!    out;
//! 6. the settings schema's summaries and descriptions, collapsed alike.
//!
//! The model, `atomos_console_model`, says nothing to a person: its two
//! refusals of a command line are upstream's messages, and the program's
//! listing has them.
//!
//! An XML comment just before an element is a note of its message, as
//! `xgettext` takes it, and so is a `comments` attribute of an interface
//! definition's; a comment just before a desktop entry's key is one of the
//! key's.
//!
//! Every catalogue is a language's translations taken over from GNOME
//! Console 51.0's by context and identifier -- a fuzzy one left behind, the
//! translators' e-mail addresses and links taken out of the header and the
//! credits -- the shortcuts dialog's rows "Enlarge Text", "Shrink Text" and
//! "Reset Size" (context `shortcut window`), which upstream's dialog did not
//! have, with the translations of upstream's zoom buttons of the same words
//! (no context); and "Open in Console", the file action the Console's
//! entry declares (decision 0329), with the translations of GNOME Files
//! 52.alpha's own `Open in Consol_e`, its access key's mark left out, as
//! a desktop entry's name has none; `untranslated.tsv` lists, one row
//! each, `context`, `identifier` and why, the messages no catalogue of
//! upstream's has; and a language is complete, and listed in `LINGUAS`, when it translates every
//! message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-console --test translations`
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

use atomos_console::application::PROGRAM;
use atomos_console::messages;
use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_gettext::Message;
use atomos_testkit::golden::Mode;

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

#[test]
fn every_translation_of_a_filled_message_leaves_no_placeholder() {
    let filled: Vec<Message> = atomos_desktop_kit::translation::MESSAGES
        .into_iter()
        .chain(messages::all())
        .collect();
    assert_eq!(
        catalogues().unfilled_placeholders(&filled),
        Vec::<String>::new()
    );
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
