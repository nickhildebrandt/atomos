// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's translations (the rulebook, R9.4 and R9.5): the template
//! `po/atomos-weather.pot` made from the sources, every language's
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
//! 2. the engine's messages, [`atomos_weather_model::text::messages`], with
//!    their notes ([`atomos_weather_model::text::note`]);
//! 3. the kit's, [`atomos_desktop_kit::translation::MESSAGES`], with their
//!    notes ([`atomos_desktop_kit::translation::note`]);
//! 4. the program's own, [`atomos_weather::messages::all`], with their notes;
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
//! A place's name is not a message of this domain: libgweather's own
//! catalogue of places translates it (decision 0108), and the template
//! leaves it out; nor are the condition and unit texts the engine borrows
//! from libgweather's catalogue ([`atomos_weather_model::text::borrowed`]),
//! which that catalogue translates.
//!
//! Every catalogue is a language's translations taken over from GNOME
//! Weather 50.0's by context and identifier, a fuzzy one left behind, and
//! "Automatic location", which 50.0 keeps only as an obsolete entry, from
//! that entry; `untranslated.tsv` lists, one row each, `context`,
//! `identifier` and why, the messages no catalogue of upstream's has; and a
//! language is complete, and listed in `LINGUAS`, when it translates every
//! message the list does not name.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-weather --test translations`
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

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_gettext::{Message, Translation as _};
use atomos_weather::application::PROGRAM;
use atomos_weather::messages;
use atomos_weather_model::text::{Domain, Text};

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
fn every_catalogue_writes_a_day_s_date_with_its_day_and_month() {
    // Requirement: a day of the daily forecast is labelled by its date
    // whole, the catalogue's pattern written by the desktop's one writer of
    // times (roadmap M22.352). Technique: every catalogue's pattern, on a
    // day whose number and month cannot be mistaken for each other. Oracle:
    // the label holds no `%` -- what the writer leaves of a conversion it
    // does not know -- and holds the day's number once and the month, by
    // its word or its number; the month's word is English, the notation's
    // catalogue not read.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("po");
    let mut languages: Vec<_> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "po"))
        .collect();
    languages.sort();
    let day = jiff::civil::date(2026, 12, 21);
    let english = atomos_time_notation::Words::of(&atomos_gettext::English);
    let mut found = Vec::new();
    for path in languages {
        let catalogue = atomos_desktop_testkit::translations::read(&path)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let lookup = |domain: Domain, message: &Message, count: Option<u64>| match domain {
            Domain::Weather => catalogue.text(message),
            _ => message.english(count).to_owned(),
        };
        let label = Text::day_and_month(day).translated(&lookup, &english);
        let month = ["Dec", "December", "12"]
            .iter()
            .any(|month| label.contains(month));
        if label.contains('%') || label.matches("21").count() != 1 || !month {
            found.push(format!("{}: {label:?}", path.display()));
        }
    }
    assert_eq!(found, Vec::<String>::new());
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
            "the engine's messages",
            atomos_weather_model::text::messages(),
            |message| atomos_weather_model::text::note(&message),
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
