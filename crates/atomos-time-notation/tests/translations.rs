// SPDX-License-Identifier: Apache-2.0

//! The domain's translations (the desktop's rulebook, R9.4 and R9.5): the
//! template `po/atomos-time-notation.pot` made from the crate's messages,
//! every language's catalogue `po/<language>.po` holding exactly the
//! template's messages, the messages new in atomos listed in
//! `po/untranslated.tsv`, and `po/LINGUAS` naming the desktop's languages
//! (`atomos_gettext::languages`), each of which translates all the others.
//!
//! The template is made from one source, the crate's messages in their
//! order ([`atomos_time_notation::messages`]), with their notes
//! ([`atomos_time_notation::note`]).
//!
//! Every catalogue is a language's translations taken over by context and
//! identifier, a fuzzy one left behind, from the upstream catalogues the
//! messages are taken from -- GLib 2.84's for the words (`glib20`),
//! gnome-desktop 44's for the clock's formats (`gnome-desktop-3.0`) and
//! gnome-shell 48's for the ages (`gnome-shell`), Debian's MO files read
//! back with `msgunfmt` and merged with `msgmerge --compendium` as a
//! developer's step; `untranslated.tsv` holds, one row each, `context`,
//! `identifier` and the release that translates it, a message new in
//! atomos only until the next release (R9.5); and every language of the
//! desktop's is listed in `LINGUAS` and translates every message the list
//! does not name, as every app's does.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-time-notation --test translations`
//! writes the template, merges every catalogue with it and writes
//! `LINGUAS` from the desktop's languages; the list of untranslated messages is written by hand, and
//! holds a message only until the next release (R9.5). The checks, and the
//! reading of every source, are the desktop's test kit's,
//! [`atomos_desktop_testkit::translations`].

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_time_notation::age::{self, Detail};
use atomos_time_notation::clock::{self, Format};
use atomos_time_notation::{DOMAIN, Words, filled_messages, messages, note};
use jiff::civil::date;

/// The catalogues hold to every check of the desktop's test kit
/// ([`Catalogues::findings`]): the template, each catalogue's messages and
/// form, the untranslated list, `LINGUAS`, the plural rules and the access
/// keys.
/// Verifies: R9.4, R9.5. Technique: property over every shipped catalogue of
/// the domain. Oracle: the test kit's checks, each finding named.
#[test]
fn the_catalogues_keep_the_rulebook() {
    assert_eq!(catalogues().findings(), Vec::<String>::new());
}

#[test]
fn every_translation_of_a_span_keeps_the_placeholders_its_message_has() {
    assert_eq!(
        catalogues().unfilled_placeholders(&filled_messages()),
        Vec::<String>::new()
    );
}

#[test]
fn every_shipped_language_writes_every_clock_and_age_without_a_stray_conversion() {
    // Requirement: a translated layout writes a moment whole (roadmap
    // M22.352). Technique: every language LINGUAS ships, every one of the
    // sixteen clock layouts and every age's form on both clocks. Oracle: a
    // written moment holds no `%`, which the pattern leaves where it meets
    // what is no conversion of its own.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("po");
    let listed = std::fs::read_to_string(directory.join("LINGUAS"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let now = date(2026, 12, 21).at(14, 30, 0, 0);
    let thens = [
        now,
        date(2026, 12, 20).at(9, 5, 0, 0),
        date(2026, 12, 17).at(0, 30, 0, 0),
        date(2026, 5, 25).at(23, 59, 0, 0),
        date(2012, 1, 1).at(12, 0, 0, 0),
    ];
    let mut found = Vec::new();
    for language in listed
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let catalogue =
            atomos_desktop_testkit::translations::read(&directory.join(format!("{language}.po")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let words = Words::of(&catalogue);
        let mut written = Vec::new();
        for bits in 0_u8..16 {
            let format = Format {
                twelve_hours: bits & 8 != 0,
                weekday: bits & 4 != 0,
                date: bits & 2 != 0,
                seconds: bits & 1 != 0,
            };
            written.push(clock::written(format, now, &catalogue, &words));
        }
        for then in thens {
            for twelve_hours in [false, true] {
                for detail in [Detail::Day, Detail::Time] {
                    written.push(age::written(
                        then,
                        now,
                        detail,
                        twelve_hours,
                        &catalogue,
                        &words,
                    ));
                }
            }
        }
        found.extend(
            written
                .into_iter()
                .filter(|text| text.contains('%'))
                .map(|text| format!("{language}: {text:?}")),
        );
    }
    assert_eq!(found, Vec::<String>::new());
}

/// The crate's `po/` directory, read against the template its messages
/// make once, before any test reads it -- and under blessing written then.
fn catalogues() -> &'static Catalogues {
    static CATALOGUES: OnceLock<Catalogues> = OnceLock::new();
    CATALOGUES.get_or_init(|| {
        read_against_the_messages().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
}

/// The template made from the crate's messages, and the `po/` directory
/// read against it.
fn read_against_the_messages() -> Result<Catalogues, Error> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut template = Template::new(DOMAIN);
    template.messages("the crate's messages", messages(), |message| note(&message))?;
    Catalogues::load(&directory.join("po"), &template)
}
