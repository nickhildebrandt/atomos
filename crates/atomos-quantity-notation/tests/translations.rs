// SPDX-License-Identifier: Apache-2.0

//! The domain's translations (the desktop's rulebook, R9.4 and R9.5): the
//! template `po/atomos-quantity-notation.pot` made from the crate's
//! messages, every language's catalogue `po/<language>.po` holding exactly
//! the template's messages, the messages no source translates for every
//! language listed in `po/untranslated.tsv`, and `po/LINGUAS` naming the
//! desktop's languages, `atomos_gettext::languages`, each translating all
//! the others, with a plural rule the C library reads as CLDR counts.
//!
//! The template is made from one source, the crate's messages in their
//! order ([`atomos_quantity_notation::messages`]), with their notes
//! ([`atomos_quantity_notation::note`]).
//!
//! Every catalogue's translations were taken, as a developer's step, from
//! the sources the messages come from: CLDR 49's JSON (`cldr-numbers-full`,
//! `cldr-units-full`), by the language's locale -- the percent pattern of
//! its Latin digits (`percentFormats-numberSystem-latn`), the pattern of a
//! number with its unit and each unit's symbol as its short unit pattern
//! writes them (`unitPattern-count-other`), a rate's symbol by the short
//! pattern of a unit per second (`duration-second.perUnitPattern`) --,
//! GLib 2.84's catalogue (`glib20`) for the IEC symbols and the count of
//! bytes, and Nautilus 48's (`nautilus`) for the count of items, its
//! `%'u` written `%s`; Debian's MO files read back with `msgunfmt`.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-quantity-notation --test
//! translations` writes the template, merges every catalogue with it and
//! writes `LINGUAS`; the list of untranslated messages is written by hand:
//! it only shrinks. The checks, and the reading of every source, are the
//! desktop's test kit's, [`atomos_desktop_testkit::translations`].

mod common;

use std::path::Path;
use std::sync::OnceLock;

use atomos_desktop_testkit::translations::{Catalogues, Error, Template};
use atomos_quantity_notation::{
    DOMAIN, Memory, Notation, Numbers, Share, Stored, filled_messages, messages, note,
};

use common::catalogue;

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
fn linguas_names_the_desktop_s_languages() {
    assert_eq!(catalogues().linguas_differences(), Vec::<String>::new());
}

#[test]
fn no_catalogue_is_of_a_language_the_desktop_does_not_speak() {
    assert_eq!(catalogues().foreign_catalogues(), Vec::<String>::new());
}

#[test]
fn every_plural_rule_reads_and_counts_as_cldr_does() {
    assert_eq!(catalogues().plural_rule_findings(), Vec::<String>::new());
}

#[test]
fn a_listed_language_leaves_nothing_unlisted_untranslated() {
    assert_eq!(catalogues().incomplete_languages(), Vec::<String>::new());
}

#[test]
fn every_translation_of_a_pattern_keeps_the_placeholders_its_message_has() {
    assert_eq!(
        catalogues().unfilled_placeholders(&filled_messages()),
        Vec::<String>::new()
    );
}

#[test]
fn french_writes_its_own_symbols_and_its_own_spaces() {
    // Requirement: the number on the box (§5d rule 55), in the language's
    // own symbols. Oracle: CLDR 49's French short units, a narrow no-break
    // space (U+202F) before the unit, and its percent format, a no-break
    // space (U+00A0) before the percent sign; IEC's symbols as GLib's
    // French catalogue writes them.
    let french = catalogue("fr");
    let notation = Notation {
        translation: &french,
        numbers: Numbers {
            radix: ',',
            group_separator: Some('\u{202f}'),
        },
    };
    assert_eq!(Stored(6_400_000_000).written(&notation), "6,4\u{202f}Go");
    assert_eq!(Memory(32 << 30).written(&notation), "32\u{202f}Gio");
    assert_eq!(Share::tenths(12.5).written(&notation), "12,5\u{a0}%");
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
