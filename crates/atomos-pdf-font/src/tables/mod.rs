// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/generated` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md):
// its tables' readers. The tables generated from their published sources
// in `data/`, sorted and searched by halves in place of `phf`'s maps, are
// atomos's own.

//! The fixed tables of the font layer: glyph names to Unicode, the simple
//! fonts' encodings (ISO 32000-2 Annex D) and the standard 14's widths.
//!
//! Each table is generated from the source that defines it, which lies
//! unchanged in the crate's `data/` (CONTRIBUTING section 5d rule 7):
//! `glyphs` from the Adobe Glyph List and pdf.js's glyph list, `encodings`
//! from Adobe's Core14 AFM files and PDFBox's encodings, `metrics` from the
//! AFM files; `tests/tables.rs` writes them and holds every row to its
//! source. The modules beside them are their readers. A table is a slice
//! sorted by its key and searched by halves ([`Table`]): no hashing of keys
//! a document chooses, nothing to build at run time, and at most thirteen
//! comparisons in the largest, the glyph list's.

mod encodings;
mod glyphs;

pub(crate) mod glyph_names;
pub(crate) mod mac_expert;
pub(crate) mod mac_os_roman;
pub(crate) mod mac_roman;
pub(crate) mod metrics;
pub(crate) mod standard;
pub(crate) mod symbol;
pub(crate) mod tex_glyph_names;
pub(crate) mod win_ansi;
pub(crate) mod zapf_dingbats;

use std::borrow::Borrow;

/// A fixed map: its entries sorted by key, strictly, so that each key is
/// found by a search by halves.
///
/// Its entries lie in parts, each sorted and each before the next, so that
/// a long table is written as several files of the generator's, each
/// within CONTRIBUTING section 5d rule 10's length: the part whose first
/// key is the last at or before the key is found by halves, then the key
/// in it.
#[derive(Debug)]
pub(crate) struct Table<K: 'static, V: 'static>(&'static [&'static [(K, V)]]);

impl<K: 'static, V: 'static> Table<K, V> {
    /// The table of `parts`, whose entries are sorted by key across them,
    /// each key once.
    pub(crate) const fn new(parts: &'static [&'static [(K, V)]]) -> Self {
        Self(parts)
    }

    /// The table's entries, in the order of their keys.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<&'static (K, V)> {
        self.0.iter().flat_map(|part| part.iter()).collect()
    }

    /// The value of `key`, if the table holds it.
    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&'static V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let after = self
            .0
            .partition_point(|part| part.first().is_some_and(|(first, _)| first.borrow() <= key));
        let entries = self.0.get(after.checked_sub(1)?)?;
        let index = entries
            .binary_search_by(|(entry, _)| entry.borrow().cmp(key))
            .ok()?;
        entries.get(index).map(|(_, value)| value)
    }
}

#[cfg(test)]
mod tests {
    use crate::tables::Table;
    use crate::tables::{
        glyph_names, mac_expert, mac_os_roman, mac_roman, metrics, standard, symbol,
        tex_glyph_names, win_ansi, zapf_dingbats,
    };

    /// Whether `table`'s keys rise strictly and `get` finds each entry's
    /// own value under its key.
    fn sorted_and_found<K, V>(table: &Table<K, V>) -> bool
    where
        K: Ord,
        V: PartialEq,
    {
        let entries = table.entries();
        let rising = entries.is_sorted_by(|first, second| first.0 < second.0);
        rising
            && entries
                .iter()
                .all(|(key, value)| table.get(key).is_some_and(|found| found == value))
    }

    mod sorted {
        use crate::tables::metrics;
        use crate::tables::tests::sorted_and_found;
        use crate::tables::{encodings, glyphs};

        /// Verifies: REQ-PDF-38. Technique: exhaustive. Oracle: invariant.
        ///
        /// The glyph lists' keys rise strictly, so that the search by
        /// halves finds every name and every code point they hold.
        #[test]
        fn every_glyph_list_entry_is_found_under_its_own_key() {
            assert!(sorted_and_found(&glyphs::GLYPH_NAMES));
            assert!(sorted_and_found(&glyphs::REVERSE_GLYPH_NAMES));
            assert!(sorted_and_found(&glyphs::TEX_GLYPH_NAMES));
            assert!(sorted_and_found(&glyphs::ZAPF_DINGBATS_NAMES));
        }

        /// Verifies: REQ-PDF-39. Technique: exhaustive. Oracle: invariant.
        ///
        /// The encodings' codes, and the inverse tables' names, rise
        /// strictly, so that every code and name is found.
        #[test]
        fn every_encoding_entry_is_found_under_its_own_key() {
            assert!(sorted_and_found(&encodings::STANDARD));
            assert!(sorted_and_found(&encodings::WIN_ANSI));
            assert!(sorted_and_found(&encodings::MAC_ROMAN));
            assert!(sorted_and_found(&encodings::MAC_ROMAN_INVERSE));
            assert!(sorted_and_found(&encodings::MAC_OS_ROMAN));
            assert!(sorted_and_found(&encodings::MAC_OS_ROMAN_INVERSE));
            assert!(sorted_and_found(&encodings::MAC_EXPERT));
            assert!(sorted_and_found(&encodings::SYMBOL));
            assert!(sorted_and_found(&encodings::ZAPF_DINGBATS));
        }

        /// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: invariant.
        ///
        /// Each of the standard 14's width tables rises strictly by glyph
        /// name, so that every width is found.
        #[test]
        fn every_width_is_found_under_its_glyph_name() {
            for table in [
                &metrics::COURIER,
                &metrics::COURIER_BOLD,
                &metrics::COURIER_BOLD_OBLIQUE,
                &metrics::COURIER_OBLIQUE,
                &metrics::HELVETICA,
                &metrics::HELVETICA_BOLD,
                &metrics::HELVETICA_BOLD_OBLIQUE,
                &metrics::HELVETICA_OBLIQUE,
                &metrics::SYMBOL,
                &metrics::TIMES_BOLD,
                &metrics::TIMES_BOLD_ITALIC,
                &metrics::TIMES_ITALIC,
                &metrics::TIMES_ROMAN,
                &metrics::ZAPF_DINGBATS,
            ] {
                assert!(sorted_and_found(table));
            }
        }
    }

    /// Verifies: REQ-PDF-39. Technique: partition. Oracle: specification.
    ///
    /// A table finds a key it holds and no key it does not: before its
    /// first key, between two, after its last.
    #[test]
    fn a_table_finds_its_keys_and_no_other() {
        // Made while the test runs, not when it is compiled.
        let table: Table<u8, &str> =
            Table::new(&[&[(2, "two"), (4, "four")], &[(6, "six"), (8, "eight")]]);
        assert_eq!(table.get(&2), Some(&"two"));
        assert_eq!(table.get(&4), Some(&"four"));
        assert_eq!(table.get(&6), Some(&"six"));
        assert_eq!(table.get(&8), Some(&"eight"));
        assert_eq!(table.get(&1), None);
        assert_eq!(table.get(&5), None);
        assert_eq!(table.get(&7), None);
        assert_eq!(table.get(&9), None);
    }

    /// Verifies: REQ-PDF-39. Technique: partition. Oracle: specification.
    ///
    /// Codes of the five simple encodings and of Symbol's and
    /// `ZapfDingbats`' built-in ones name the glyphs ISO 32000-2 Annex D's
    /// tables give them (D.2, D.4, D.5, D.6).
    #[test]
    fn the_encodings_name_the_glyphs_annex_d_gives_their_codes() {
        // Octal 047 and 140: the quotes StandardEncoding and WinAnsiEncoding
        // tell apart.
        assert_eq!(standard::get(0o047), Some("quoteright"));
        assert_eq!(standard::get(0o140), Some("quoteleft"));
        assert_eq!(standard::get(0o244), Some("fraction"));
        assert_eq!(standard::get(0o351), Some("Oslash"));
        assert_eq!(win_ansi::get(0o047), Some("quotesingle"));
        assert_eq!(win_ansi::get(0o140), Some("grave"));
        assert_eq!(win_ansi::get(0o200), Some("Euro"));
        assert_eq!(win_ansi::get(0o244), Some("currency"));
        assert_eq!(win_ansi::get(0o351), Some("eacute"));
        assert_eq!(mac_roman::get(0o200), Some("Adieresis"));
        assert_eq!(mac_roman::get(0o333), Some("currency"));
        assert_eq!(mac_roman::get_inverse("Adieresis"), Some(0o200));
        assert_eq!(mac_expert::get(0o041), Some("exclamsmall"));
        assert_eq!(mac_expert::get(0o141), Some("Asmall"));
        assert_eq!(symbol::get(0o141), Some("alpha"));
        assert_eq!(zapf_dingbats::get(0o041), Some("a1"));
    }

    /// Verifies: REQ-PDF-39. Technique: boundary. Oracle: specification.
    ///
    /// `WinAnsiEncoding` maps every unused code above the space to the
    /// bullet (Annex D.2, note 6), and below it names nothing.
    #[test]
    fn win_ansi_s_unused_codes_above_the_space_are_the_bullet() {
        assert_eq!(win_ansi::get(0o225), Some("bullet"));
        assert_eq!(win_ansi::get(0o201), Some("bullet"));
        assert_eq!(win_ansi::get(0o235), Some("bullet"));
        assert_eq!(win_ansi::get(0o037), None);
    }

    /// Verifies: REQ-PDF-39. Technique: partition. Oracle: specification.
    ///
    /// The Mac OS Roman character set's additions name the glyphs Apple's
    /// table gives their codes, and back: the Euro where `MacRomanEncoding`
    /// has the currency sign.
    #[test]
    fn mac_os_roman_names_its_additions_and_finds_their_codes() {
        assert_eq!(mac_os_roman::get(0o333), Some("Euro"));
        assert_eq!(mac_os_roman::get(0o255), Some("notequal"));
        assert_eq!(mac_os_roman::get_inverse("notequal"), Some(0o255));
        assert_eq!(mac_os_roman::get(0o101), None);
    }

    /// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification.
    ///
    /// The Adobe Glyph List maps names to their text and code points back
    /// to a name; TeX's names and `ZapfDingbats`' own names are found in
    /// theirs.
    #[test]
    fn the_glyph_lists_map_names_to_text_and_back() {
        assert_eq!(glyph_names::get("A"), Some("A"));
        assert_eq!(glyph_names::get("Lcommaaccent"), Some("\u{013B}"));
        assert_eq!(
            glyph_names::get("dalethatafpatah"),
            Some("\u{05D3}\u{05B2}")
        );
        assert_eq!(glyph_names::get("nosuchglyphname"), None);
        assert_eq!(glyph_names::get_reverse('A'), Some("A"));
        assert_eq!(tex_glyph_names::get("Digamma"), Some("\u{03DD}"));
        assert_eq!(zapf_dingbats::glyph_name_to_unicode("a1"), Some('\u{2701}'));
        assert_eq!(
            zapf_dingbats::glyph_name_to_unicode("a100"),
            Some('\u{275E}')
        );
    }

    /// Verifies: REQ-PDF-40. Technique: partition. Oracle: reference (Adobe's
    /// Core14 AFM files).
    ///
    /// The widths of samples of every family, in thousandths of the em,
    /// are those of Adobe's Core14 AFM files.
    #[test]
    fn the_standard_widths_are_adobe_s_core14_metrics() {
        assert_eq!(metrics::HELVETICA.get("A"), Some(&667.0));
        assert_eq!(metrics::HELVETICA.get("space"), Some(&278.0));
        assert_eq!(metrics::HELVETICA_BOLD.get("A"), Some(&722.0));
        assert_eq!(metrics::TIMES_ROMAN.get("A"), Some(&722.0));
        assert_eq!(metrics::TIMES_ROMAN.get("space"), Some(&250.0));
        assert_eq!(metrics::TIMES_ITALIC.get("A"), Some(&611.0));
        assert_eq!(metrics::TIMES_BOLD_ITALIC.get("A"), Some(&667.0));
        assert_eq!(metrics::SYMBOL.get("alpha"), Some(&631.0));
        assert_eq!(metrics::ZAPF_DINGBATS.get("a1"), Some(&974.0));
        for courier in [
            &metrics::COURIER,
            &metrics::COURIER_BOLD,
            &metrics::COURIER_OBLIQUE,
            &metrics::COURIER_BOLD_OBLIQUE,
        ] {
            assert!(
                courier
                    .entries()
                    .into_iter()
                    .all(|(name, _)| courier.get(*name) == Some(&600.0))
            );
        }
    }
}
