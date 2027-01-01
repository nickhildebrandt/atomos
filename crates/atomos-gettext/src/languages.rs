// SPDX-License-Identifier: MIT OR Apache-2.0

//! The languages the atomos Desktop speaks, kept once: the table of the
//! owner's decision D-20261227-2016 ("this rule is fixed").
//!
//! The desktop speaks exactly these 25 languages, and every program of it
//! speaks each completely. English, the source text the code is written in
//! (British English, CONTRIBUTING §1), needs no catalogue; each of the
//! other 24 is a catalogue `po/<code>.po` of every program, and every
//! program's `po/LINGUAS` names exactly those 24, in this order (the
//! desktop's rulebook, R9.5). No program keeps a list of its own: the test
//! kit writes each `LINGUAS` from this table, and the `lint` stage holds
//! every one to it. A language joins or leaves the table for every program
//! at once, by the owner's word alone; the commit that takes one out names
//! it in its `Languages-Dropped` trailer (CONTRIBUTING §9), as the lists it
//! changes with it say.
//!
//! A language is a catalogue messages are said in, not a region: Mexico's
//! formats are a region of Spanish's, chosen apart from the language
//! (D-20261227-2016). The regions are not kept here.
//!
//! [`listed`] is the one reader of a `LINGUAS` file, the list GNU
//! gettext's build reads ("The `LINGUAS` file", the GNU gettext manual):
//! language codes between blanks, a `#` beginning a comment that runs to
//! the line's end.

/// A language of the desktop: a row of the owner's table (D-20261227-2016).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Language {
    /// Its code: the name of its catalogue (`po/<code>.po`) and of the
    /// directory the C library finds it in under `/usr/share/locale` -- an
    /// ISO 639 code, with its territory where a variant of the language is
    /// a catalogue of its own (`pt_BR`).
    pub code: &'static str,
    /// Its name in English, as the table says it.
    pub name: &'static str,
}

/// The language of the source text, which has no catalogue: the messages
/// are written in it.
pub const SOURCE: &str = "en";

/// The desktop's languages, in the table's order, the source first.
pub const LANGUAGES: [Language; 25] = [
    Language {
        code: SOURCE,
        name: "English",
    },
    Language {
        code: "de",
        name: "German",
    },
    Language {
        code: "fr",
        name: "French",
    },
    Language {
        code: "es",
        name: "Spanish",
    },
    Language {
        code: "pt",
        name: "Portuguese",
    },
    Language {
        code: "pt_BR",
        name: "Brazilian Portuguese",
    },
    Language {
        code: "it",
        name: "Italian",
    },
    Language {
        code: "nl",
        name: "Dutch",
    },
    Language {
        code: "da",
        name: "Danish",
    },
    Language {
        code: "sv",
        name: "Swedish",
    },
    Language {
        code: "nb",
        name: "Norwegian Bokmal",
    },
    Language {
        code: "fi",
        name: "Finnish",
    },
    Language {
        code: "pl",
        name: "Polish",
    },
    Language {
        code: "cs",
        name: "Czech",
    },
    Language {
        code: "hu",
        name: "Hungarian",
    },
    Language {
        code: "ro",
        name: "Romanian",
    },
    Language {
        code: "sl",
        name: "Slovenian",
    },
    Language {
        code: "sk",
        name: "Slovak",
    },
    Language {
        code: "uk",
        name: "Ukrainian",
    },
    Language {
        code: "el",
        name: "Greek",
    },
    Language {
        code: "bg",
        name: "Bulgarian",
    },
    Language {
        code: "lt",
        name: "Lithuanian",
    },
    Language {
        code: "lv",
        name: "Latvian",
    },
    Language {
        code: "hr",
        name: "Croatian",
    },
    Language {
        code: "et",
        name: "Estonian",
    },
];

/// The codes of the languages a program has a catalogue of -- every
/// language of [`LANGUAGES`] but the [`SOURCE`] -- in the table's order:
/// what every program's `po/LINGUAS` names.
pub fn catalogued() -> impl Iterator<Item = &'static str> {
    LANGUAGES
        .iter()
        .map(|language| language.code)
        .filter(|code| *code != SOURCE)
}

/// The languages a `LINGUAS` file names, in its order: each line up to its
/// first `#`, in words between blanks -- a space, a tab, a carriage return,
/// a vertical tab or a form feed.
#[must_use]
pub fn listed(linguas: &str) -> Vec<&str> {
    linguas
        .split('\n')
        .map(|line| line.split_once('#').map_or(line, |(kept, _)| kept))
        .flat_map(|line| line.split([' ', '\t', '\r', '\u{b}', '\u{c}']))
        .filter(|word| !word.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{LANGUAGES, SOURCE, catalogued, listed};

    /// Verifies: R9.5. Technique: partition. Oracle: specification (decision
    /// D-20261227-2016: the owner's 25 languages).
    #[test]
    fn the_table_is_the_owner_s_twenty_five_languages_the_source_first() {
        let codes: Vec<&str> = LANGUAGES.iter().map(|language| language.code).collect();
        assert_eq!(
            codes,
            [
                "en", "de", "fr", "es", "pt", "pt_BR", "it", "nl", "da", "sv", "nb", "fi", "pl",
                "cs", "hu", "ro", "sl", "sk", "uk", "el", "bg", "lt", "lv", "hr", "et"
            ]
        );
        assert_eq!(LANGUAGES[0].code, SOURCE);
        let names: BTreeSet<&str> = LANGUAGES.iter().map(|language| language.name).collect();
        assert_eq!(names.len(), LANGUAGES.len(), "each name once");
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification (every
    /// language but the source has a catalogue, named as the C library
    /// looks it up: a lower-case language, an upper-case territory).
    #[test]
    fn every_language_but_the_source_has_a_catalogue_named_as_the_c_library_looks_it_up() {
        let catalogued: Vec<&str> = catalogued().collect();
        assert_eq!(catalogued.len(), 24);
        assert!(!catalogued.contains(&SOURCE));
        assert_eq!(catalogued[..3], ["de", "fr", "es"]);
        for code in catalogued {
            let (language, territory) = code.split_once('_').unwrap_or((code, ""));
            assert!(
                (2..=3).contains(&language.len())
                    && language.bytes().all(|byte| byte.is_ascii_lowercase()),
                "{code}"
            );
            assert!(
                territory.bytes().all(|byte| byte.is_ascii_uppercase()),
                "{code}"
            );
            assert!(
                crate::locale::read(&format!("{code}.UTF-8"))
                    .is_ok_and(|locale| locale.lookup_order().contains(&code.to_owned())),
                "{code}"
            );
        }
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification (the GNU
    /// gettext manual's `LINGUAS`: codes between blanks, `#` comments).
    #[test]
    fn a_list_is_read_as_gettext_reads_it() {
        assert_eq!(
            listed("# SPDX-License-Identifier: GPL-3.0-or-later\n# @generated\nde\nfr\n"),
            ["de", "fr"]
        );
        assert_eq!(
            listed("de fr\tpt_BR # three\r\n\u{b}it\u{c}nl\n\n#es\n"),
            ["de", "fr", "pt_BR", "it", "nl"]
        );
        assert_eq!(listed(""), Vec::<&str>::new());
        assert_eq!(listed("  \n# none\n"), Vec::<&str>::new());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R9.5. Technique: property. Oracle: invariant (a list
        /// written one code a line, under any comment, reads back as
        /// written).
        #[test]
        fn a_list_written_a_code_a_line_reads_back(
            codes in proptest::collection::vec("[a-z]{2,3}(_[A-Z]{2})?(@[a-z]+)?", 0..30),
            comment in "[^\n]*",
        ) {
            let mut written = format!("#{comment}\n");
            for code in &codes {
                written.push_str(code);
                written.push('\n');
            }
            prop_assert_eq!(listed(&written), codes);
        }
    }
}
