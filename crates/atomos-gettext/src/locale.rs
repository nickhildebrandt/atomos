// SPDX-License-Identifier: MIT OR Apache-2.0

//! A locale's name, `language[_territory][.codeset][@modifier]` (XPG's
//! syntax, as the C library's `_nl_explode_name` takes it apart): the one
//! reader of its grammar ([`read`]), which the configuration's check of a
//! machine's locale, the Desktop Entry Specification's localised keys and
//! the lookup of a program's messages all read a name through
//! (coretech-r49, coretech-r69) -- and what each asks of it:
//!
//! - where the C library looks the locale's catalogues up, the directories
//!   under `/usr/share/locale` it tries, in its order
//!   ([`Locale::lookup_order`]; `_nl_find_domain`, `explodename.c` and
//!   `l10nflist.c` of GNU gettext and glibc);
//! - whether its messages are the originals ([`Locale::untranslated`]):
//!   `C`, `POSIX` and `C` with a codeset (`C.UTF-8`), in which the C library
//!   translates nothing, even from a catalogue laid under the locale's own
//!   name, and reads no `LANGUAGE` (measured against glibc 2.41, norms-r14);
//! - the names a desktop entry's localised key is matched against, in the
//!   specification's order ([`Locale::desktop_entry_order`]);
//! - its tag of RFC 5646 ([`Locale::tag`]), `language-REGION`, which an
//!   identity's attributes carry to the services it serves (05-identitylanguage).
//!
//! And the variables of an environment that choose a locale
//! ([`BESIDE_LANG`]), and the command line's locale ([`COMMAND_LINE`]),
//! which every command-line session is given.

use std::fmt;

/// The command line's locale: every command-line session's `LANG` -- an SSH
/// login, `run0`'s session, the shell the Console starts -- English in its
/// messages and in its formats, dates, numbers, money and sorting, and UTF-8
/// its character set, whatever the machine's or the person's language
/// (decision 0413 point 6; D-20261227-1936-3, D-20261229-2100-4). The C
/// library's own locale, which no image compiles; never `C`, whose
/// character set is ASCII.
pub const COMMAND_LINE: &str = "C.UTF-8";

/// The variables of an environment, beside `LANG`, that choose its locale or
/// a part of it, as the C library and GNU gettext read them: `LANGUAGE`,
/// gettext's list of languages for messages; `LC_ALL`, which overrides every
/// category; and the twelve categories of glibc's locale
/// (`locale/categories.def`), each of which overrides `LANG` for itself. A
/// command-line session carries none of them, so that [`COMMAND_LINE`] in
/// `LANG` holds for every category and every program.
pub const BESIDE_LANG: [&str; 14] = [
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
];

/// A part of a locale's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The language, before `_`, `.` and `@`.
    Language,
    /// The territory, after `_`.
    Territory,
    /// The codeset, after `.`.
    Codeset,
    /// The modifier, after `@`.
    Modifier,
}

impl Part {
    /// The part's word, as an error names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Language => "language",
            Self::Territory => "territory",
            Self::Codeset => "codeset",
            Self::Modifier => "modifier",
        }
    }

    /// Whether `character` may be written in the part: a letter, a digit
    /// or a hyphen, in any part -- what the Desktop Entry Specification's
    /// readers take in a key's locale (`Name[x-test]`, `Name[zh-TW]`), and
    /// glibc in a name. Where a reader asks more of a part (the
    /// configuration's machine locale, a tag of RFC 5646), it asks it of
    /// the part read.
    fn holds(character: char) -> bool {
        character.is_alphanumeric() || character == '-'
    }
}

/// Why a name is no locale's, or has no tag.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A part is empty after its separator, or holds a character it may
    /// not: the name is no locale's.
    #[error("{name:?} is no locale's name: its {} is empty or holds a character it may not", part.word())]
    Malformed {
        /// The name, as it was given.
        name: String,
        /// The part.
        part: Part,
    },
    /// The locale's language or territory is none a tag of RFC 5646's
    /// forms the project takes writes ([`Locale::tag`]): a language of two
    /// or three small letters, a region of two capitals or three digits.
    #[error(
        "the locale {name:?} names no language tag here: its language or territory is not one RFC 5646 writes"
    )]
    Untagged {
        /// The locale's name.
        name: String,
    },
    /// The locale has a modifier, which no tag of RFC 5646's forms the
    /// project takes says ([`Locale::tag`]).
    #[error("the locale {name:?} has the modifier {modifier:?}, which no language tag here says")]
    Modifier {
        /// The locale's name.
        name: String,
        /// Its modifier.
        modifier: String,
    },
}

/// A locale's name, read: its language, and its territory, codeset and
/// modifier where it names them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Locale {
    language: String,
    territory: Option<String>,
    codeset: Option<String>,
    modifier: Option<String>,
}

/// Reads a locale's name as the C library takes it apart: the language up
/// to the first `_`, `.` or `@`; then a territory after `_` up to `.` or
/// `@`; a codeset after `.` up to `@`; and a modifier after `@`, to the
/// end -- so that a name in another order (`sr_RS@latin.UTF-8`) has a
/// modifier the C library reads as `latin.UTF-8`, and is refused here.
///
/// # Errors
///
/// [`Error::Malformed`] where a part is empty or holds a character the
/// part may not ([`Part`]).
pub fn read(name: &str) -> Result<Locale, Error> {
    let refused = |part| Error::Malformed {
        name: name.to_owned(),
        part,
    };
    let checked = |part: Part, text: &str| {
        if !text.is_empty() && text.chars().all(Part::holds) {
            Ok(text.to_owned())
        } else {
            Err(refused(part))
        }
    };
    let (rest, modifier) = match name.split_once('@') {
        Some((rest, modifier)) => (rest, Some(checked(Part::Modifier, modifier)?)),
        None => (name, None),
    };
    let (rest, codeset) = match rest.split_once('.') {
        Some((rest, codeset)) => (rest, Some(checked(Part::Codeset, codeset)?)),
        None => (rest, None),
    };
    let (language, territory) = match rest.split_once('_') {
        Some((language, territory)) => (language, Some(checked(Part::Territory, territory)?)),
        None => (rest, None),
    };
    Ok(Locale {
        language: checked(Part::Language, language)?,
        territory,
        codeset,
        modifier,
    })
}

/// A codeset's name as `_nl_normalize_codeset` writes it: its letters
/// lowered and its digits, nothing else -- and `iso` before it where it is
/// digits alone. `UTF-8` is `utf8`.
fn normalized(codeset: &str) -> String {
    let kept: String = codeset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if kept.chars().all(|character| character.is_ascii_digit()) {
        format!("iso{kept}")
    } else {
        kept
    }
}

impl Locale {
    /// The language, as written.
    #[must_use]
    pub fn language(&self) -> &str {
        &self.language
    }

    /// The territory, where the name has one.
    #[must_use]
    pub fn territory(&self) -> Option<&str> {
        self.territory.as_deref()
    }

    /// The codeset, as written, where the name has one.
    #[must_use]
    pub fn codeset(&self) -> Option<&str> {
        self.codeset.as_deref()
    }

    /// The modifier, where the name has one.
    #[must_use]
    pub fn modifier(&self) -> Option<&str> {
        self.modifier.as_deref()
    }

    /// Whether the locale's messages are their originals: `C` and `POSIX`,
    /// with or without a codeset or a modifier, and without a territory.
    /// The C library translates nothing in them and reads no `LANGUAGE`
    /// (`dcigettext.c`; for `C.UTF-8` measured against glibc 2.41,
    /// norms-r14 run1, a catalogue laid under `C.UTF-8/` untouched).
    #[must_use]
    pub fn untranslated(&self) -> bool {
        self.territory.is_none() && (self.language == "C" || self.language == "POSIX")
    }

    /// The names of the directories the C library looks a catalogue up in
    /// for the locale, the most particular first: each with the parts of
    /// the name it keeps -- the modifier, the territory, the codeset as
    /// written or normalised, in that order of weight -- and each part left
    /// off in turn, down to the language alone; the codeset normalised only
    /// where that differs from how it is written, and never both forms at
    /// once. `de_AT.UTF-8` is looked up in `de_AT.UTF-8`, `de_AT.utf8`,
    /// `de_AT`, `de.UTF-8`, `de.utf8` and `de`. A message the first
    /// catalogue there does not hold is looked for in the next, as
    /// `dcigettext.c` walks the successors.
    ///
    /// None for an untranslated locale ([`Locale::untranslated`]). The
    /// aliases of `locale.alias` are not read: the configuration names a
    /// locale as `/etc/locale.conf` writes it for every session.
    #[must_use]
    pub fn lookup_order(&self) -> Vec<String> {
        if self.untranslated() {
            return Vec::new();
        }
        let normalized = self
            .codeset
            .as_deref()
            .map(normalized)
            .filter(|normal| Some(normal.as_str()) != self.codeset.as_deref());
        // The parts a name may keep, by their weight in glibc's mask: the
        // modifier 8, the territory 4, the codeset 2, its normalised form 1.
        let mut order = Vec::new();
        for mask in (0_u8..16).rev() {
            let codeset = match (mask & 2 != 0, mask & 1 != 0) {
                (true, true) => continue,
                (true, false) => match self.codeset.as_deref() {
                    Some(codeset) => Some(codeset),
                    None => continue,
                },
                (false, true) => match &normalized {
                    Some(normal) => Some(normal.as_str()),
                    None => continue,
                },
                (false, false) => None,
            };
            let modifier = self.modifier.as_deref().filter(|_| mask & 8 != 0);
            let territory = self.territory.as_deref().filter(|_| mask & 4 != 0);
            if (mask & 8 != 0 && modifier.is_none()) || (mask & 4 != 0 && territory.is_none()) {
                continue;
            }
            order.push(self.written(territory, codeset, modifier));
        }
        order
    }

    /// The names a key's locale in a desktop entry is matched against, in
    /// the Desktop Entry Specification's order of preference ("Localized
    /// values for keys"): `lang_COUNTRY@MODIFIER`, `lang_COUNTRY`,
    /// `lang@MODIFIER` and `lang`, each where the name has its parts; the
    /// codeset is dropped.
    #[must_use]
    pub fn desktop_entry_order(&self) -> Vec<String> {
        let territory = self.territory.as_deref();
        let modifier = self.modifier.as_deref();
        let mut order = Vec::new();
        if territory.is_some() && modifier.is_some() {
            order.push(self.written(territory, None, modifier));
        }
        if territory.is_some() {
            order.push(self.written(territory, None, None));
        }
        if modifier.is_some() {
            order.push(self.written(None, None, modifier));
        }
        order.push(self.language.clone());
        order
    }

    /// The locale's language tag of RFC 5646: `language-REGION` -- the
    /// territory written after a hyphen, the codeset dropped (`fr_FR.UTF-8`
    /// is `fr-FR`) -- or the language alone; none for an untranslated
    /// locale, which names no language.
    ///
    /// # Errors
    ///
    /// [`Error::Modifier`] for a locale with a modifier (`sr_RS@latin`): a
    /// script or variant subtag would say it, which the project's language
    /// tags do not take; [`Error::Untagged`] for a language or territory
    /// no such tag writes (`x-test`, `de_de`).
    pub fn tag(&self) -> Result<Option<String>, Error> {
        if self.untranslated() {
            return Ok(None);
        }
        if let Some(modifier) = &self.modifier {
            return Err(Error::Modifier {
                name: self.to_string(),
                modifier: modifier.clone(),
            });
        }
        let language = (2..=3).contains(&self.language.len())
            && self.language.bytes().all(|byte| byte.is_ascii_lowercase());
        let region = self.territory.as_deref().is_none_or(|territory| {
            let bytes = territory.as_bytes();
            (bytes.len() == 2 && bytes.iter().all(u8::is_ascii_uppercase))
                || (bytes.len() == 3 && bytes.iter().all(u8::is_ascii_digit))
        });
        if !language || !region {
            return Err(Error::Untagged {
                name: self.to_string(),
            });
        }
        Ok(Some(match &self.territory {
            Some(territory) => format!("{}-{territory}", self.language),
            None => self.language.clone(),
        }))
    }

    /// The language with the parts given, each after its separator.
    fn written(
        &self,
        territory: Option<&str>,
        codeset: Option<&str>,
        modifier: Option<&str>,
    ) -> String {
        let mut name = self.language.clone();
        for (separator, part) in [('_', territory), ('.', codeset), ('@', modifier)] {
            if let Some(part) = part {
                name.push(separator);
                name.push_str(part);
            }
        }
        name
    }
}

impl fmt::Display for Locale {
    /// The name, as it was read.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written(
            self.territory.as_deref(),
            self.codeset.as_deref(),
            self.modifier.as_deref(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BESIDE_LANG, COMMAND_LINE, Error, Locale, Part, normalized, read};

    fn locale(name: &str) -> Locale {
        read(name).unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification (glibc's
    /// `locale/categories.def`, GNU gettext's `LANGUAGE`).
    #[test]
    fn the_variables_beside_lang_are_every_category_all_of_them_and_the_languages() {
        // The command line's locale is the C library's built-in one in
        // UTF-8: its language C, never ASCII's C.
        assert_eq!(COMMAND_LINE, "C.UTF-8");
        assert_eq!(locale(COMMAND_LINE).language(), "C");
        assert!(locale(COMMAND_LINE).untranslated());
        let categories: Vec<&str> = BESIDE_LANG
            .iter()
            .copied()
            .filter(|name| name.starts_with("LC_") && *name != "LC_ALL")
            .collect();
        assert_eq!(categories.len(), 12, "{categories:?}");
        for name in ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LC_TIME", "LC_NUMERIC"] {
            assert!(BESIDE_LANG.contains(&name), "{name}");
        }
        let mut sorted = BESIDE_LANG.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), BESIDE_LANG.len(), "a name twice");
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification (XPG's
    /// syntax, as `_nl_explode_name` takes it apart).
    #[test]
    fn a_name_is_taken_apart_as_xpg_writes_it() {
        let whole = locale("sr_RS.UTF-8@latin");
        assert_eq!(
            (
                whole.language(),
                whole.territory(),
                whole.codeset(),
                whole.modifier()
            ),
            ("sr", Some("RS"), Some("UTF-8"), Some("latin"))
        );
        let bare = locale("de");
        assert_eq!(
            (
                bare.language(),
                bare.territory(),
                bare.codeset(),
                bare.modifier()
            ),
            ("de", None, None, None)
        );
        assert_eq!(locale("es_419").territory(), Some("419"));
        // A hyphen, a digit and a letter beyond ASCII are a part's, as the
        // Desktop Entry Specification's readers take them in a key.
        for name in [
            "sr_RS.UTF-8@latin",
            "de",
            "C.UTF-8",
            "ca_ES@valencia",
            "x-test",
            "zh-TW",
            "d3_DE",
            "sr@ijekavian-latin",
            "\u{e9}_\u{c9}",
        ] {
            assert_eq!(locale(name).to_string(), name);
        }
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- each part
    /// empty, each with a character it may not hold, and a modifier before
    /// the codeset. Oracle: the grammar.
    #[test]
    fn a_name_with_a_part_that_is_none_is_refused_naming_the_part() {
        let cases: [(&str, Part); 10] = [
            ("", Part::Language),
            (".UTF-8", Part::Language),
            ("de DE.UTF-8", Part::Language),
            ("d+_DE", Part::Language),
            ("de_", Part::Territory),
            ("de_D E", Part::Territory),
            ("de_DE.", Part::Codeset),
            ("de_DE.UTF 8", Part::Codeset),
            ("sr_RS.UTF-8@", Part::Modifier),
            // The C library reads the modifier to the end of the name.
            ("sr_RS@latin.UTF-8", Part::Modifier),
        ];
        for (name, part) in cases {
            assert_eq!(
                read(name),
                Err(Error::Malformed {
                    name: name.to_owned(),
                    part
                }),
                "{name:?}"
            );
        }
        assert_eq!(
            Error::Malformed {
                name: "de_".to_owned(),
                part: Part::Territory
            }
            .to_string(),
            "\"de_\" is no locale's name: its territory is empty or holds a character it may not"
        );
        assert_eq!(
            [
                Part::Language,
                Part::Territory,
                Part::Codeset,
                Part::Modifier
            ]
            .map(Part::word),
            ["language", "territory", "codeset", "modifier"]
        );
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_codeset_is_normalised_as_the_c_library_normalises_it() {
        assert_eq!(normalized("UTF-8"), "utf8");
        assert_eq!(normalized("utf8"), "utf8");
        assert_eq!(normalized("8859-1"), "iso88591");
        assert_eq!(normalized("ISO-8859-15"), "iso885915");
    }

    /// Verifies: R9.5. Technique: partition -- the names by which parts
    /// they have. Oracle: gettext's lookup order (`l10nflist.c`).
    #[test]
    fn a_locale_is_looked_up_from_its_whole_name_to_its_language() {
        let cases: [(&str, &[&str]); 9] = [
            (
                "de_DE.UTF-8",
                &[
                    "de_DE.UTF-8",
                    "de_DE.utf8",
                    "de_DE",
                    "de.UTF-8",
                    "de.utf8",
                    "de",
                ],
            ),
            ("de_AT.utf8", &["de_AT.utf8", "de_AT", "de.utf8", "de"]),
            ("pt_BR", &["pt_BR", "pt"]),
            ("de", &["de"]),
            ("sr_RS@latin", &["sr_RS@latin", "sr@latin", "sr_RS", "sr"]),
            (
                "ca_ES.UTF-8@valencia",
                &[
                    "ca_ES.UTF-8@valencia",
                    "ca_ES.utf8@valencia",
                    "ca_ES@valencia",
                    "ca.UTF-8@valencia",
                    "ca.utf8@valencia",
                    "ca@valencia",
                    "ca_ES.UTF-8",
                    "ca_ES.utf8",
                    "ca_ES",
                    "ca.UTF-8",
                    "ca.utf8",
                    "ca",
                ],
            ),
            // C with a codeset is C: glibc translates nothing there, a
            // catalogue under C.UTF-8/ untouched (norms-r14, run1).
            ("C.UTF-8", &[]),
            ("C", &[]),
            ("POSIX", &[]),
        ];
        for (name, expected) in cases {
            assert_eq!(locale(name).lookup_order(), expected, "{name}");
        }
    }

    /// Verifies: R9.5. Technique: decision table -- language C or POSIX,
    /// with and without a territory, codeset or modifier. Oracle: glibc
    /// 2.41's `gettext`, measured (norms-r14 locale-summary 5).
    #[test]
    fn c_and_posix_with_any_codeset_are_untranslated() {
        for name in ["C", "POSIX", "C.UTF-8", "C.utf8", "POSIX.UTF-8"] {
            assert!(locale(name).untranslated(), "{name}");
        }
        for name in ["de", "de_DE.UTF-8", "Ca", "C_DE"] {
            assert!(!locale(name).untranslated(), "{name}");
        }
    }

    /// Verifies: R9.5. Technique: partition -- the names by which of the
    /// territory and the modifier they have. Oracle: the Desktop Entry
    /// Specification, "Localized values for keys".
    #[test]
    fn a_desktop_entry_s_keys_are_matched_in_the_specification_s_order() {
        let cases: [(&str, &[&str]); 4] = [
            (
                "sr_RS.UTF-8@latin",
                &["sr_RS@latin", "sr_RS", "sr@latin", "sr"],
            ),
            ("de_DE.UTF-8", &["de_DE", "de"]),
            ("ca@valencia", &["ca@valencia", "ca"]),
            ("fr.UTF-8", &["fr"]),
        ];
        for (name, expected) in cases {
            assert_eq!(locale(name).desktop_entry_order(), expected, "{name}");
        }
    }

    /// Verifies: R9.5. Technique: exhaustive over decision 0413 point 8's
    /// table, and a modifier and C. Oracle: RFC 5646's forms, held to the
    /// project's one predicate of a language tag (`is_language_tag`).
    #[test]
    fn every_language_and_region_of_the_table_gives_a_tag_of_rfc_5646() {
        // Decision 0413 point 8's rows: the languages as the desktop keeps
        // them, the regions as the decision writes them (2026-12-27).
        let languages = crate::languages::LANGUAGES.map(|language| language.code);
        let regions = [
            "en_AG", "en_AU", "en_BW", "en_CA", "en_GB", "en_HK", "en_IE", "en_IN", "en_NG",
            "en_NZ", "en_PH", "en_SC", "en_SG", "en_US", "en_ZA", "en_ZM", "en_ZW", "de_AT",
            "de_BE", "de_CH", "de_DE", "de_LI", "de_LU", "fr_BE", "fr_CA", "fr_CH", "fr_FR",
            "fr_LU", "es_AR", "es_BO", "es_CL", "es_CO", "es_CR", "es_CU", "es_DO", "es_EC",
            "es_ES", "es_GT", "es_HN", "es_MX", "es_NI", "es_PA", "es_PE", "es_PR", "es_PY",
            "es_SV", "es_UY", "es_VE", "pt_BR", "pt_PT", "it_CH", "it_IT", "nl_AW", "nl_BE",
            "nl_NL", "da_DK", "sv_FI", "sv_SE", "nb_NO", "fi_FI", "pl_PL", "cs_CZ", "hu_HU",
            "ro_RO", "sl_SI", "sk_SK", "uk_UA", "el_CY", "el_GR", "bg_BG", "lt_LT", "lv_LV",
            "hr_HR", "et_EE",
        ];
        assert_eq!((languages.len(), regions.len()), (25, 74));
        let names = languages
            .iter()
            .map(|language| (*language).to_owned())
            .chain(regions.iter().map(|region| format!("{region}.UTF-8")));
        for name in names {
            let tag = locale(&name)
                .tag()
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
                .unwrap_or_else(|| panic!("{name} has a tag"));
            assert!(atomos_doc_model::is_language_tag(&tag), "{name}: {tag}");
            assert_eq!(
                tag,
                name.split('.').next().unwrap_or_default().replace('_', "-")
            );
        }
        assert_eq!(locale("fr_FR.UTF-8").tag(), Ok(Some("fr-FR".to_owned())));
        assert_eq!(locale("C.UTF-8").tag(), Ok(None));
        assert_eq!(locale("POSIX").tag(), Ok(None));
        // A part read that no tag writes; the predicate refuses each too.
        for name in [
            "x-test", "d_DE", "deutsch", "de_de", "de_D", "es_41", "de_DE1",
        ] {
            assert_eq!(
                locale(name).tag(),
                Err(Error::Untagged {
                    name: name.to_owned()
                }),
                "{name}"
            );
            assert!(
                !atomos_doc_model::is_language_tag(&name.replace('_', "-")),
                "{name}"
            );
        }
        assert_eq!(
            Error::Untagged {
                name: "x-test".to_owned()
            }
            .to_string(),
            "the locale \"x-test\" names no language tag here: its language or territory is not one RFC 5646 writes"
        );
        assert_eq!(
            locale("sr_RS.UTF-8@latin").tag(),
            Err(Error::Modifier {
                name: "sr_RS.UTF-8@latin".to_owned(),
                modifier: "latin".to_owned()
            })
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.5. Technique: property-based -- any name of the
        /// grammar's characters. Oracle: the reader's contract: a name read
        /// is written back as given, and anything else is refused, never a
        /// panic.
        #[test]
        fn a_name_read_is_written_back_as_it_was_given(name in "[A-Za-z0-9_.@ -]{0,24}") {
            if let Ok(read) = read(&name) {
                prop_assert_eq!(read.to_string(), name);
                let order = read.lookup_order();
                prop_assert!(order.is_empty() || order.last() == Some(&read.language().to_owned()));
            }
        }
    }
}
