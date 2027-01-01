// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where the C library looks a locale's catalogue up: the directories under
//! `/usr/share/locale` it tries, in its order (`_nl_find_domain`,
//! `explodename.c` and `l10nflist.c` of GNU gettext and glibc); the
//! variables of an environment that choose a locale; and the command
//! line's locale, which every command-line session is given.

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

/// The language of the locale `locale`, the part of its name before a
/// territory, a codeset or a modifier (XPG's syntax): `de` of `de_DE.UTF-8`,
/// `C` of `C.UTF-8`.
#[must_use]
pub fn language(locale: &str) -> &str {
    Parts::of(locale).language
}

/// The parts of a locale's name, `language[_territory][.codeset][@modifier]`
/// (XPG's syntax), as `_nl_explode_name` takes it apart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parts<'a> {
    language: &'a str,
    territory: Option<&'a str>,
    codeset: Option<&'a str>,
    modifier: Option<&'a str>,
}

impl<'a> Parts<'a> {
    fn of(name: &'a str) -> Self {
        let (name, modifier) = match name.split_once('@') {
            Some((name, modifier)) => (name, Some(modifier)),
            None => (name, None),
        };
        let (name, codeset) = match name.split_once('.') {
            Some((name, codeset)) => (name, Some(codeset)),
            None => (name, None),
        };
        let (language, territory) = match name.split_once('_') {
            Some((language, territory)) => (language, Some(territory)),
            None => (name, None),
        };
        Self {
            language,
            territory,
            codeset,
            modifier,
        }
    }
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

/// The names of the directories the C library looks a catalogue up in for
/// the locale `locale` (`LC_MESSAGES`, as `LANG` or `LC_ALL` names it), the
/// most particular first: each with the parts of the name it keeps -- the
/// modifier, the territory, the codeset as written or normalised, in that
/// order of weight -- and each part left off in turn, down to the language
/// alone; the codeset normalised only where that differs from how it is
/// written, and never both forms at once. `de_AT.UTF-8` is looked up in
/// `de_AT.UTF-8`, `de_AT.utf8`, `de_AT`, `de.UTF-8`, `de.utf8` and `de`.
/// A message the first catalogue there does not hold is looked for in the
/// next, as `dcigettext.c` walks the successors.
///
/// None for the C locale and POSIX's, whose messages are their originals,
/// and none for no name. Neither `LANGUAGE`, a list of languages a
/// person's environment may set, nor the aliases of `locale.alias` are
/// read: the claims name the configuration's locale, as `/etc/locale.conf`
/// writes it for every session.
#[must_use]
pub fn lookup_order(locale: &str) -> Vec<String> {
    if locale.is_empty() || locale == "C" || locale == "POSIX" {
        return Vec::new();
    }
    let parts = Parts::of(locale);
    let normalized = parts
        .codeset
        .map(normalized)
        .filter(|normal| Some(normal.as_str()) != parts.codeset);
    // The parts a name may keep, by their weight in glibc's mask: the
    // modifier 8, the territory 4, the codeset 2, its normalised form 1.
    let mut order = Vec::new();
    for mask in (0_u8..16).rev() {
        let modifier = parts.modifier.filter(|_| mask & 8 != 0);
        let territory = parts.territory.filter(|_| mask & 4 != 0);
        let codeset = match (mask & 2 != 0, mask & 1 != 0) {
            (true, true) => continue,
            (true, false) => match parts.codeset {
                Some(codeset) => Some(codeset),
                None => continue,
            },
            (false, true) => match &normalized {
                Some(normal) => Some(normal.as_str()),
                None => continue,
            },
            (false, false) => None,
        };
        if (mask & 8 != 0 && modifier.is_none()) || (mask & 4 != 0 && territory.is_none()) {
            continue;
        }
        let mut name = parts.language.to_owned();
        for (separator, part) in [('_', territory), ('.', codeset), ('@', modifier)] {
            if let Some(part) = part {
                name.push(separator);
                name.push_str(part);
            }
        }
        order.push(name);
    }
    order
}

#[cfg(test)]
mod tests {
    use super::{BESIDE_LANG, COMMAND_LINE, Parts, language, lookup_order, normalized};

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_locale_s_language_is_the_part_of_its_name_before_the_rest() {
        for (locale, expected) in [
            ("de_DE.UTF-8", "de"),
            ("sr_RS.UTF-8@latin", "sr"),
            ("pt_BR", "pt"),
            ("C.UTF-8", "C"),
            ("POSIX", "POSIX"),
            ("en", "en"),
        ] {
            assert_eq!(language(locale), expected, "{locale}");
        }
    }

    /// Verifies: R9.5. Technique: partition. Oracle: specification (glibc's
    /// `locale/categories.def`, GNU gettext's `LANGUAGE`).
    #[test]
    fn the_variables_beside_lang_are_every_category_all_of_them_and_the_languages() {
        // The command line's locale is the C library's built-in one in
        // UTF-8: its language C, never ASCII's C.
        assert_eq!(COMMAND_LINE, "C.UTF-8");
        assert_eq!(language(COMMAND_LINE), "C");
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

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_taken_apart_as_xpg_writes_it() {
        assert_eq!(
            Parts::of("sr_RS.UTF-8@latin"),
            Parts {
                language: "sr",
                territory: Some("RS"),
                codeset: Some("UTF-8"),
                modifier: Some("latin"),
            }
        );
        assert_eq!(
            Parts::of("de"),
            Parts {
                language: "de",
                territory: None,
                codeset: None,
                modifier: None,
            }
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

    /// Verifies: R9.5. Technique: partition. Oracle: specification.
    #[test]
    fn a_locale_is_looked_up_from_its_whole_name_to_its_language() {
        // The claims' oracle, gettext's lookup order,
        // a partition of the names by which parts they have.
        let cases: [(&str, &[&str]); 8] = [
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
            ("C.UTF-8", &["C.UTF-8", "C.utf8", "C"]),
            ("C", &[]),
        ];
        for (locale, expected) in cases {
            assert_eq!(lookup_order(locale), expected, "{locale}");
        }
        assert_eq!(lookup_order("POSIX"), Vec::<String>::new());
        assert_eq!(lookup_order(""), Vec::<String>::new());
    }
}
