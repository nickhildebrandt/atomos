// SPDX-License-Identifier: Apache-2.0

//! An app's desktop entry with its translations merged in, as GNU gettext's
//! `msgfmt --desktop` merges them -- written by atomos's own code, since no
//! build of atomos's runs a program (§3, decision 0105), and held to
//! `msgfmt` byte for byte by an oracle test.
//!
//! What `msgfmt` 0.23 does, read from its output (the oracle holds the
//! rest):
//!
//! - **Every key line** `Key = value` is written `Key=value`: the key's
//!   trailing blanks and the value's leading ones dropped, the value as it
//!   was written. Every other line -- a group header, a comment, a blank
//!   line -- is copied as it is.
//! - **A translatable key** -- [`KEYS`], the Desktop Entry Specification's
//!   localestrings `xgettext` extracts -- is looked up by its value,
//!   unescaped, in each language's catalogue, in the order `LINGUAS` names
//!   the languages; each translation found, neither fuzzy nor empty, is
//!   written as `Key[language]=` before the key's own line, escaped.
//! - **Escaping** is the specification's: a newline `\n`, a carriage
//!   return `\r`, a backslash `\\`, and a blank that begins the value --
//!   a space `\s`, a tab `\t`; a tab or a space within it is written as it
//!   is. In a list (`Keywords`), a backslash before `;` stays as it is: it
//!   escapes the separator.

use std::fmt::Write as _;

use atomos_gettext::Catalogue;

/// The keys whose values are translated: the localestrings of the Desktop
/// Entry Specification that `xgettext` extracts, and `msgfmt --desktop`
/// merges, by default.
pub(super) const KEYS: [&str; 4] = ["Name", "GenericName", "Comment", "Keywords"];

/// The key whose value is a list of strings, each closed by `;`.
const LIST: &str = "Keywords";

/// The entry `template` with every translation of `languages` merged in:
/// each language by its code, with its catalogue, in the order given.
pub(super) fn merged(template: &str, languages: &[(String, Catalogue)]) -> String {
    let mut out = String::with_capacity(template.len());
    for line in template.split_inclusive('\n') {
        let (text, end) = line
            .strip_suffix('\n')
            .map_or((line, ""), |text| (text, "\n"));
        let Some((key, value)) = key_line(text) else {
            out.push_str(line);
            continue;
        };
        if KEYS.contains(&key) && !value.is_empty() {
            let original = unescaped(value);
            for (language, catalogue) in languages {
                if let Some(translation) = translated(catalogue, &original) {
                    let _ = writeln!(
                        out,
                        "{key}[{language}]={}",
                        escaped(translation, key == LIST)
                    );
                }
            }
        }
        let _ = write!(out, "{key}={value}{end}");
    }
    out
}

/// A line's key and value where it is a key line: neither a comment nor a
/// group header, with `=` in it.
fn key_line(text: &str) -> Option<(&str, &str)> {
    if text.starts_with('#') || text.starts_with('[') {
        return None;
    }
    let (key, value) = text.split_once('=')?;
    Some((
        key.trim_end_matches([' ', '\t']),
        value.trim_start_matches([' ', '\t']),
    ))
}

/// The translation of `original` in `catalogue`: an entry without a context
/// whose identifier it is, neither fuzzy nor empty.
fn translated<'a>(catalogue: &'a Catalogue, original: &str) -> Option<&'a str> {
    catalogue
        .entries
        .iter()
        .find(|entry| entry.context.is_none() && entry.identifier == original)
        .filter(|entry| !entry.fuzzy)
        .and_then(|entry| entry.translations.first())
        .map(String::as_str)
        .filter(|translation| !translation.is_empty())
}

/// A value as the specification reads it: `\s`, `\n`, `\t`, `\r` and `\\`
/// unescaped, and any other backslash -- the list separator's `\;` among
/// them -- kept with what follows it, as the catalogue's original has it.
fn unescaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match characters.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            // `\\`, and a backslash that ends the value.
            Some('\\') | None => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// A translation written as a value: see the module's escaping.
fn escaped(translation: &str, list: bool) -> String {
    let mut out = String::with_capacity(translation.len());
    let mut characters = translation.chars().peekable();
    let mut first = true;
    while let Some(character) = characters.next() {
        match character {
            ' ' if first => out.push_str("\\s"),
            '\t' if first => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' if list && characters.peek() == Some(&';') => {
                out.push_str("\\;");
                characters.next();
            }
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
        first = false;
    }
    out
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{Catalogue, Entry};

    use super::{escaped, merged, unescaped};

    fn catalogue(entries: &[(&str, &str, bool)]) -> Catalogue {
        Catalogue {
            entries: entries
                .iter()
                .map(|&(identifier, translation, fuzzy)| Entry {
                    identifier: identifier.to_owned(),
                    translations: vec![translation.to_owned()],
                    fuzzy,
                    ..Entry::default()
                })
                .collect(),
        }
    }

    #[test]
    fn each_translatable_key_gains_its_languages_before_it_in_their_order() {
        let template = "# a comment\n[Desktop Entry]\n\nName=Calculator\nComment = Count\n\
                        Keywords=sum;add\\;more;\nExec=atomos-calculator\nIcon=Calculator\n";
        let german = catalogue(&[
            ("Calculator", "Rechner", false),
            ("Count", "Z\u{e4}hlen", true),
            ("sum;add\\;more;", "Summe;mehr\\;dazu;", false),
            ("Calculator ", "unused", false),
        ]);
        let french = catalogue(&[("Calculator", "Calculatrice", false), ("Count", "", false)]);
        let languages = [("fr".to_owned(), french), ("de".to_owned(), german)];
        assert_eq!(
            merged(template, &languages),
            "# a comment\n[Desktop Entry]\n\nName[fr]=Calculatrice\nName[de]=Rechner\n\
             Name=Calculator\nComment=Count\nKeywords[de]=Summe;mehr\\;dazu;\n\
             Keywords=sum;add\\;more;\nExec=atomos-calculator\nIcon=Calculator\n"
        );
    }

    #[test]
    fn a_key_line_is_written_trimmed_and_a_line_without_a_key_as_it_is() {
        assert_eq!(
            merged(
                "X-Other = x \nno key here\nName=\n[Group]",
                &[("de".to_owned(), catalogue(&[("", "header", false)]))]
            ),
            "X-Other=x \nno key here\nName=\n[Group]"
        );
        // The last line without its newline keeps none.
        assert_eq!(merged("Name=a", &[]), "Name=a");
    }

    #[test]
    fn a_value_is_unescaped_as_the_specification_reads_it() {
        assert_eq!(unescaped("a\\sb\\nc\\td\\re\\\\f"), "a b\nc\td\re\\f");
        assert_eq!(unescaped("k;l\\;m;"), "k;l\\;m;");
        assert_eq!(unescaped("end\\"), "end\\");
    }

    #[test]
    fn a_translation_is_escaped_as_msgfmt_escapes_it() {
        assert_eq!(
            escaped(" lead\ttab\nnl\\back ", false),
            "\\slead\ttab\\nnl\\\\back "
        );
        assert_eq!(escaped("\tlead\r\\;x", false), "\\tlead\\r\\\\;x");
        assert_eq!(escaped("K\\a;L\\;M;", true), "K\\\\a;L\\;M;");
        assert_eq!(escaped("", true), "");
    }
}
