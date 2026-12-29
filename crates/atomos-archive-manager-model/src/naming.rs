// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window.c`, `src/glib-utils.c`, `src/file-utils.c`; ported
//! to Rust, without GLib's collation keys.
//!
//! Names as a person meets them: the order of a list (upstream sorted by
//! `g_utf8_collate_key_for_filename`, so that `file2` comes before
//! `file10`), the search's match, and the check of a new name typed for an
//! entry (`src/fr-window.c`'s `valid_name`).

use std::cmp::Ordering;

use atomos_archive::name::{Name, Refusal};
use atomos_matching::{Candidate, Pattern};

/// The order of two names for a list: case and accents of letters aside
/// first, runs of digits by their value, then the names as written so that
/// no two different names are equal.
#[must_use]
pub fn compare(one: &str, other: &str) -> Ordering {
    natural(one, other).then_with(|| one.cmp(other))
}

/// The natural order of two names, letters compared by their lower case.
fn natural(one: &str, other: &str) -> Ordering {
    let mut left = one.chars().peekable();
    let mut right = other.chars().peekable();
    loop {
        match (left.peek().copied(), right.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) if a.is_ascii_digit() && b.is_ascii_digit() => {
                let a_digits = digits(&mut left);
                let b_digits = digits(&mut right);
                let order = value_order(&a_digits, &b_digits);
                if order != Ordering::Equal {
                    return order;
                }
            }
            (Some(a), Some(b)) => {
                let order = a.to_lowercase().cmp(b.to_lowercase());
                if order != Ordering::Equal {
                    return order;
                }
                left.next();
                right.next();
            }
        }
    }
}

/// The run of ASCII digits at the start of `characters`, taken from it.
fn digits(characters: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut run = String::new();
    while let Some(digit) = characters.next_if(char::is_ascii_digit) {
        run.push(digit);
    }
    run
}

/// The order of two runs of digits by their value, of any length: leading
/// zeros aside, the longer is the larger.
fn value_order(one: &str, other: &str) -> Ordering {
    let one = one.trim_start_matches('0');
    let other = other.trim_start_matches('0');
    one.len().cmp(&other.len()).then_with(|| one.cmp(other))
}

/// Whether `name` holds what the person searches for: every word of
/// `query` contained in it, by the desktop's one matching (decision 0205)
/// -- case, accents and compatibility forms aside, so that `strasse` finds
/// `Stra\u{DF}e.txt` and `cafe` finds `Caf\u{E9}.odt`. A query with no
/// word, empty or blank, holds back no name.
#[must_use]
pub fn matches(name: &str, query: &str) -> bool {
    Pattern::new(query).is_none_or(|pattern| pattern.contained(&Candidate::new(name)).is_some())
}

/// Whether `name` matches one of `patterns`, the "Files:" field of the
/// extract and delete dialogs: patterns parted by `;`, each a run of text
/// and `*`, found anywhere in the name, case aside -- upstream's
/// `_g_regexp_split_from_patterns`, `src/glib-utils.c:663-708`, which made
/// `*` into `.*` and matched without anchors, caselessly. Upstream left
/// every other character to the regular expression, so that `a+b` matched
/// `aab` and a pattern that was no expression ended the list; here every
/// other character is itself. An empty pattern matches nothing. Case is
/// set aside as upstream's caseless expression did, by lowercasing both,
/// not by the desktop's folding (decision 0205), which would set accents
/// aside too; the pattern is matched by the one matcher of shell patterns
/// (`atomos_fnmatch`), each run between the stars taken as itself.
#[must_use]
pub fn matches_patterns(name: &str, patterns: &str) -> bool {
    let name = name.to_lowercase();
    patterns
        .split(';')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .any(|pattern| {
            let runs: Vec<String> = pattern
                .to_lowercase()
                .split('*')
                .map(atomos_fnmatch::literal)
                .collect();
            let unanchored = format!("*{}*", runs.join("*"));
            atomos_fnmatch::matches(&unanchored, &name, atomos_fnmatch::Flags::NONE)
        })
}

/// Whether `name` is a name a person may give an entry: one component, as
/// an entry's name is made of one ([`Name::child`]) -- not empty, not `.`
/// or `..`, without a zero byte or `/`.
///
/// # Errors
///
/// The [`Refusal`] of a name that is none.
pub(crate) fn checked(name: &str) -> Result<(), Refusal> {
    Name::root().child(name.as_bytes()).map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use atomos_archive::name::Refusal;

    use super::{checked, compare, matches, matches_patterns};

    #[test]
    fn patterns_match_anywhere_case_aside_and_only_as_written() {
        assert!(matches_patterns("Report.TXT", "*.txt"));
        assert!(matches_patterns("a.txt.bak", "*.txt"));
        assert!(matches_patterns("notes", "*.txt; not"));
        assert!(matches_patterns("anything", "*"));
        assert!(!matches_patterns("aab", "a+b"));
        assert!(matches_patterns("a+b", "a+b"));
        assert!(!matches_patterns("a.txt", ""));
        assert!(!matches_patterns("a.txt", " ; "));
        assert!(!matches_patterns("photo.png", "*.txt;*.md"));
        assert!(matches_patterns("photo.png", "p*o*g"));
        assert!(!matches_patterns("photo.png", "g*p"));
    }

    #[test]
    fn names_sort_naturally_and_never_tie() {
        let mut names = vec![
            "file10", "File2", "file2", "a", "file02", "B", "file", "10", "9",
        ];
        names.sort_by(|one, other| compare(one, other));
        assert_eq!(
            names,
            [
                "9", "10", "a", "B", "file", "File2", "file02", "file2", "file10"
            ]
        );
        assert_eq!(compare("x", "x"), Ordering::Equal);
        assert_eq!(compare("ab", "a"), Ordering::Greater);
    }

    #[test]
    fn a_search_matches_case_accents_and_words_aside() {
        assert!(matches("Report.PDF", "report.p"));
        assert!(!matches("Report.PDF", "summary"));
        assert!(matches("Stra\u{DF}e.txt", "STRASSE"));
        assert!(matches("Caf\u{E9} menu.odt", "menu cafe"));
        assert!(!matches("Caf\u{E9} menu.odt", "menu tea"));
        // Scattered letters are no match: a word is contained whole.
        assert!(!matches("Report.PDF", "rpt"));
        // A query with no word holds back nothing.
        assert!(matches("Report.PDF", ""));
        assert!(matches("Report.PDF", "  "));
    }

    #[test]
    fn a_new_name_is_one_component() {
        assert_eq!(checked("notes.txt"), Ok(()));
        assert_eq!(checked(""), Err(Refusal::Empty));
        assert_eq!(checked("."), Err(Refusal::Empty));
        assert_eq!(checked(".."), Err(Refusal::Parent));
        assert_eq!(checked("a/b"), Err(Refusal::Separator));
        assert_eq!(checked("a\0b"), Err(Refusal::Nul));
    }
}
