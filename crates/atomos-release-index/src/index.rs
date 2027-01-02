// SPDX-License-Identifier: Apache-2.0

//! The index's text: what a line holds at one version, and until when.
//!
//! ```text
//! atomos release index
//! line <line>
//! version <version>
//! expires <seconds>
//! recipe <name> <upstream version> <released> <kept under> <sha256>
//! ...
//! ```
//!
//! Each number is C2SP's decimal (no sign, no leading zero), each moment
//! seconds since 1970, each digest lower-case hexadecimal: `kept under`
//! the 32 bytes of the key the recipe's build is kept under
//! (`atomos_recipe::key::Key::digest`), `sha256` its result's output digest
//! (`atomos_recipe::artefact::Artefact::output`). The recipes follow in the order of their names,
//! each once, one at least. Read strictly, in the one form [`Index::text`]
//! writes, so that one index has one text and one SHA-512.

use std::collections::BTreeMap;

use atomos_ledger::decimal;

use crate::Word;

/// The index's first line: what the note is.
pub const HEADER: &str = "atomos release index";

/// A recipe's line's word.
const RECIPE: &str = "recipe";

/// What a line holds at one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    line: Word,
    version: u64,
    expires: u64,
    recipes: BTreeMap<Word, Entry>,
}

/// A recipe as the index holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its upstream version.
    pub version: Word,
    /// The moment its project signed that release, in seconds since 1970:
    /// the recipe's own `SOURCE_DATE_EPOCH`.
    pub released: u64,
    /// The key the recipe's build is kept under
    /// (`atomos_recipe::key::Key::digest`).
    pub kept_under: [u8; 32],
    /// Its result's SHA-256: the output digest of its artefact
    /// (`atomos_recipe::artefact::Artefact::output`).
    pub sha256: [u8; 32],
}

/// A change between two indexes of a line: a recipe in either as another
/// entry -- another version, or the same version built anew, its key or its
/// result's digest another -- or in one alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The recipe's name.
    pub name: Word,
    /// Its entry in the index pinned, where it is in it.
    pub pinned: Option<Entry>,
    /// Its entry in the newest, where it is in it.
    pub newest: Option<Entry>,
}

atomos_error::error! {
    /// Why a text is not an index.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// A line is not what the index writes there.
        #[error("the index's line {line:?} is not its {what}")]
        Line {
            /// The line.
            line: String,
            /// What it should be.
            what: &'static str,
        },
        /// A recipe is not after the one before it in the order of names.
        #[error("the index names the recipe {name} out of the order of names, or twice")]
        Order {
            /// The recipe's name.
            name: String,
        },
        /// It names no recipe.
        #[error("the index names no recipe")]
        Empty,
    }
}

impl Index {
    /// The index of `line` at `version`, expiring at `expires`, holding
    /// `recipes`: none where it would hold no recipe.
    #[must_use]
    pub fn new(
        line: Word,
        version: u64,
        expires: u64,
        recipes: BTreeMap<Word, Entry>,
    ) -> Option<Self> {
        (!recipes.is_empty()).then_some(Self {
            line,
            version,
            expires,
            recipes,
        })
    }

    /// The line it is of.
    #[must_use]
    pub fn line(&self) -> &Word {
        &self.line
    }

    /// Its version: one above the line's index before it.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// When it expires, in seconds since 1970: from then on no reader takes
    /// it as the newest.
    #[must_use]
    pub fn expires(&self) -> u64 {
        self.expires
    }

    /// Its recipes, by name.
    #[must_use]
    pub fn recipes(&self) -> &BTreeMap<Word, Entry> {
        &self.recipes
    }

    /// Its date, in seconds since 1970: the newest moment a recipe of it was
    /// released. It is the `SOURCE_DATE_EPOCH` of a base built from it --
    /// derived from what it holds, so that an index signed again for its
    /// expiry alone keeps its date, and two of the same recipes one date.
    #[must_use]
    pub fn date(&self) -> u64 {
        self.recipes
            .values()
            .map(|entry| entry.released)
            .max()
            .unwrap_or_default()
    }

    /// What changed from this index, pinned, to `newest`, where `newest` is
    /// the same line's at a higher version: then this one is behind, and
    /// every recipe whose entry differs, or that is in one alone, is named.
    /// None where it is not behind -- `newest` of another line, or not
    /// higher; an index of the same entries at a higher version, signed
    /// again for its expiry, is behind with no change named.
    #[must_use]
    pub fn behind(&self, newest: &Self) -> Option<Vec<Change>> {
        if newest.line != self.line || newest.version <= self.version {
            return None;
        }
        let names: std::collections::BTreeSet<&Word> =
            self.recipes.keys().chain(newest.recipes.keys()).collect();
        Some(
            names
                .into_iter()
                .filter_map(|name| {
                    let pinned = self.recipes.get(name);
                    let next = newest.recipes.get(name);
                    (pinned != next).then(|| Change {
                        name: name.clone(),
                        pinned: pinned.cloned(),
                        newest: next.cloned(),
                    })
                })
                .collect(),
        )
    }

    /// Its text, as its note carries it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{HEADER}\nline {}\nversion {}\nexpires {}\n",
            self.line, self.version, self.expires
        );
        for (name, entry) in &self.recipes {
            let line = [
                RECIPE.to_owned(),
                name.to_string(),
                entry.version.to_string(),
                entry.released.to_string(),
                atomos_hexadecimal::encode(entry.kept_under),
                atomos_hexadecimal::encode(entry.sha256),
            ]
            .join(" ");
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

/// The index `text` is, in the one form [`Index::text`] writes.
///
/// # Errors
///
/// [`Unread::Line`] where a line is not what the index writes there,
/// [`Unread::Order`] where a recipe is out of the order of names or named
/// twice, and [`Unread::Empty`] where it names none.
pub fn read(text: &str) -> Result<Index, Unread> {
    let mut lines = text.split('\n');
    let wrong = |line: &str, what| Unread::Line {
        line: line.to_owned(),
        what,
    };
    let first = lines.next().unwrap_or_default();
    if first != HEADER {
        return Err(wrong(first, "header"));
    }
    let mut field = |word: &str, what| {
        let line = lines.next().unwrap_or_default();
        line.strip_prefix(word)
            .and_then(|rest| rest.strip_prefix(' '))
            .map(str::to_owned)
            .ok_or_else(|| wrong(line, what))
    };
    let line = field("line", "line")?;
    let line = Word::new(&line).ok_or_else(|| wrong(&format!("line {line}"), "line"))?;
    let version = field("version", "version")?;
    let version =
        decimal::read(&version).ok_or_else(|| wrong(&format!("version {version}"), "version"))?;
    let expires = field("expires", "expiry")?;
    let expires =
        decimal::read(&expires).ok_or_else(|| wrong(&format!("expires {expires}"), "expiry"))?;
    let mut recipes = BTreeMap::new();
    let mut ended = false;
    for line in lines {
        if ended {
            return Err(wrong(line, "end"));
        }
        if line.is_empty() {
            ended = true;
            continue;
        }
        let (name, entry) = recipe(line).ok_or_else(|| wrong(line, "recipe"))?;
        if recipes.keys().next_back().is_some_and(|last| *last >= name) {
            return Err(Unread::Order {
                name: name.to_string(),
            });
        }
        recipes.insert(name, entry);
    }
    if !ended {
        return Err(wrong("", "end"));
    }
    Index::new(line, version, expires, recipes).ok_or(Unread::Empty)
}

/// A recipe's line: its word, then its name, version, moment, the key its
/// build is kept under and its result's digest.
fn recipe(line: &str) -> Option<(Word, Entry)> {
    let mut fields = line.split(' ');
    if fields.next() != Some(RECIPE) {
        return None;
    }
    let name = Word::new(fields.next()?)?;
    let version = Word::new(fields.next()?)?;
    let released = decimal::read(fields.next()?)?;
    let kept_under = atomos_hexadecimal::decode(fields.next()?).ok()?;
    let sha256 = atomos_hexadecimal::decode(fields.next()?).ok()?;
    fields.next().is_none().then_some((
        name,
        Entry {
            version,
            released,
            kept_under,
            sha256,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Entry, Index, Unread, read};
    use crate::Word;

    fn word(text: &str) -> Word {
        Word::new(text).expect("a word")
    }

    fn entry(version: &str, released: u64) -> Entry {
        Entry {
            version: word(version),
            released,
            kept_under: [1; 32],
            sha256: [2; 32],
        }
    }

    fn index(version: u64, recipes: &[(&str, &str, u64)]) -> Index {
        let recipes: BTreeMap<Word, Entry> = recipes
            .iter()
            .map(|(name, version, released)| (word(name), entry(version, *released)))
            .collect();
        Index::new(word("base"), version, 2_000_000_000, recipes).expect("an index")
    }

    /// Requirement: an index holds a recipe at least, and its text is one
    /// form. Technique: example from the format, read back. Oracle: the
    /// module's grammar.
    #[test]
    fn an_index_is_written_in_its_form_and_read_back() {
        let index = index(
            7,
            &[
                ("openssl", "3.5.10", 1_796_135_136),
                ("zlib-rs", "0.6.10", 1_797_362_165),
            ],
        );
        let ones = "01".repeat(32);
        let twos = "02".repeat(32);
        assert_eq!(
            index.text(),
            format!(
                "atomos release index\nline base\nversion 7\nexpires 2000000000\n\
                 recipe openssl 3.5.10 1796135136 {ones} {twos}\n\
                 recipe zlib-rs 0.6.10 1797362165 {ones} {twos}\n"
            )
        );
        assert_eq!(read(&index.text()), Ok(index.clone()));
        assert_eq!(
            (index.line().as_str(), index.version(), index.expires()),
            ("base", 7, 2_000_000_000)
        );
        assert_eq!(index.recipes().len(), 2);
        assert_eq!(Index::new(word("base"), 1, 1, BTreeMap::new()), None);
    }

    /// Requirement: an index is read in its one form alone. Technique:
    /// error guessing, one fault per text. Oracle: the refusal names what
    /// the line should be.
    #[test]
    fn a_text_of_any_other_form_is_refused_naming_its_line() {
        let good = index(1, &[("a", "1", 5), ("b", "1", 6)]).text();
        let refused = |text: &str| read(text).expect_err(text);
        let what = |text: &str| match refused(text) {
            Unread::Line { what, .. } => what,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            what(&good.replace("atomos release index", "atomos release timestamp")),
            "header"
        );
        assert_eq!(what(&good.replace("line base", "line  base")), "line");
        assert_eq!(what(&good.replace("line base", "lines base")), "line");
        assert_eq!(what(&good.replace("version 1", "version 01")), "version");
        assert_eq!(
            what(&good.replace("expires 2000000000", "expires -1")),
            "expiry"
        );
        assert_eq!(what(&good.replace("recipe a", "recipes a")), "recipe");
        assert_eq!(what(&good.replace(" 5 ", " 05 ")), "recipe");
        assert_eq!(
            what(&good.replacen(&"01".repeat(32), &"0A".repeat(32), 1)),
            "recipe"
        );
        assert_eq!(what(&format!("{good}extra\n")), "recipe");
        assert_eq!(what(&format!("{good}\nextra")), "end");
        assert_eq!(what(&format!("{good}\n")), "end");
        assert_eq!(what(good.trim_end_matches('\n')), "end");
        assert_eq!(
            what(&good.replace("\nrecipe b 1 6", " x\nrecipe b 1 6")),
            "recipe"
        );
        assert_eq!(what("atomos release index\n"), "line");
        assert_eq!(
            refused(&good.replace("recipe b 1 6", "recipe a 1 5")),
            Unread::Order {
                name: "a".to_owned()
            }
        );
        assert_eq!(
            refused(&good.replace("recipe a 1 5", "recipe z 1 5")),
            Unread::Order {
                name: "b".to_owned()
            }
        );
        assert_eq!(
            refused("atomos release index\nline base\nversion 1\nexpires 1\n"),
            Unread::Empty
        );
    }

    /// Requirement: the index's date is the newest release it holds.
    /// Technique: example. Oracle: the definition of [`Index::date`].
    #[test]
    fn the_date_is_the_newest_release_held() {
        assert_eq!(index(1, &[("a", "1", 9), ("b", "1", 4)]).date(), 9);
    }

    /// Requirement: Q-372's warning on the base line -- a pinned index is
    /// behind the same line's newer one, naming each recipe that differs.
    /// Technique: state-based, over the four kinds of change. Oracle: set
    /// difference of the two indexes' versions.
    #[test]
    fn a_pinned_index_is_behind_the_line_s_newer_one_naming_each_change() {
        let pinned = index(
            3,
            &[("a", "1", 1), ("b", "1", 1), ("c", "1", 1), ("e", "1", 1)],
        );
        let mut newest = index(
            5,
            &[("a", "1", 1), ("b", "2", 2), ("d", "1", 2), ("e", "1", 1)],
        );
        // e built anew at the same version: its result another.
        if let Some(rebuilt) = newest.recipes.get_mut(&word("e")) {
            rebuilt.sha256 = [9; 32];
        }
        let changes = pinned.behind(&newest).expect("behind");
        let named: Vec<(&str, Option<&str>, Option<&str>)> = changes
            .iter()
            .map(|change| {
                (
                    change.name.as_str(),
                    change.pinned.as_ref().map(|entry| entry.version.as_str()),
                    change.newest.as_ref().map(|entry| entry.version.as_str()),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("b", Some("1"), Some("2")),
                ("c", Some("1"), None),
                ("d", None, Some("1")),
                ("e", Some("1"), Some("1"))
            ]
        );
        assert_eq!(
            changes[3].newest.as_ref().map(|entry| entry.sha256),
            Some([9; 32])
        );
        assert_eq!(pinned.behind(&pinned), None);
        assert_eq!(newest.behind(&pinned), None);
        let mut other = newest.clone();
        other.line = word("other");
        assert_eq!(pinned.behind(&other), None);
        let resigned = index(
            4,
            &[("a", "1", 1), ("b", "1", 1), ("c", "1", 1), ("e", "1", 1)],
        );
        assert_eq!(pinned.behind(&resigned), Some(Vec::new()));
    }
}
