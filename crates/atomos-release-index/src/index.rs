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
//! pack <name> <variant> <version> <sha256> <length>
//! ...
//! ```
//!
//! Each number is C2SP's decimal (no sign, no leading zero), each moment
//! seconds since 1970, each digest lower-case hexadecimal: `kept under`
//! the 32 bytes of the key the recipe's build is kept under
//! (`atomos_recipe::key::Key::digest`), `sha256` its result's output digest
//! (`atomos_recipe::artefact::Artefact::output`). The recipes follow in the order of their names,
//! each once, one at least.
//!
//! Then the **packs** the release publishes (decision 0306; roadmap M2.23):
//! each component the release builds, as the system's image holds it
//! (`atomos_image::squashfs::pack`), by its name, its variant -- a kernel
//! with or without a module, a firmware category -- and its version, the
//! `sha256` of its table of contents, which names and verifies every run
//! of it, and that table's `length`, the bytes a reader fetches first. In
//! the order of name and variant, each once, none or more; they change
//! nothing of the index's date, which is its recipes' alone. A reader
//! fetches `packs/<sha256>` ([`crate::layout`]) and takes the pack only
//! where its first `length` bytes are the table this line names -- TUF's
//! targets with their lengths and hashes, under the index's version and
//! expiry, which are the rollback and freeze protection.
//!
//! Read strictly, in the one form [`Index::text`] writes, so that one index
//! has one text and one SHA-512.

use std::collections::BTreeMap;

use atomos_ledger::decimal;

use crate::Word;

/// The index's first line: what the note is.
pub const HEADER: &str = "atomos release index";

/// A recipe's line's word.
const RECIPE: &str = "recipe";

/// A pack's line's word.
const PACK: &str = "pack";

/// What a line holds at one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    line: Word,
    version: u64,
    expires: u64,
    recipes: BTreeMap<Word, Entry>,
    packs: BTreeMap<Component, Pack>,
}

/// A component the release publishes a pack of: its name and its variant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Component {
    /// The component's name.
    pub name: Word,
    /// Which of its variants: a kernel with or without a module, a
    /// firmware category.
    pub variant: Word,
}

/// A pack as the index holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// The component's version.
    pub version: Word,
    /// The SHA-256 of the pack's table of contents: its name, under
    /// `packs/`, and what verifies the whole pack, since the table names
    /// every run's digest.
    pub contents: [u8; 32],
    /// The length of its table of contents: the bytes fetched first.
    pub length: u64,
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

/// Why a text is not an index.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// A pack is not after the one before it in the order of components.
    #[error(
        "the index names the pack of {name}, variant {variant}, out of the order of components, \
         or twice"
    )]
    Packs {
        /// The component's name.
        name: String,
        /// Its variant.
        variant: String,
    },
    /// It names no recipe.
    #[error("the index names no recipe")]
    Empty,
}

impl Index {
    /// The index of `line` at `version`, expiring at `expires`, holding
    /// `recipes` and `packs`: none where it would hold no recipe.
    #[must_use]
    pub fn new(
        line: Word,
        version: u64,
        expires: u64,
        recipes: BTreeMap<Word, Entry>,
        packs: BTreeMap<Component, Pack>,
    ) -> Option<Self> {
        (!recipes.is_empty()).then_some(Self {
            line,
            version,
            expires,
            recipes,
            packs,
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

    /// Its packs, by component.
    #[must_use]
    pub fn packs(&self) -> &BTreeMap<Component, Pack> {
        &self.packs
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
        for (component, pack) in &self.packs {
            let line = [
                PACK.to_owned(),
                component.name.to_string(),
                component.variant.to_string(),
                pack.version.to_string(),
                atomos_hexadecimal::encode(pack.contents),
                pack.length.to_string(),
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
/// [`Unread::Line`] where a line is not what the index writes there --
/// a recipe after a pack among them -- [`Unread::Order`] where a recipe is
/// out of the order of names or named twice, [`Unread::Packs`] where a pack
/// is out of the order of its component's name and variant or named twice,
/// and [`Unread::Empty`] where it names no recipe.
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
    let mut packs: BTreeMap<Component, Pack> = BTreeMap::new();
    let mut ended = false;
    for line in lines {
        if ended {
            return Err(wrong(line, "end"));
        }
        if line.is_empty() {
            ended = true;
            continue;
        }
        if packs.is_empty() && !line.starts_with("pack ") {
            let (name, entry) = recipe(line).ok_or_else(|| wrong(line, "recipe"))?;
            if recipes.keys().next_back().is_some_and(|last| *last >= name) {
                return Err(Unread::Order {
                    name: name.to_string(),
                });
            }
            recipes.insert(name, entry);
            continue;
        }
        let (component, entry) = pack(line).ok_or_else(|| wrong(line, "pack"))?;
        if packs
            .keys()
            .next_back()
            .is_some_and(|last| *last >= component)
        {
            return Err(Unread::Packs {
                name: component.name.to_string(),
                variant: component.variant.to_string(),
            });
        }
        packs.insert(component, entry);
    }
    if !ended {
        return Err(wrong("", "end"));
    }
    Index::new(line, version, expires, recipes, packs).ok_or(Unread::Empty)
}

/// A pack's line: its word, then its component's name and variant, its
/// version, its table's digest and length.
fn pack(line: &str) -> Option<(Component, Pack)> {
    let mut fields = line.split(' ');
    if fields.next() != Some(PACK) {
        return None;
    }
    let name = Word::new(fields.next()?)?;
    let variant = Word::new(fields.next()?)?;
    let version = Word::new(fields.next()?)?;
    let contents = atomos_hexadecimal::decode(fields.next()?).ok()?;
    let length = decimal::read(fields.next()?)?;
    fields.next().is_none().then_some((
        Component { name, variant },
        Pack {
            version,
            contents,
            length,
        },
    ))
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

    use super::{Component, Entry, Index, Pack, Unread, read};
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
        Index::new(
            word("base"),
            version,
            2_000_000_000,
            recipes,
            BTreeMap::new(),
        )
        .expect("an index")
    }

    fn packs(packs: &[(&str, &str, &str, u8, u64)]) -> BTreeMap<Component, Pack> {
        packs
            .iter()
            .map(|(name, variant, version, digest, length)| {
                (
                    Component {
                        name: word(name),
                        variant: word(variant),
                    },
                    Pack {
                        version: word(version),
                        contents: [*digest; 32],
                        length: *length,
                    },
                )
            })
            .collect()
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
        assert_eq!(
            Index::new(word("base"), 1, 1, BTreeMap::new(), BTreeMap::new()),
            None
        );
        assert!(index.packs().is_empty());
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

    /// Requirement: the release index names each pack the release publishes
    /// -- its component's name and variant, its version, its table's digest
    /// and length -- after the recipes, in the order of components, and
    /// its date stays its recipes' (decision 0306, M2.23). Technique:
    /// example from the format, read back. Oracle: the module's grammar.
    #[test]
    fn an_index_names_its_packs_after_its_recipes_and_reads_back() {
        let recipes = index(3, &[("openssl", "3.5.10", 1_796_135_136)]).recipes;
        let held = packs(&[
            ("kernel", "zfs", "6.12.123", 0xab, 6_431),
            ("atomos", "generic", "0.1.0", 0x0c, 912),
            ("kernel", "generic", "6.12.123", 0x0d, 5_118),
        ]);
        let index =
            Index::new(word("base"), 3, 2_000_000_000, recipes, held.clone()).expect("an index");
        let twos = "02".repeat(32);
        let ones = "01".repeat(32);
        assert_eq!(
            index.text(),
            format!(
                "atomos release index\nline base\nversion 3\nexpires 2000000000\n\
                 recipe openssl 3.5.10 1796135136 {ones} {twos}\n\
                 pack atomos generic 0.1.0 {} 912\n\
                 pack kernel generic 6.12.123 {} 5118\n\
                 pack kernel zfs 6.12.123 {} 6431\n",
                "0c".repeat(32),
                "0d".repeat(32),
                "ab".repeat(32)
            )
        );
        assert_eq!(read(&index.text()), Ok(index.clone()));
        assert_eq!(index.packs(), &held);
        assert_eq!(index.date(), 1_796_135_136);
    }

    /// Requirement: the packs are read in their one form alone, after the
    /// recipes. Technique: error guessing, one fault per text. Oracle: the
    /// refusal names the line or the pack out of order.
    #[test]
    fn a_pack_line_of_any_other_form_or_place_is_refused() {
        let recipes = index(1, &[("a", "1", 5)]).recipes;
        let good = Index::new(
            word("base"),
            1,
            9,
            recipes,
            packs(&[("p", "generic", "1", 1, 10), ("q", "generic", "1", 1, 10)]),
        )
        .expect("an index")
        .text();
        let what = |text: &str| match read(text).expect_err(text) {
            Unread::Line { what, .. } => what,
            other => panic!("{other:?}"),
        };
        let digest = "01".repeat(32);
        for (from, to) in [
            ("pack q generic 1", "packs q generic 1"),
            ("pack p generic 1", "pack p generic"),
            (" 10\npack q", " 010\npack q"),
            (" 10\npack q", " 10 x\npack q"),
            ("pack p generic", "pack p gener/ic"),
        ] {
            assert_eq!(what(&good.replacen(from, to, 1)), "pack", "{to}");
        }
        assert_eq!(
            what(&good.replace(
                &format!("pack q generic 1 {digest} 10\n"),
                &format!(
                    "pack q generic 1 {digest} 10\nrecipe b 1 6 {digest} {}\n",
                    "02".repeat(32)
                )
            )),
            "pack"
        );
        assert_eq!(
            read(&good.replace("pack q", "pack a")),
            Err(Unread::Packs {
                name: "a".to_owned(),
                variant: "generic".to_owned()
            })
        );
        assert_eq!(
            read(&good.replace("pack q generic", "pack p generic")),
            Err(Unread::Packs {
                name: "p".to_owned(),
                variant: "generic".to_owned()
            })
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
