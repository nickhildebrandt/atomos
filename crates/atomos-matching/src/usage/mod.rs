// SPDX-License-Identifier: Apache-2.0

//! The ranking from use (roadmap M22.49, the desktop's rule R21.8): what a
//! person chose before, and how often and how lately, ranks what matches
//! what they type now -- the same for every search of the desktop.
//!
//! - [`Frecency`]: an item's uses, each decaying by half every
//!   [`HALF_LIFE`], kept as one number that need never be rewritten.
//! - Latches (Alfred's "knowledge"): the text a person typed is bound to
//!   the item they chose for it, so that `c` stays the Calculator while
//!   `ca` becomes the Calendar. A latch holds for the text typed on too,
//!   while its item matches as closely as when it was chosen: `calc` keeps
//!   the Calculator, `cl` -- which the Calculator matches only as a
//!   subsequence -- does not.
//! - [`Relevance`]: how a match ranks for a person -- its latch, then how
//!   closely it follows what was typed ([`MatchKind`]), then its
//!   frecency, then its [`Rank`]. Frecency orders results of one kind, as
//!   gnome-shell orders by use the apps of one group GIO's search returns;
//!   it never lifts a scattered match above one that begins a word -- a
//!   latch may, the person having chosen it so. Since a kind only falls as
//!   a person types on and a frecency does not depend on the text, an item
//!   that keeps its kind stays ahead of one it led by latch, kind or
//!   frecency, unless the other gains a latch made for the longer text.
//! - [`Typing`]: the result on top -- what Enter opens -- stays on top
//!   while the person types on and it still matches as closely, unless a
//!   latch made for a text longer than the one it was shown for names
//!   another; for the same text, every result shown keeps its place and a
//!   result that comes later goes below them. The top does not jump while
//!   a person types. One a section of a search: the results of the
//!   shell's own sources ranked together, each provider's section its
//!   own, so that a source answering later changes no other section.
//! - [`Usage`], the person's store: every item's frecency and every
//!   latch, bounded ([`MOST_ITEMS`], [`MOST_LATCHES`]); an item forgotten
//!   once its count falls below `2^-FORGOTTEN_AFTER` -- 300 days after a
//!   single use, later after more -- and a latch 300 days after it was
//!   chosen; written as a text of its own format ([`FORMAT`], [`read`]).
//!   The crate holds no file and reads no clock: the program that keeps
//!   the store reads and replaces its file and hands in the moment.
//!
//! ```
//! use atomos_matching::usage::{Item, Ranked, Typing, Usage};
//! use atomos_matching::{Candidate, Pattern};
//!
//! /// The apps matching `typed`, ranked for a person who used them so.
//! fn ranked(usage: &Usage, typing: &mut Typing, typed: &str, now: i64) -> Vec<&'static str> {
//!     let pattern = Pattern::new(typed).expect("a term");
//!     let ranking = usage.ranking(&pattern, now);
//!     let mut results: Vec<Ranked<&'static str>> = ["Calculator", "Calendar", "Clocks"]
//!         .into_iter()
//!         .filter_map(|name| {
//!             let found = pattern.fuzzy(&Candidate::new(name))?;
//!             let item: Item = name.parse().expect("an identifier");
//!             let relevance = ranking.relevance(&item, &found);
//!             Some(Ranked { item, relevance, result: name })
//!         })
//!         .collect();
//!     typing.order(&pattern, &mut results);
//!     results.into_iter().map(|ranked| ranked.result).collect()
//! }
//!
//! // A moment, seconds since the Unix epoch.
//! let now = 1_798_000_000;
//! let mut usage = Usage::new();
//! // The person typed `c` and chose the Calendar.
//! let typed = Pattern::new("c").expect("a term");
//! let calendar: Item = "Calendar".parse().expect("an identifier");
//! let found = typed.fuzzy(&Candidate::new("Calendar")).expect("a match");
//! let shown = usage.ranking(&typed, now).relevance(&calendar, &found);
//! usage.chosen(&typed, &calendar, &shown, now);
//!
//! // `c` and `ca` bring it first now; `cl` the Clocks, which begin so,
//! // and of the two that match `cl` only as a subsequence, the one used.
//! assert_eq!(ranked(&usage, &mut Typing::new(), "c", now)[0], "Calendar");
//! assert_eq!(ranked(&usage, &mut Typing::new(), "ca", now), ["Calendar", "Calculator"]);
//! assert_eq!(ranked(&usage, &mut Typing::new(), "cl", now), ["Clocks", "Calendar", "Calculator"]);
//! ```

mod file;
mod frecency;
mod typing;

use std::collections::BTreeMap;
use std::str::FromStr;

use crate::{Match, MatchKind, Pattern, Rank};

pub use file::{Defect, Error, FORMAT, LONGEST_FILE, read};
pub use frecency::{FORGOTTEN_AFTER, Frecency, HALF_LIFE, MOST_HALF_LIVES_AHEAD};
pub use typing::{Ranked, Typing};

/// The most bytes of an item's identifier.
pub const LONGEST_ITEM: usize = 512;

/// The most items a store keeps a frecency of: when one more is used, the
/// least frecent goes.
pub const MOST_ITEMS: usize = 1024;

/// The most latches a store keeps: when one more is made, the one chosen
/// longest ago goes.
pub const MOST_LATCHES: usize = 1024;

/// The most characters of a pattern's folded terms a latch is made for: a
/// longer text latches nothing, as the short prefixes a person types again
/// and again are what latching serves.
pub const LONGEST_LATCH: usize = 64;

/// What a person can choose from a search -- an app, a provider's result,
/// a file -- by the identifier its source gives it: 1 to [`LONGEST_ITEM`]
/// bytes, without a control character, which a file keeps on one field of
/// a line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Item {
    /// The identifier.
    identifier: String,
}

atomos_error::error! {
    /// Why a text names no [`Item`].
    #[error(
        "an item of a search is named by 1 to {LONGEST_ITEM} bytes without a control character, not by these {bytes} bytes"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unidentified {
        /// How many bytes the text has.
        bytes: usize,
    }
}

impl FromStr for Item {
    type Err = Unidentified;

    fn from_str(identifier: &str) -> Result<Self, Self::Err> {
        if identifier.is_empty()
            || identifier.len() > LONGEST_ITEM
            || identifier.chars().any(char::is_control)
        {
            return Err(Unidentified {
                bytes: identifier.len(),
            });
        }
        Ok(Self {
            identifier: identifier.to_owned(),
        })
    }
}

impl Item {
    /// The identifier its source gives it.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }
}

/// A text a person typed, bound to the item they chose for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Latch {
    /// The item chosen.
    item: Item,
    /// How closely it matched the text when it was chosen: the text typed
    /// on keeps the latch while it matches as closely.
    kind: MatchKind,
    /// When it was chosen, seconds since the Unix epoch.
    moment: i64,
}

impl Latch {
    /// Whether it was chosen as long ago by `now` as a use whose count has
    /// decayed below `2^-FORGOTTEN_AFTER`: 300 days.
    fn is_forgotten(&self, now: i64) -> bool {
        Frecency::of_horizon(self.moment).is_forgotten(now)
    }
}

/// What a person used, and what they chose for what they typed: their
/// store, of which a program keeps one a person.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Usage {
    /// Every item's frecency.
    frecencies: BTreeMap<Item, Frecency>,
    /// Every latch, by its text's key ([`key`]).
    latches: BTreeMap<String, Latch>,
}

/// How a person's use ranks the matches of one pattern: its latches, found
/// once.
#[derive(Debug, Clone)]
pub struct Ranking<'a> {
    /// The store.
    usage: &'a Usage,
    /// Each latch of the pattern or of a text it extends, with the
    /// characters of that text: the more, the stronger.
    latches: Vec<(usize, &'a Latch)>,
    /// The moment it ranks at, seconds since the Unix epoch.
    now: i64,
}

/// How a match ranks for a person: the greater is the better -- the
/// stronger latch, then the closer kind, then the greater frecency, then
/// the better [`Rank`]. Matches that rank alike are put in an order of the
/// caller's own, as [`Rank`]'s are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Relevance {
    /// The characters of the longest text a latch binds to the item, none
    /// 0.
    latch: usize,
    /// How closely the text follows the pattern.
    kind: MatchKind,
    /// The item's frecency as of the ranking's moment, none where it was
    /// never used.
    frecency: Option<Frecency>,
    /// How the match ranks by its score.
    rank: Rank,
}

impl Relevance {
    /// How closely the text follows the pattern: what [`Usage::chosen`]
    /// latches the text with, given the relevance the item was shown with.
    #[must_use]
    pub const fn kind(&self) -> MatchKind {
        self.kind
    }

    /// The characters of the longest text a latch binds to the item; none
    /// 0.
    #[must_use]
    pub const fn latch(&self) -> usize {
        self.latch
    }

    /// The item's frecency, none where it was never used.
    #[must_use]
    pub const fn frecency(&self) -> Option<Frecency> {
        self.frecency
    }
}

/// The key a latch of `terms` is kept by: the folded terms, a tab between
/// them -- no term holds one, white space parting them -- none where they
/// have more than [`LONGEST_LATCH`] characters.
fn key(terms: &[Vec<char>]) -> Option<String> {
    let characters: usize = terms.iter().map(Vec::len).sum();
    (characters <= LONGEST_LATCH).then(|| {
        terms
            .iter()
            .map(|term| term.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\t")
    })
}

impl Usage {
    /// A store of nothing used.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `item` was used at `now`, seconds since the Unix epoch, without a
    /// text typed for it -- opened from the dock, say: its frecency rises,
    /// what is forgotten by `now` goes, and where more than [`MOST_ITEMS`]
    /// are kept, the least frecent of the others.
    pub fn used(&mut self, item: &Item, now: i64) {
        self.forget(now);
        let frecency = Frecency::used(self.frecencies.get(item).copied(), now);
        self.frecencies.insert(item.clone(), frecency);
        // One use adds one item at most: of the others, the least frecent
        // goes -- the item just used stays, however little it was used
        // before.
        if self.frecencies.len() > MOST_ITEMS {
            let least = self
                .frecencies
                .iter()
                .filter(|&(kept, _)| kept != item)
                .min_by_key(|&(kept, frecency)| (*frecency, kept))
                .map(|(kept, _)| kept.clone());
            self.frecencies
                .retain(|kept, _| Some(kept) != least.as_ref());
        }
    }

    /// `item` was chosen at `now`, seconds since the Unix epoch, for what
    /// the person typed, `pattern`, where it was shown ranked as `shown` --
    /// its [`Relevance`] from this store's [`Ranking`] of `pattern`, which
    /// says how closely it matched: it is used ([`Self::used`]), and the
    /// text is latched to it -- the latch an earlier choice made for the
    /// same text replaced, and where there are more than [`MOST_LATCHES`],
    /// the one chosen longest ago of the others gone. A text longer than
    /// [`LONGEST_LATCH`] latches nothing.
    pub fn chosen(&mut self, pattern: &Pattern, item: &Item, shown: &Relevance, now: i64) {
        self.used(item, now);
        let Some(key) = key(pattern.folded_terms()) else {
            return;
        };
        let latch = Latch {
            item: item.clone(),
            kind: shown.kind,
            moment: now,
        };
        self.latches.insert(key.clone(), latch);
        // One choice adds one latch at most: of the others, the one chosen
        // longest ago goes -- the latch just made stays, though a clock set
        // back gives every other the same moment.
        if self.latches.len() > MOST_LATCHES {
            let oldest = self
                .latches
                .iter()
                .filter(|&(kept, _)| *kept != key)
                .min_by_key(|&(kept, latch)| (latch.moment, kept))
                .map(|(kept, _)| kept.clone());
            self.latches.retain(|kept, _| Some(kept) != oldest.as_ref());
        }
    }

    /// The frecency of `item` as the store keeps it, none where it was
    /// never used, or was forgotten at a use since.
    #[must_use]
    pub fn frecency(&self, item: &Item) -> Option<Frecency> {
        self.frecencies.get(item).copied()
    }

    /// How this store ranks the matches of `pattern` at `now`, seconds
    /// since the Unix epoch: what is forgotten by `now` counts for nothing,
    /// though the store forgets it only at its next use, and a frecency
    /// counts no more than [`MOST_HALF_LIVES_AHEAD`] half-lives ahead of
    /// it, so that a horizon a clock set wrong left far ahead outranks no
    /// other forever.
    #[must_use]
    pub fn ranking(&self, pattern: &Pattern, now: i64) -> Ranking<'_> {
        let terms = pattern.folded_terms();
        let mut latches = Vec::new();
        let mut before = 0;
        'terms: for (index, term) in terms.iter().enumerate() {
            for length in 1..=term.len() {
                let characters = before + length;
                if characters > LONGEST_LATCH {
                    break 'terms;
                }
                let mut prefix = terms[..index].to_vec();
                prefix.push(term[..length].to_vec());
                let latch = key(&prefix).and_then(|key| self.latches.get(&key));
                if let Some(latch) = latch.filter(|latch| !latch.is_forgotten(now)) {
                    latches.push((characters, latch));
                }
            }
            before += term.len();
        }
        Ranking {
            usage: self,
            latches,
            now,
        }
    }

    /// What is forgotten by `now` taken away -- each frecency of a count
    /// below `2^-FORGOTTEN_AFTER`, and each latch chosen as long ago as a
    /// use that counts so little -- and what lies ahead of it brought back:
    /// a horizon to [`MOST_HALF_LIVES_AHEAD`] half-lives ahead, a latch's
    /// moment to `now`, as a clock set back leaves them.
    fn forget(&mut self, now: i64) {
        self.frecencies
            .retain(|_, frecency| !frecency.is_forgotten(now));
        for frecency in self.frecencies.values_mut() {
            *frecency = frecency.bounded(now);
        }
        self.latches.retain(|_, latch| !latch.is_forgotten(now));
        for latch in self.latches.values_mut() {
            latch.moment = latch.moment.min(now);
        }
    }
}

impl Ranking<'_> {
    /// How `found`, a match of `item` for the pattern, ranks for the
    /// person: a latch counts where the item matches at least as closely
    /// as when it was chosen.
    #[must_use]
    pub fn relevance(&self, item: &Item, found: &Match) -> Relevance {
        let kind = found.kind();
        let latch = self
            .latches
            .iter()
            .filter(|(_, latch)| latch.item == *item && kind >= latch.kind)
            .map(|&(characters, _)| characters)
            .max()
            .unwrap_or(0);
        Relevance {
            latch,
            kind,
            frecency: self
                .usage
                .frecency(item)
                .filter(|frecency| !frecency.is_forgotten(self.now))
                .map(|frecency| frecency.bounded(self.now)),
            rank: found.rank(),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{
        FORGOTTEN_AFTER, FORMAT, Frecency, HALF_LIFE, Item, LONGEST_ITEM, LONGEST_LATCH,
        MOST_HALF_LIVES_AHEAD, MOST_ITEMS, MOST_LATCHES, Relevance, Usage, read,
    };
    use crate::{Candidate, MatchKind, Pattern};

    /// A moment of 2026, seconds since the Unix epoch.
    const NOW: i64 = 1_798_000_000;

    /// The apps of the tests, each its own identifier.
    const APPS: [&str; 5] = [
        "Calculator",
        "Calendar",
        "Clocks",
        "Contacts",
        "Text Editor",
    ];

    /// The item `name` names.
    fn item(name: &str) -> Item {
        name.parse().expect("an identifier")
    }

    /// The pattern of `typed`.
    fn pattern(typed: &str) -> Pattern {
        Pattern::new(typed).expect("a term")
    }

    /// The apps that match `typed`, best first, by relevance and then by
    /// name.
    fn ranked(usage: &Usage, typed: &str) -> Vec<&'static str> {
        let pattern = pattern(typed);
        let ranking = usage.ranking(&pattern, NOW);
        let mut found: Vec<_> = APPS
            .into_iter()
            .filter_map(|name| {
                let found = pattern.fuzzy(&Candidate::new(name))?;
                Some((ranking.relevance(&item(name), &found), name))
            })
            .collect();
        found.sort_by(|one, other| other.0.cmp(&one.0).then(one.1.cmp(other.1)));
        found.into_iter().map(|(_, name)| name).collect()
    }

    /// How `usage` ranks `item`, shown as `text`, for `pattern` at `now`:
    /// what the person saw it ranked as when they chose it.
    pub(super) fn shown_as(
        usage: &Usage,
        pattern: &Pattern,
        item: &Item,
        text: &str,
        now: i64,
    ) -> Relevance {
        let found = pattern.fuzzy(&Candidate::new(text)).expect("a match");
        usage.ranking(pattern, now).relevance(item, &found)
    }

    /// `name` chosen for `typed` at `now`.
    fn choose(usage: &mut Usage, typed: &str, name: &str, now: i64) {
        let pattern = pattern(typed);
        let shown = shown_as(usage, &pattern, &item(name), name, now);
        usage.chosen(&pattern, &item(name), &shown, now);
    }

    /// Verifies: R21.8. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_item_is_named_by_a_bounded_identifier_without_a_control_character() {
        assert_eq!(
            item("org.gnome.Calculator.desktop").identifier(),
            "org.gnome.Calculator.desktop"
        );
        assert!("x".repeat(LONGEST_ITEM).parse::<Item>().is_ok());
        let long = "x"
            .repeat(LONGEST_ITEM + 1)
            .parse::<Item>()
            .expect_err("too long");
        assert!(
            long.to_string()
                .contains(&format!("these {} bytes", LONGEST_ITEM + 1))
        );
        assert!("".parse::<Item>().is_err());
        for control in ["a\tb", "a\nb", "a\u{7F}", "a\u{85}b"] {
            assert!(control.parse::<Item>().is_err(), "{control:?}");
        }
        assert!("Caf\u{E9} \u{1F600}".parse::<Item>().is_ok());
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn of_one_kind_the_item_used_more_and_later_ranks_first_but_never_above_a_closer_kind() {
        let mut usage = Usage::new();
        // Nothing used: of the apps that begin with `c`, by their rank --
        // the shorter first -- then by name.
        assert_eq!(
            ranked(&usage, "c"),
            ["Clocks", "Calendar", "Contacts", "Calculator"]
        );
        usage.used(&item("Clocks"), NOW);
        usage.used(&item("Contacts"), NOW);
        usage.used(&item("Contacts"), NOW);
        assert_eq!(
            ranked(&usage, "c"),
            ["Contacts", "Clocks", "Calendar", "Calculator"]
        );
        // Two uses a month ago weigh as one today: the later goes first.
        let mut usage = Usage::new();
        usage.used(&item("Calendar"), NOW - HALF_LIFE);
        usage.used(&item("Calendar"), NOW - HALF_LIFE);
        usage.used(&item("Calculator"), NOW + 1);
        assert_eq!(ranked(&usage, "ca"), ["Calculator", "Calendar", "Contacts"]);
        // The Calculator, much used, matches `t` only inside its word: the
        // Text Editor, never used, begins with it.
        let mut usage = Usage::new();
        for _ in 0..50 {
            usage.used(&item("Calculator"), NOW);
        }
        assert_eq!(
            ranked(&usage, "t"),
            ["Text Editor", "Calculator", "Contacts"]
        );
        assert_eq!(ranked(&usage, "cl"), ["Clocks", "Calculator", "Calendar"]);
    }

    /// Verifies: R21.8. Technique: scenario. Oracle: specification.
    #[test]
    fn a_text_stays_latched_to_its_choice_and_the_text_typed_on_while_it_matches_as_closely() {
        let mut usage = Usage::new();
        choose(&mut usage, "c", "Calculator", NOW);
        choose(&mut usage, "ca", "Calendar", NOW + 1);
        // Alfred's example: `c` the Calculator, `ca` the Calendar, though
        // the Calendar was chosen last.
        assert_eq!(ranked(&usage, "c")[0], "Calculator");
        assert_eq!(ranked(&usage, "ca")[0], "Calendar");
        // Typed on: `cal` keeps the Calendar's latch, the longer text's;
        // `calc` the Calculator's, the Calendar no longer matching.
        assert_eq!(ranked(&usage, "cal")[0], "Calendar");
        assert_eq!(ranked(&usage, "calc"), ["Calculator"]);
        // `cl`: the Calculator matches only as a subsequence, not as the
        // prefix it was chosen as, and the Clocks begin with it.
        assert_eq!(ranked(&usage, "cl")[0], "Clocks");
        // A new choice for the same text replaces the latch.
        choose(&mut usage, "c", "Contacts", NOW + 2);
        assert_eq!(ranked(&usage, "c")[0], "Contacts");
        assert_eq!(ranked(&usage, "calc"), ["Calculator"]);
        // A latch of two terms outweighs use, and binds no text shorter
        // than its own.
        let mut usage = Usage::new();
        for _ in 0..5 {
            usage.used(&item("Calculator"), NOW);
        }
        assert_eq!(ranked(&usage, "c t"), ["Calculator", "Contacts"]);
        choose(&mut usage, "c t", "Contacts", NOW);
        assert_eq!(ranked(&usage, "c t"), ["Contacts", "Calculator"]);
        assert_eq!(ranked(&usage, "c")[0], "Calculator");
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_text_longer_than_a_latch_latches_nothing_but_is_still_a_use() {
        let mut usage = Usage::new();
        let longest = "c".repeat(LONGEST_LATCH);
        let longer = "c".repeat(LONGEST_LATCH + 1);
        let pattern_of = |typed: &str| Pattern::new(typed).expect("a term");
        let text = "c".repeat(2 * LONGEST_LATCH);
        for (typed, name) in [(&longest, "Clocks"), (&longer, "Contacts")] {
            let pattern = pattern_of(typed);
            let shown = shown_as(&usage, &pattern, &item(name), &text, NOW);
            usage.chosen(&pattern, &item(name), &shown, NOW);
        }
        assert!(usage.frecency(&item("Contacts")).is_some());
        let latched = |typed: &str| {
            let pattern = pattern_of(typed);
            let found = pattern
                .fuzzy(&Candidate::new(&"c".repeat(2 * LONGEST_LATCH)))
                .expect("a match");
            let ranking = usage.ranking(&pattern, NOW);
            (
                ranking.relevance(&item("Clocks"), &found).latch(),
                ranking.relevance(&item("Contacts"), &found).latch(),
            )
        };
        assert_eq!(latched(&longest), (LONGEST_LATCH, 0));
        assert_eq!(latched(&longer), (LONGEST_LATCH, 0));
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn the_store_keeps_its_most_and_forgets_after_ten_half_lives() {
        let moment = |index: usize| NOW + i64::try_from(index).expect("small");
        let mut usage = Usage::new();
        for index in 0..MOST_ITEMS {
            usage.used(&item(&format!("app {index}")), moment(index));
        }
        assert_eq!(usage.frecencies.len(), MOST_ITEMS);
        // One more: the least frecent goes.
        usage.used(&item("app new"), moment(MOST_ITEMS));
        assert_eq!(usage.frecencies.len(), MOST_ITEMS);
        assert!(usage.frecency(&item("app 0")).is_none());
        assert!(usage.frecency(&item("app 1")).is_some());
        let mut usage = Usage::new();
        let latch = |usage: &mut Usage, typed: &str, now: i64| {
            let pattern = pattern(typed);
            let shown = shown_as(usage, &pattern, &item("Clocks"), typed, now);
            usage.chosen(&pattern, &item("Clocks"), &shown, now);
        };
        for index in 0..MOST_LATCHES {
            latch(&mut usage, &format!("x{index}"), moment(index));
        }
        assert_eq!(usage.latches.len(), MOST_LATCHES);
        // One more: the one chosen longest ago goes.
        latch(&mut usage, "y", moment(MOST_LATCHES));
        assert_eq!(usage.latches.len(), MOST_LATCHES);
        assert!(!usage.latches.contains_key("x0"));
        assert!(usage.latches.contains_key("x1"));
        assert!(usage.latches.contains_key("y"));
        // A store full of items each used twice: an item used once now is
        // still kept, and the least frecent of the others goes.
        let mut usage = Usage::new();
        for index in 0..MOST_ITEMS {
            usage.used(&item(&format!("app {index}")), moment(index));
            usage.used(&item(&format!("app {index}")), moment(index));
        }
        usage.used(&item("app new"), moment(MOST_ITEMS));
        assert_eq!(usage.frecencies.len(), MOST_ITEMS);
        assert!(usage.frecency(&item("app new")).is_some());
        assert!(usage.frecency(&item("app 0")).is_none());
        // Ten half-lives after its last use, an item and its latch are
        // still kept; a second later, at the next use, both are gone.
        let mut usage = Usage::new();
        choose(&mut usage, "c", "Clocks", NOW);
        let last = NOW + FORGOTTEN_AFTER * HALF_LIFE;
        usage.used(&item("Calendar"), last);
        assert!(usage.frecency(&item("Clocks")).is_some());
        assert_eq!(ranked(&usage, "c")[0], "Clocks");
        usage.used(&item("Calendar"), last + 1);
        assert!(usage.frecency(&item("Clocks")).is_none());
        assert_eq!(ranked(&usage, "c")[0], "Calendar");
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_latch_just_made_is_kept_though_a_clock_set_back_ties_every_latch() {
        // A full store of latches made later than the clock now says: the
        // choice clamps every moment to now, the new latch's own too, and
        // its text sorts before every other. Of the others, the least by
        // text goes.
        let mut usage = Usage::new();
        let latch = |usage: &mut Usage, typed: &str, now: i64| {
            let pattern = pattern(typed);
            let shown = shown_as(usage, &pattern, &item("Clocks"), typed, now);
            usage.chosen(&pattern, &item("Clocks"), &shown, now);
        };
        for index in 0..MOST_LATCHES {
            let later = NOW + i64::try_from(index).expect("small");
            latch(&mut usage, &format!("x{index:04}"), later);
        }
        latch(&mut usage, "a", NOW - HALF_LIFE);
        assert_eq!(usage.latches.len(), MOST_LATCHES);
        assert!(usage.latches.contains_key("a"));
        assert!(!usage.latches.contains_key("x0000"));
        assert!(usage.latches.contains_key("x0001"));
        assert!(
            usage
                .latches
                .values()
                .all(|latch| latch.moment == NOW - HALF_LIFE)
        );
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn what_is_forgotten_by_the_moment_ranked_at_counts_for_nothing_before_the_next_use() {
        let mut usage = Usage::new();
        choose(&mut usage, "c", "Calendar", NOW);
        let pattern = pattern("c");
        let found = pattern.fuzzy(&Candidate::new("Calendar")).expect("a match");
        let relevance = |now: i64| {
            usage
                .ranking(&pattern, now)
                .relevance(&item("Calendar"), &found)
        };
        // Ten half-lives on, the latch and the use still count; a second
        // later neither does, though the store still holds both.
        let last = NOW + FORGOTTEN_AFTER * HALF_LIFE;
        assert_eq!(relevance(last).latch(), 1);
        assert!(relevance(last).frecency().is_some());
        assert_eq!(relevance(last + 1).latch(), 0);
        assert_eq!(relevance(last + 1).frecency(), None);
        assert_eq!(usage.latches.len(), 1);
        assert!(usage.frecency(&item("Calendar")).is_some());
        // As a store of nothing ranks it.
        assert_eq!(
            relevance(last + 1),
            Usage::new()
                .ranking(&pattern, last + 1)
                .relevance(&item("Calendar"), &found)
        );
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_choice_latches_its_text_with_the_kind_its_item_was_shown_with() {
        // The Calculator, shown for `c` as beginning a word and for `cl`
        // as a subsequence: each latch keeps the kind it was shown with.
        let mut usage = Usage::new();
        choose(&mut usage, "c", "Calculator", NOW);
        choose(&mut usage, "cl", "Calculator", NOW);
        let kind = |key: &str| usage.latches.get(key).map(|latch| latch.kind);
        assert_eq!(kind("c"), Some(MatchKind::WordPrefix));
        assert_eq!(kind("cl"), Some(MatchKind::Subsequence));
        // So `cl`'s latch counts for the subsequence `cl` and for `clr`,
        // which the Calculator still matches so; `c`'s counts for none.
        for typed in ["cl", "clr"] {
            let pattern = pattern(typed);
            let found = pattern
                .fuzzy(&Candidate::new("Calculator"))
                .expect("a match");
            let relevance = usage
                .ranking(&pattern, NOW)
                .relevance(&item("Calculator"), &found);
            assert_eq!(relevance.kind(), MatchKind::Subsequence);
            assert_eq!(relevance.latch(), 2, "{typed}");
        }
        assert_eq!(ranked(&usage, "cl")[0], "Calculator");
    }

    /// Verifies: R21.8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_horizon_or_a_latch_left_ahead_by_a_clock_set_wrong_counts_no_more_than_its_ceiling() {
        // Read from a file: a horizon at the end of time ranks as one 20
        // half-lives ahead, beside an item used as much now.
        let far = read(&format!(
            "{FORMAT}\nused\t{}\tClocks\nused\t{}\tContacts\nlatched\t{}\tword-prefix\tClocks\tx\n",
            i64::MAX,
            NOW + MOST_HALF_LIVES_AHEAD * HALF_LIFE,
            i64::MAX
        ))
        .expect("a store");
        let pattern = pattern("c");
        let ranking = far.ranking(&pattern, NOW);
        let relevance = |name: &str| {
            let found = pattern.fuzzy(&Candidate::new(name)).expect("a match");
            ranking.relevance(&item(name), &found)
        };
        assert_eq!(
            relevance("Clocks").frecency(),
            relevance("Contacts").frecency()
        );
        // At the next use, both are brought back to now's ceiling, and the
        // latch to now: chosen as long ago as anything else chosen now.
        let mut usage = far;
        usage.used(&item("Calendar"), NOW);
        assert_eq!(
            usage.frecency(&item("Clocks")).map(Frecency::horizon),
            Some(NOW + MOST_HALF_LIVES_AHEAD * HALF_LIFE)
        );
        assert_eq!(usage.latches.get("x").map(|latch| latch.moment), Some(NOW));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.8. Technique: property. Oracle: invariant.
        #[test]
        fn an_item_that_keeps_its_kind_stays_ahead_of_one_it_led_unless_that_one_gains_a_longer_latch(
            uses in prop::collection::vec((0_usize..5, 0_i64..(3 * HALF_LIFE)), 0..8),
            choices in prop::collection::vec(("[a-e ]{1,5}", 0_usize..5), 0..5),
            typed in "[a-e]{1,3}",
            more in "[a-e ]{1,3}",
        ) {
            let names = ["abcde", "bad cab", "Ace Deck", "cab_ad", "dead beef"];
            let mut usage = Usage::new();
            for (name, at) in uses {
                usage.used(&item(names[name]), NOW + at);
            }
            for (text, name) in choices {
                let Some(pattern) = Pattern::new(&text) else { continue };
                if let Some(found) = pattern.fuzzy(&Candidate::new(names[name])) {
                    let shown = usage.ranking(&pattern, NOW).relevance(&item(names[name]), &found);
                    usage.chosen(&pattern, &item(names[name]), &shown, NOW);
                }
            }
            let before = pattern(&typed);
            let after = pattern(&format!("{typed}{more}"));
            assert!(after.extends(&before));
            let relevances = |pattern: &Pattern| {
                let ranking = usage.ranking(pattern, NOW);
                names.map(|name| pattern.fuzzy(&Candidate::new(name))
                    .map(|found| ranking.relevance(&item(name), &found)))
            };
            let (earlier, later) = (relevances(&before), relevances(&after));
            for one in 0..names.len() {
                // What matches the longer text matches the shorter, no less
                // closely.
                if let Some(one_after) = later[one] {
                    let one_before = earlier[one].expect("the shorter text matches");
                    assert!(one_before.kind() >= one_after.kind());
                }
                for other in 0..names.len() {
                    let (Some(one_before), Some(other_before), Some(one_after), Some(other_after)) =
                        (earlier[one], earlier[other], later[one], later[other]) else { continue };
                    let led = (one_before.latch(), one_before.kind(), one_before.frecency())
                        > (other_before.latch(), other_before.kind(), other_before.frecency());
                    if led && one_after.kind() == one_before.kind() {
                        assert!(
                            one_after > other_after || other_after.latch() > other_before.latch(),
                            "{} behind {} for {:?}", names[one], names[other], format!("{typed}{more}")
                        );
                    }
                }
            }
        }
    }
}
