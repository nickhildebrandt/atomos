// SPDX-License-Identifier: Apache-2.0

//! The address field's suggestions: open tabs, bookmarks and history,
//! ranked as one list for what a person has typed so far.
//!
//! **The sources** are GNOME Web's (`src/ephy-suggestion-model.c`): the
//! open tabs, the bookmarks and the history, at most [`MOST_SUGGESTIONS`]
//! rows; and its scopes, a first character that asks one source alone --
//! `%` the tabs, `*` the bookmarks, `^` the history ([`Scope::of`]). Its
//! fourth scope, `?`, asks the search engines' suggestions, which the
//! browser never asks while a person types (browserdesign §10). The
//! ranking is written anew.
//!
//! **A match** holds every word typed, whole, in the page's address read
//! without its scheme, or in its title -- matched as
//! every list and search of the desktop matches (`atomos-matching`,
//! decision 0205): one folding of case, accents and compatibility forms,
//! one notion of where a word begins.
//!
//! **The ranking** puts, first, an exact match: the address typed in
//! whole, a leading `www.` and a trailing `/` either way -- what a person
//! who types `example.org` means; then the addresses that begin with what
//! was typed, with or without their `www.`, which the field can complete
//! inline; then those where every word typed begins a word of the
//! address or the title; then any other match. Within each, a page ranks by
//! its frecency in the history ([`crate::history::Index::frecency`]),
//! with a bookmark and an open tab counted as a visit typed today, then by
//! its address, so that one state of the sources gives one order whatever
//! order they were filled in.
//!
//! **A private window** is offered no tab of a kept window and the other
//! way round, so that the field of one never shows what the other has open.
//!
//! **Inline completion** completes what was typed to the top suggestion's
//! host, or to its whole address once the host is typed, where that page
//! was typed before or is bookmarked -- a page only ever followed by a link
//! is not completed to, as Firefox completes only what was typed.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use atomos_matching::{Candidate as Text, MatchKind, Pattern};

use crate::address::Address;
use crate::bookmarks::Bookmarks;
use crate::history::Index;
use crate::moment::Moment;
use crate::session::{Kind, Session, TabId};

/// The most suggestions given, GNOME Web's own bound.
pub const MOST_SUGGESTIONS: usize = 25;

/// What a tab or a bookmark counts for in frecency: a visit typed today.
const PRESENCE: u64 = 200;

/// The sources a query asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Every source.
    All,
    /// The open tabs.
    Tabs,
    /// The bookmarks.
    Bookmarks,
    /// The history.
    History,
}

impl Scope {
    /// The scope `typed` asks by its first character, and the query after
    /// it.
    #[must_use]
    pub fn of(typed: &str) -> (Self, &str) {
        let scope = match typed.chars().next() {
            Some('%') => Self::Tabs,
            Some('*') => Self::Bookmarks,
            Some('^') => Self::History,
            _ => return (Self::All, typed),
        };
        (scope, &typed[1..])
    }
}

/// Where a suggestion comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// A tab open in a window of the asking window's kind: choosing it
    /// switches to the tab.
    Tab(TabId),
    /// A bookmark.
    Bookmark,
    /// The history.
    History,
}

/// How well a suggestion matches, the best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Match {
    /// The address typed in whole, its `www.` and its last `/` either
    /// way.
    Exact,
    /// The address begins with what was typed.
    Prefix,
    /// Every word typed begins a word of the address or the title.
    WordStart,
    /// Every word typed stands somewhere in it.
    Anywhere,
}

/// A suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// The address.
    pub address: Address,
    /// The title, where there is one.
    pub title: Option<String>,
    /// Where it comes from.
    pub source: Source,
    /// How well it matches.
    pub matched: Match,
}

/// The suggestions for what was typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ranked {
    /// The suggestions, the best first.
    pub suggestions: Vec<Suggestion>,
    /// What the field completes the typed text to, inline: the typed text
    /// and more.
    pub completion: Option<String>,
}

/// What a suggestion is ranked by, and holds, while it is gathered.
struct Candidate {
    /// The address.
    address: Address,
    /// The title.
    title: Option<String>,
    /// Its tab, where one is open.
    tab: Option<TabId>,
    /// Whether it is bookmarked.
    bookmarked: bool,
    /// How many of its visits were typed.
    typed: u64,
    /// Its frecency.
    score: u64,
}

/// The address `text` without its scheme.
fn bare(text: &str) -> &str {
    text.split_once("://").map_or(text, |(_, rest)| rest)
}

/// `text` without a leading `www.`.
fn without_www(text: &str) -> &str {
    text.strip_prefix("www.").unwrap_or(text)
}

/// How `candidate` matches `pattern`, typed as `typed` -- in lower case
/// --, none where it does not.
fn matched(candidate: &Candidate, pattern: &Pattern, typed: &str) -> Option<Match> {
    let address = bare(candidate.address.text()).to_lowercase();
    let title = candidate.title.as_deref().unwrap_or("");
    // A word typed holds no white space, so none matches across the space
    // between the address and the title.
    let found = pattern.contained(&Text::new(&format!("{address} {title}")))?;
    let whole = |text: &str| without_www(text.trim_end_matches('/')).to_owned();
    if whole(&address) == whole(typed) {
        return Some(Match::Exact);
    }
    if address.starts_with(typed) || without_www(&address).starts_with(typed) {
        return Some(Match::Prefix);
    }
    Some(match found.kind() {
        MatchKind::WordPrefix => Match::WordStart,
        MatchKind::Substring | MatchKind::Subsequence => Match::Anywhere,
    })
}

/// The candidate at `address` among `candidates`, made with `title` where
/// it is not there yet.
fn candidate<'a>(
    candidates: &'a mut BTreeMap<String, Candidate>,
    address: &Address,
    title: Option<&str>,
) -> &'a mut Candidate {
    candidates
        .entry(address.text().to_owned())
        .or_insert_with(|| Candidate {
            address: address.clone(),
            title: title.map(str::to_owned),
            tab: None,
            bookmarked: false,
            typed: 0,
            score: 0,
        })
}

/// The suggestions for `typed` in a window of `kind`, from the session's
/// tabs, the bookmarks and the history, ranked at `now`.
#[must_use]
pub fn ranked(
    typed: &str,
    kind: Kind,
    session: &Session,
    bookmarks: &Bookmarks,
    history: &Index,
    now: Moment,
) -> Ranked {
    let (scope, query) = Scope::of(typed);
    let Some(pattern) = Pattern::new(query) else {
        return Ranked::default();
    };
    let query = query.trim().to_lowercase();
    let terms: Vec<Pattern> = pattern
        .terms()
        .filter_map(|term| Pattern::new(&term))
        .collect();
    // Whether an address and its title can match: every word typed held
    // whole in one or the other, as no word holds the space between them.
    // It is asked of the sources' own texts first, so that a page that
    // cannot match is neither copied nor scored: a key typed costs the
    // pages' texts read once, and only the matches more.
    let holds = |address: &Address, title: Option<&str>| {
        terms.iter().all(|term| {
            term.contained_rank(bare(address.text())).is_some()
                || title.is_some_and(|title| term.contained_rank(title).is_some())
        })
    };
    let from_history = matches!(scope, Scope::All | Scope::History);
    let from_bookmarks = matches!(scope, Scope::All | Scope::Bookmarks);
    let from_tabs = matches!(scope, Scope::All | Scope::Tabs);
    // A bookmark's title is the one its page is matched by.
    let marked: HashMap<&str, &str> = if from_bookmarks {
        bookmarks
            .bookmarks()
            .iter()
            .map(|bookmark| (bookmark.address().text(), bookmark.title()))
            .collect()
    } else {
        HashMap::new()
    };
    let mut candidates: BTreeMap<String, Candidate> = BTreeMap::new();
    if from_history {
        for (index, page) in history.pages().iter().enumerate() {
            let title = marked
                .get(page.address().text())
                .copied()
                .or_else(|| page.title());
            if !holds(page.address(), title) {
                continue;
            }
            let found = candidate(&mut candidates, page.address(), page.title());
            found.score += history.frecency(index, now);
            found.typed += page.typed();
        }
    }
    if from_bookmarks {
        for bookmark in bookmarks.bookmarks() {
            if !holds(bookmark.address(), Some(bookmark.title())) {
                continue;
            }
            let found = candidate(&mut candidates, bookmark.address(), Some(bookmark.title()));
            found.title = Some(bookmark.title().to_owned());
            found.bookmarked = true;
            found.score += PRESENCE;
        }
    }
    if from_tabs {
        for window in session
            .windows()
            .iter()
            .filter(|window| window.kind() == kind)
        {
            for tab in window.tabs() {
                let Some(entry) = tab.current() else { continue };
                // The title it is matched by: its bookmark's, else its
                // page's in the history, else its own.
                let known = history
                    .page(entry.address.text())
                    .filter(|_| from_history)
                    .map(|page| page.title());
                let title = marked
                    .get(entry.address.text())
                    .copied()
                    .or_else(|| known.unwrap_or(entry.title.as_deref()));
                if !holds(&entry.address, title) {
                    continue;
                }
                let found = candidate(&mut candidates, &entry.address, entry.title.as_deref());
                if found.tab.is_none_or(|kept| tab.id() < kept) {
                    found.tab = Some(tab.id());
                }
                found.score += PRESENCE;
            }
        }
    }
    let suggestions = best(candidates, &pattern, &query);
    let completion = suggestions
        .first()
        .and_then(|(how, top)| completion(*how, top, &query));
    Ranked {
        suggestions: suggestions.into_iter().map(suggestion).collect(),
        completion,
    }
}

/// The suggestion a candidate `matched` makes: from its tab where it has
/// one, else from its bookmark, else from the history.
fn suggestion((matched, candidate): (Match, Candidate)) -> Suggestion {
    Suggestion {
        source: match (candidate.tab, candidate.bookmarked) {
            (Some(tab), _) => Source::Tab(tab),
            (None, true) => Source::Bookmark,
            (None, false) => Source::History,
        },
        address: candidate.address,
        title: candidate.title,
        matched,
    }
}

/// The candidates `pattern` matches, best first and at most
/// [`MOST_SUGGESTIONS`] of them.
fn best(
    candidates: BTreeMap<String, Candidate>,
    pattern: &Pattern,
    query: &str,
) -> Vec<(Match, Candidate)> {
    let mut suggestions: Vec<(Match, Candidate)> = candidates
        .into_values()
        .filter_map(|candidate| matched(&candidate, pattern, query).map(|how| (how, candidate)))
        .collect();
    suggestions.sort_by(|(left_match, left), (right_match, right)| {
        left_match
            .cmp(right_match)
            .then(Reverse(left.score).cmp(&Reverse(right.score)))
            .then(left.address.text().cmp(right.address.text()))
    });
    suggestions.truncate(MOST_SUGGESTIONS);
    suggestions
}

/// The completion of `query` by the top suggestion `top`, matched `how`:
/// only an exact or prefix match the person typed or bookmarked completes,
/// and to its host first.
fn completion(how: Match, top: &Candidate, query: &str) -> Option<String> {
    if !matches!(how, Match::Exact | Match::Prefix) || (top.typed == 0 && !top.bookmarked) {
        return None;
    }
    let address = bare(top.address.text());
    let address = if query.starts_with("www.") {
        address
    } else {
        without_www(address)
    };
    let host_end = address.find('/').unwrap_or(address.len());
    let completed = if query.len() < host_end {
        &address[..host_end]
    } else {
        address
    };
    let (head, rest) = completed.split_at_checked(query.len())?;
    (head.to_lowercase() == query).then(|| format!("{query}{rest}"))
}

#[cfg(test)]
mod tests;
