// SPDX-License-Identifier: Apache-2.0

//! The address field's ranking over the open tabs, the bookmarks and the
//! history, and its invariants as properties.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use atomos_matching::Pattern;
use proptest::prelude::{prop, proptest};

use super::{MOST_SUGGESTIONS, Match, PRESENCE, Ranked, Scope, Source, candidate, matched, ranked};
use crate::address::{Address, Origin};
use crate::bookmarks::Bookmarks;
use crate::history::{Index, Transition, Visit};
use crate::moment::Moment;
use crate::session::{Commit, Entry, Kind, PageState, Session};

const DAY: i64 = 86_400;

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

/// The address `https://<host><path>`.
fn address(host: &str, path: &str) -> Address {
    Address::new(
        &format!("https://{host}{path}"),
        Some(Origin::new("https", host, 443).unwrap()),
    )
    .unwrap()
}

fn visited(
    index: &mut Index,
    address: &Address,
    title: &str,
    transition: Transition,
    when: Moment,
) {
    index.add(&Visit::new(
        address.clone(),
        Some(title.to_owned()),
        when,
        transition,
    ));
}

fn texts(ranked: &Ranked) -> Vec<&str> {
    ranked
        .suggestions
        .iter()
        .map(|suggestion| suggestion.address.text())
        .collect()
}

/// A session of one window of `kind` with a tab at each address.
fn tabs(session: &mut Session, kind: Kind, addresses: &[&Address]) {
    let window = session.open_window(kind);
    for address in addresses {
        let tab = session.open_tab(window, None, at(0)).unwrap();
        let entry = Entry {
            address: (*address).clone(),
            title: Some("Tab".to_owned()),
            state: PageState::default(),
        };
        session
            .commit(tab, Commit::New(entry), Transition::Link, at(0))
            .unwrap();
    }
}

#[test]
fn a_first_character_asks_one_source_alone() {
    assert_eq!(Scope::of("%mail"), (Scope::Tabs, "mail"));
    assert_eq!(Scope::of("*mail"), (Scope::Bookmarks, "mail"));
    assert_eq!(Scope::of("^mail"), (Scope::History, "mail"));
    assert_eq!(Scope::of("mail"), (Scope::All, "mail"));
    assert_eq!(Scope::of(""), (Scope::All, ""));
}

#[test]
fn an_exact_match_comes_first_then_a_prefix_then_a_word_s_start_then_any() {
    let mut index = Index::new();
    let now = at(10 * DAY);
    // The page that matches at a word's start alone is visited most: it
    // still ranks last.
    for day in 0..10 {
        visited(
            &mut index,
            &address("my.example.org", "/"),
            "Mine",
            Transition::Typed,
            at(day * DAY),
        );
    }
    visited(
        &mut index,
        &address("www.example.org", "/"),
        "Home",
        Transition::Link,
        now,
    );
    visited(
        &mut index,
        &address("example.org", "/blog"),
        "Blog",
        Transition::Link,
        now,
    );
    let result = ranked(
        "example.org",
        Kind::Kept,
        &Session::new(),
        &Bookmarks::new(),
        &index,
        now,
    );
    let matched: Vec<(&str, Match)> = result
        .suggestions
        .iter()
        .map(|suggestion| (suggestion.address.text(), suggestion.matched))
        .collect();
    assert_eq!(
        matched,
        [
            ("https://www.example.org/", Match::Exact),
            ("https://example.org/blog", Match::Prefix),
            ("https://my.example.org/", Match::WordStart),
        ]
    );
    assert!(
        result
            .suggestions
            .iter()
            .all(|suggestion| suggestion.source == Source::History)
    );
    assert_eq!(result.suggestions[0].title.as_deref(), Some("Home"));
}

#[test]
fn a_word_typed_that_begins_a_word_of_the_title_or_host_ranks_before_one_inside() {
    let mut index = Index::new();
    let now = at(DAY);
    visited(
        &mut index,
        &address("docs.test", "/std"),
        "Rust Standard Library",
        Transition::Link,
        now,
    );
    visited(
        &mut index,
        &address("a.test", "/glib"),
        "G",
        Transition::Typed,
        now,
    );
    visited(
        &mut index,
        &address("library.test", "/"),
        "Books",
        Transition::Link,
        now,
    );
    visited(
        &mut index,
        &address("lib", "/"),
        "Host",
        Transition::Link,
        now,
    );
    let result = ranked(
        "lib",
        Kind::Kept,
        &Session::new(),
        &Bookmarks::new(),
        &index,
        now,
    );
    let matched: Vec<(&str, Match)> = result
        .suggestions
        .iter()
        .map(|suggestion| (suggestion.address.text(), suggestion.matched))
        .collect();
    assert_eq!(
        matched,
        [
            ("https://lib/", Match::Exact),
            ("https://library.test/", Match::Prefix),
            ("https://docs.test/std", Match::WordStart),
            ("https://a.test/glib", Match::Anywhere),
        ]
    );
}

#[test]
fn within_a_class_frecency_ranks_and_then_the_address() {
    let mut index = Index::new();
    let now = at(100 * DAY);
    visited(
        &mut index,
        &address("old.test", "/"),
        "Rust old",
        Transition::Typed,
        at(0),
    );
    visited(
        &mut index,
        &address("new.test", "/"),
        "Rust new",
        Transition::Link,
        now,
    );
    visited(
        &mut index,
        &address("b.test", "/"),
        "Rust b",
        Transition::Reload,
        now,
    );
    visited(
        &mut index,
        &address("a.test", "/"),
        "Rust a",
        Transition::Reload,
        now,
    );
    let result = ranked(
        "rust",
        Kind::Kept,
        &Session::new(),
        &Bookmarks::new(),
        &index,
        now,
    );
    assert_eq!(
        texts(&result),
        [
            "https://new.test/",
            "https://old.test/",
            "https://a.test/",
            "https://b.test/"
        ]
    );
    assert_eq!(result.completion, None);
}

#[test]
fn every_word_typed_must_stand_in_the_title_or_the_address() {
    let mut index = Index::new();
    visited(
        &mut index,
        &address("docs.test", "/std"),
        "Rust Standard Library",
        Transition::Link,
        at(0),
    );
    let session = Session::new();
    let bookmarks = Bookmarks::new();
    let found = |typed: &str| {
        texts(&ranked(
            typed,
            Kind::Kept,
            &session,
            &bookmarks,
            &index,
            at(0),
        ))
        .len()
    };
    assert_eq!(found("RUST library"), 1);
    assert_eq!(found("docs std"), 1);
    assert_eq!(found("rust python"), 0);
    assert_eq!(found("   "), 0);
    assert_eq!(found("^"), 0);
}

#[test]
fn a_bookmark_and_an_open_tab_count_as_a_visit_typed_today() {
    let now = at(DAY);
    let mut index = Index::new();
    visited(
        &mut index,
        &address("history.test", "/"),
        "Page",
        Transition::Link,
        now,
    );
    let mut bookmarks = Bookmarks::new();
    bookmarks
        .add(address("bookmark.test", "/"), "Page marked", at(0))
        .unwrap();
    let mut session = Session::new();
    tabs(&mut session, Kind::Kept, &[&address("tab.test", "/")]);
    let result = ranked("page", Kind::Kept, &session, &bookmarks, &index, now);
    assert_eq!(
        texts(&result),
        ["https://bookmark.test/", "https://history.test/"],
        "the tab's title is no page"
    );
    let result = ranked("test", Kind::Kept, &session, &bookmarks, &index, now);
    assert_eq!(
        texts(&result),
        [
            "https://bookmark.test/",
            "https://tab.test/",
            "https://history.test/"
        ]
    );
    assert_eq!(result.suggestions[0].source, Source::Bookmark);
    assert!(matches!(result.suggestions[1].source, Source::Tab(_)));
    assert_eq!(result.suggestions[0].title.as_deref(), Some("Page marked"));
}

#[test]
fn a_scope_asks_its_source_alone() {
    let now = at(DAY);
    let mut index = Index::new();
    visited(
        &mut index,
        &address("history.test", "/"),
        "Test",
        Transition::Link,
        now,
    );
    let mut bookmarks = Bookmarks::new();
    bookmarks
        .add(address("bookmark.test", "/"), "Test", at(0))
        .unwrap();
    let mut session = Session::new();
    tabs(&mut session, Kind::Kept, &[&address("tab.test", "/")]);
    let only = |typed: &str| ranked(typed, Kind::Kept, &session, &bookmarks, &index, now);
    assert_eq!(texts(&only("%test")), ["https://tab.test/"]);
    assert_eq!(texts(&only("*test")), ["https://bookmark.test/"]);
    assert_eq!(texts(&only("^test")), ["https://history.test/"]);
}

#[test]
fn a_private_window_is_offered_no_kept_window_s_tab_and_the_other_way_round() {
    let mut session = Session::new();
    tabs(&mut session, Kind::Kept, &[&address("kept.test", "/")]);
    tabs(
        &mut session,
        Kind::Private,
        &[&address("private.test", "/"), &address("private.test", "/")],
    );
    let (bookmarks, index) = (Bookmarks::new(), Index::new());
    let kept = ranked("test", Kind::Kept, &session, &bookmarks, &index, at(0));
    assert_eq!(texts(&kept), ["https://kept.test/"]);
    let private = ranked("test", Kind::Private, &session, &bookmarks, &index, at(0));
    assert_eq!(texts(&private), ["https://private.test/"]);
    // Of two tabs at one address, the one opened first is switched to.
    let first = session.windows()[1].tabs()[0].id();
    assert_eq!(private.suggestions[0].source, Source::Tab(first));
}

#[test]
fn an_empty_tab_offers_nothing() {
    let mut session = Session::new();
    let window = session.open_window(Kind::Kept);
    session.open_tab(window, None, at(0)).unwrap();
    let result = ranked(
        "test",
        Kind::Kept,
        &session,
        &Bookmarks::new(),
        &Index::new(),
        at(0),
    );
    assert_eq!(result, Ranked::default());
}

#[test]
fn the_field_completes_to_a_typed_or_bookmarked_page_s_host_then_its_address() {
    let now = at(DAY);
    let mut index = Index::new();
    visited(
        &mut index,
        &address("www.example.org", "/docs/intro"),
        "Intro",
        Transition::Typed,
        now,
    );
    visited(
        &mut index,
        &address("linked.test", "/page"),
        "Linked",
        Transition::Link,
        now,
    );
    let mut bookmarks = Bookmarks::new();
    bookmarks
        .add(address("marked.test", "/a"), "Marked", at(0))
        .unwrap();
    let session = Session::new();
    let completion =
        |typed: &str| ranked(typed, Kind::Kept, &session, &bookmarks, &index, now).completion;
    assert_eq!(completion("exa").as_deref(), Some("example.org"));
    assert_eq!(completion("EXA").as_deref(), Some("example.org"));
    assert_eq!(completion("www.exa").as_deref(), Some("www.example.org"));
    assert_eq!(
        completion("example.org/d").as_deref(),
        Some("example.org/docs/intro")
    );
    assert_eq!(completion("mar").as_deref(), Some("marked.test"));
    assert_eq!(completion("lin"), None, "a page only followed by a link");
    assert_eq!(completion("intro"), None, "a match of the title alone");
}

#[test]
fn no_more_than_twenty_five_suggestions_are_given() {
    let mut index = Index::new();
    for number in 0..40 {
        visited(
            &mut index,
            &address(&format!("p{number}.test"), "/"),
            "Page",
            Transition::Link,
            at(0),
        );
    }
    let result = ranked(
        "page",
        Kind::Kept,
        &Session::new(),
        &Bookmarks::new(),
        &index,
        at(0),
    );
    assert_eq!(result.suggestions.len(), MOST_SUGGESTIONS);
}

/// The ranking as it was before the sources were matched first: every
/// page, bookmark and tab copied and scored, and matched after -- the
/// oracle the ranking that matches first must equal, row for row.
fn reference(
    typed: &str,
    kind: Kind,
    session: &Session,
    bookmarks: &Bookmarks,
    history: &Index,
    now: Moment,
) -> Vec<(Match, String, Option<String>)> {
    let (scope, query) = Scope::of(typed);
    let Some(pattern) = Pattern::new(query) else {
        return Vec::new();
    };
    let query = query.trim().to_lowercase();
    let mut candidates = BTreeMap::new();
    if matches!(scope, Scope::All | Scope::History) {
        let scores = history.frecencies(now);
        for (page, score) in history.pages().iter().zip(scores) {
            let found = candidate(&mut candidates, page.address(), page.title());
            found.score += score;
            found.typed += page.typed();
        }
    }
    if matches!(scope, Scope::All | Scope::Bookmarks) {
        for bookmark in bookmarks.bookmarks() {
            let found = candidate(&mut candidates, bookmark.address(), Some(bookmark.title()));
            found.title = Some(bookmark.title().to_owned());
            found.bookmarked = true;
            found.score += PRESENCE;
        }
    }
    if matches!(scope, Scope::All | Scope::Tabs) {
        for window in session
            .windows()
            .iter()
            .filter(|window| window.kind() == kind)
        {
            for tab in window.tabs() {
                let Some(entry) = tab.current() else { continue };
                let found = candidate(&mut candidates, &entry.address, entry.title.as_deref());
                if found.tab.is_none_or(|kept| tab.id() < kept) {
                    found.tab = Some(tab.id());
                }
                found.score += PRESENCE;
            }
        }
    }
    let mut found: Vec<_> = candidates
        .into_values()
        .filter_map(|candidate| matched(&candidate, &pattern, &query).map(|how| (how, candidate)))
        .collect();
    found.sort_by(|(left_match, left), (right_match, right)| {
        left_match
            .cmp(right_match)
            .then(Reverse(left.score).cmp(&Reverse(right.score)))
            .then(left.address.text().cmp(right.address.text()))
    });
    found.truncate(MOST_SUGGESTIONS);
    found
        .into_iter()
        .map(|(how, candidate)| (how, candidate.address.text().to_owned(), candidate.title))
        .collect()
}

#[test]
fn a_page_whose_texts_hold_a_word_typed_only_together_matches_as_before() {
    let mut index = Index::new();
    visited(
        &mut index,
        &address("news.example", "/"),
        "Weekly",
        Transition::Link,
        at(0),
    );
    visited(
        &mut index,
        &address("docs.example", "/"),
        "Other",
        Transition::Typed,
        at(0),
    );
    let mut bookmarks = Bookmarks::new();
    bookmarks
        .add(address("docs.example", "/"), "Weekly docs", at(0))
        .unwrap();
    let mut session = Session::new();
    tabs(
        &mut session,
        Kind::Kept,
        &[&address("tab.example", "/"), &address("news.example", "/")],
    );
    for typed in [
        "news weekly",
        "docs weekly",
        "weekly",
        "tab",
        "%tab",
        "^weekly",
        "*docs",
        "other",
    ] {
        let result = ranked(typed, Kind::Kept, &session, &bookmarks, &index, at(DAY));
        let got: Vec<_> = result
            .suggestions
            .iter()
            .map(|suggestion| {
                (
                    suggestion.matched,
                    suggestion.address.text().to_owned(),
                    suggestion.title.clone(),
                )
            })
            .collect();
        assert_eq!(
            got,
            reference(typed, Kind::Kept, &session, &bookmarks, &index, at(DAY)),
            "{typed}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Matching the sources' texts first ranks as copying and scoring every
    /// page did: the same rows, in the same order, with the same titles.
    #[test]
    fn matching_the_sources_first_ranks_as_scoring_every_page_did(
        visits in prop::collection::vec((0_usize..6, 0_usize..4, 0_usize..7, 0_i64..200, 0_usize..3), 0..40),
        marks in prop::collection::vec((0_usize..6, 0_usize..4, 0_usize..3), 0..6),
        open in prop::collection::vec((0_usize..6, 0_usize..4), 0..5),
        typed in 0_usize..10,
    ) {
        let hosts = ["example.org", "www.example.org", "example.com", "org.example", "ex.test", "mple.org"];
        let paths = ["/", "/example.org", "/a", "/b/c"];
        let titles = ["Title", "Weekly news", "Docs"];
        let queries = ["example", "www.exa", "news", "docs ex", "%exa", "*news", "^org", "b/c", "mple", "title weekly"];
        let transitions = Transition::RECORDED;
        let mut index = Index::new();
        for (host, path, transition, day, title) in &visits {
            let page = address(hosts[*host], paths[*path]);
            visited(&mut index, &page, titles[*title], transitions[*transition % transitions.len()], at(day * DAY));
        }
        let mut bookmarks = Bookmarks::new();
        for (host, path, title) in &marks {
            let page = address(hosts[*host], paths[*path]);
            if bookmarks.find(page.text()).is_none() {
                bookmarks.add(page, titles[*title], at(0)).unwrap();
            }
        }
        let pages: Vec<Address> = open.iter().map(|(host, path)| address(hosts[*host], paths[*path])).collect();
        let mut session = Session::new();
        tabs(&mut session, Kind::Kept, &pages.iter().collect::<Vec<_>>());
        tabs(&mut session, Kind::Private, &pages.iter().take(1).collect::<Vec<_>>());
        let query = queries[typed];
        let result = ranked(query, Kind::Kept, &session, &bookmarks, &index, at(200 * DAY));
        let got: Vec<_> = result
            .suggestions
            .iter()
            .map(|suggestion| (suggestion.matched, suggestion.address.text().to_owned(), suggestion.title.clone()))
            .collect();
        assert_eq!(got, reference(query, Kind::Kept, &session, &bookmarks, &index, at(200 * DAY)));
    }

    /// The ranking's invariants over any history and bookmarks: the
    /// matches never get better down the list, an exact match of a page
    /// typed in whole comes first, no address is offered twice, and no more
    /// than the most are offered.
    #[test]
    fn an_exact_typed_match_comes_first_and_the_matches_never_get_better_down_the_list(
        visits in prop::collection::vec((0_usize..6, 0_usize..4, 0_usize..7, 0_i64..200), 0..60),
        marks in prop::collection::vec((0_usize..6, 0_usize..4), 0..6),
        typed in 0_usize..6,
    ) {
        let hosts = ["example.org", "www.example.org", "example.com", "org.example", "ex.test", "mple.org"];
        let paths = ["/", "/example.org", "/a", "/b/c"];
        let transitions = Transition::RECORDED;
        let mut index = Index::new();
        for (host, path, transition, day) in &visits {
            let page = address(hosts[*host], paths[*path]);
            let transition = transitions[*transition % transitions.len()];
            visited(&mut index, &page, "Title", transition, at(day * DAY));
        }
        let mut bookmarks = Bookmarks::new();
        for (host, path) in &marks {
            let page = address(hosts[*host], paths[*path]);
            if bookmarks.find(page.text()).is_none() {
                bookmarks.add(page, "Mark", at(0)).unwrap();
            }
        }
        let query = hosts[typed];
        let result = ranked(query, Kind::Kept, &Session::new(), &bookmarks, &index, at(200 * DAY));
        assert!(result.suggestions.len() <= MOST_SUGGESTIONS);
        for pair in result.suggestions.windows(2) {
            assert!(pair[0].matched <= pair[1].matched);
        }
        let mut seen: Vec<&str> = texts(&result);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), result.suggestions.len());
        let exact = index
            .pages()
            .iter()
            .map(|page| page.address().clone())
            .chain(bookmarks.bookmarks().iter().map(|bookmark| bookmark.address().clone()))
            .any(|page| page.text() == format!("https://{query}/"));
        if exact {
            assert_eq!(result.suggestions[0].matched, Match::Exact);
        }
        if let Some(completion) = &result.completion {
            assert!(completion.starts_with(query));
        }
    }
}
