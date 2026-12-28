// SPDX-License-Identifier: Apache-2.0

//! The history's index, its log, its compaction and its clearing.

use proptest::prelude::{Strategy, any, prop, proptest};

use super::{History, Index, Retitled, Transition, Visit, read, written};
use crate::address::{Address, Origin, Site};
use crate::moment::{Moment, Span};
use crate::stored::Error;

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

fn address(host: &str, path: &str) -> Address {
    Address::new(
        &format!("https://{host}/{path}"),
        Some(Origin::new("https", host, 443).unwrap()),
    )
    .unwrap()
}

fn visit(host: &str, path: &str, seconds: i64, transition: Transition) -> Visit {
    Visit::new(
        address(host, path),
        Some(format!("{host} {path}")),
        at(seconds),
        transition,
    )
}

#[test]
fn a_transition_is_written_with_its_word_and_a_restore_is_never_recorded() {
    for transition in Transition::RECORDED {
        assert_eq!(Transition::of_word(transition.word()), Some(transition));
    }
    assert_eq!(Transition::Restored.word(), "restored");
    assert_eq!(Transition::of_word("restored"), None);
}

#[test]
fn the_index_counts_each_page_s_visits_typed_visits_and_times() {
    let mut index = Index::new();
    index.add(&visit("a.org", "", 20, Transition::Typed));
    index.add(&visit("a.org", "", 10, Transition::Link));
    index.add(&Visit::new(
        address("a.org", ""),
        None,
        at(30),
        Transition::Reload,
    ));
    let page = index.page("https://a.org/").unwrap();
    assert_eq!((page.visits(), page.typed()), (3, 1));
    assert_eq!((page.first(), page.last()), (at(10), at(30)));
    assert_eq!(page.title(), Some("a.org "));
    assert_eq!(page.address().text(), "https://a.org/");
    assert!(!page.hidden());
    let made = visit("a.org", "", 1, Transition::Bookmark);
    assert_eq!(made.title(), Some("a.org "));
    assert_eq!(
        (made.at(), made.transition()),
        (at(1), Transition::Bookmark)
    );
    assert_eq!(made.address().text(), "https://a.org/");
    assert!(!index.retitle("https://b.org/", "x"));
    assert!(!index.hide("https://b.org/"));
}

#[test]
fn most_visited_ranks_by_frecency_and_leaves_out_hidden_and_reloaded_pages() {
    let now = at(100 * 86_400);
    let mut index = Index::new();
    for day in [99, 98, 97] {
        index.add(&visit("often.org", "", day * 86_400, Transition::Link));
    }
    index.add(&visit("typed.org", "", 99 * 86_400, Transition::Typed));
    index.add(&visit("old.org", "", 0, Transition::Link));
    index.add(&visit("reloaded.org", "", 99 * 86_400, Transition::Reload));
    index.add(&visit("hidden.org", "", 99 * 86_400, Transition::Typed));
    index.add(&visit("tie.org", "", 99 * 86_400, Transition::Typed));
    index.hide("https://hidden.org/");
    let ranked: Vec<&str> = index
        .most_visited(now, 10)
        .iter()
        .map(|page| page.address().text())
        .collect();
    assert_eq!(
        ranked,
        [
            "https://often.org/",
            "https://tie.org/",
            "https://typed.org/",
            "https://old.org/"
        ]
    );
    assert_eq!(index.most_visited(now, 1).len(), 1);
    let scores = index.frecencies(now);
    assert_eq!(scores[0], 300);
    for (days, weight) in [(10, 70), (20, 50), (60, 30)] {
        let mut aged = Index::new();
        aged.add(&visit("x.org", "", 0, Transition::Bookmark));
        assert_eq!(aged.frecencies(at(days * 86_400))[0], weight * 140 / 100);
    }
}

#[test]
fn a_page_s_frecency_is_counted_from_its_own_visits() {
    let mut index = Index::new();
    index.add(&visit("a.org", "", 0, Transition::Typed));
    index.add(&visit("b.org", "", 0, Transition::Link));
    index.add(&visit("a.org", "", 10 * 86_400, Transition::Bookmark));
    let now = at(12 * 86_400);
    assert_eq!(index.frecency(0, now), 200 * 70 / 100 + 140);
    assert_eq!(index.frecency(1, now), 70);
    assert_eq!(
        [index.frecency(0, now), index.frecency(1, now)],
        *index.frecencies(now)
    );
    assert_eq!(index.frecency(2, now), 0);
}

#[test]
fn clearing_a_span_or_a_site_takes_their_visits_and_their_pages_away() {
    let mut index = Index::new();
    index.add(&visit("a.org", "", 10, Transition::Link));
    index.add(&visit("a.org", "", 20, Transition::Link));
    index.add(&visit("b.org", "", 15, Transition::Typed));
    index.add(&visit("www.c.org", "x", 30, Transition::Link));
    let cleared = index.cleared(Span {
        start: at(12),
        end: at(25),
    });
    assert_eq!(cleared.page("https://a.org/").unwrap().visits(), 1);
    assert!(cleared.page("https://b.org/").is_none());
    // A page that lost a visit loses the title that visit may have given;
    // one that lost none keeps its own.
    assert_eq!(cleared.page("https://a.org/").unwrap().title(), None);
    assert_eq!(
        cleared.page("https://www.c.org/x").unwrap().title(),
        Some("www.c.org x")
    );
    let cleared = index.cleared_of(&Site::named("c.org").unwrap());
    assert!(cleared.page("https://www.c.org/x").is_none());
    assert_eq!(cleared.visits().len(), 3);
    assert_eq!(index.cleared(Span::ALL).pages(), []);
    let recent: Vec<&str> = index
        .visited_within(Span {
            start: at(15),
            end: at(31),
        })
        .iter()
        .map(|page| page.address().text())
        .collect();
    assert_eq!(
        recent,
        ["https://www.c.org/x", "https://a.org/", "https://b.org/"]
    );
}

#[test]
fn a_log_holds_visits_titles_and_hidden_pages_and_reads_back_its_index() {
    let mut index = Index::new();
    index.add(&visit("a.org", "", 10, Transition::Link));
    index.add(&visit("b.org", "", 11, Transition::Typed));
    index.retitle("https://a.org/", "A");
    index.hide("https://b.org/");
    let read = read(&written(&index).unwrap()).unwrap();
    assert_eq!(read.index, index);
    assert_eq!(read.torn, None);
}

#[test]
fn a_record_cut_short_at_the_end_is_told_and_any_other_fault_refuses_the_log() {
    // Visits without a title, so that the log ends with the second visit.
    let mut index = Index::new();
    index.add(&Visit::new(
        address("a.org", ""),
        None,
        at(10),
        Transition::Link,
    ));
    index.add(&Visit::new(
        address("b.org", ""),
        None,
        at(11),
        Transition::Link,
    ));
    let bytes = written(&index).unwrap();
    let cut = &bytes[..bytes.len() - 3];
    let read = read(cut).unwrap();
    assert_eq!(read.index.pages().len(), 1);
    assert!(read.torn.is_some());
    // The first record's payload changed, the second whole behind it.
    let mut broken = bytes.clone();
    broken[b"atomos-web-history\n".len() + atomos_append::FRAME] ^= 1;
    assert!(matches!(super::read(&broken), Err(Error::Record { .. })));
    let mut undecoded = b"atomos-web-history\n".to_vec();
    undecoded.extend(atomos_append::framed(&[0xff]).unwrap());
    assert!(matches!(super::read(&undecoded), Err(Error::Cbor { .. })));
    assert!(matches!(
        super::read(b"atomos-web-other\n"),
        Err(Error::NotThisFormat { .. })
    ));
}

#[test]
fn a_record_that_names_no_page_or_no_known_kind_is_refused() {
    use crate::stored::{item, map, number, text_value};
    let log = |record: atomos_cbor::Value| {
        let mut bytes = b"atomos-web-history\n".to_vec();
        bytes.extend(atomos_append::framed(&item(&record)).unwrap());
        super::read(&bytes)
    };
    let title = map([(
        "title",
        map([
            ("address", text_value("https://a/")),
            ("title", text_value("t")),
        ]),
    )]);
    assert!(
        log(title)
            .unwrap_err()
            .to_string()
            .contains("the title of a page visited before")
    );
    assert!(
        log(map([("hidden", text_value("https://a/"))]))
            .unwrap_err()
            .to_string()
            .contains("visited before")
    );
    assert!(log(map([("other", number(1))])).is_err());
    let mut index = Index::new();
    index.add(&visit("a.org", "", 10, Transition::Link));
    let log = written(&index).unwrap();
    // The visit's payload changed and framed anew: a record read whole.
    let records = &log[b"atomos-web-history\n".len()..];
    let mut payload = atomos_append::read(records).unwrap().records[0]
        .payload
        .to_vec();
    let at = payload.windows(4).position(|part| part == b"link").unwrap();
    payload[at..at + 4].copy_from_slice(b"lunk");
    let mut bytes = b"atomos-web-history\n".to_vec();
    bytes.extend(atomos_append::framed(&payload).unwrap());
    assert!(
        super::read(&bytes)
            .unwrap_err()
            .to_string()
            .contains("transition")
    );
}

#[test]
fn a_history_opened_records_and_reads_back_after_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut opened = History::open(&path).unwrap();
    assert_eq!(opened.torn, None);
    opened
        .history
        .record(&visit("a.org", "", 10, Transition::Typed))
        .unwrap();
    opened
        .history
        .record_all(&[visit("b.org", "", 11, Transition::Link)])
        .unwrap();
    opened
        .history
        .retitle(&Retitled::new("https://a.org/".to_owned(), "A".to_owned()))
        .unwrap();
    opened
        .history
        .retitle(&Retitled::new("https://z.org/".to_owned(), "Z".to_owned()))
        .unwrap();
    assert!(opened.history.hide("https://b.org/").unwrap());
    assert!(!opened.history.hide("https://z.org/").unwrap());
    let index = opened.history.index().clone();
    drop(opened);
    let again = History::open(&path).unwrap();
    assert_eq!(again.history.index(), &index);
    assert_eq!(
        again
            .history
            .index()
            .page("https://a.org/")
            .unwrap()
            .title(),
        Some("A")
    );
}

#[test]
fn a_torn_last_record_is_dropped_by_compacting_and_the_log_goes_on_after_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut opened = History::open(&path).unwrap();
    opened
        .history
        .record(&visit("a.org", "", 10, Transition::Link))
        .unwrap();
    opened
        .history
        .record(&visit("b.org", "", 11, Transition::Link))
        .unwrap();
    drop(opened);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 2]).unwrap();
    let mut opened = History::open(&path).unwrap();
    assert!(opened.torn.is_some());
    opened
        .history
        .record(&visit("c.org", "", 12, Transition::Link))
        .unwrap();
    drop(opened);
    let pages: Vec<String> = History::open(&path)
        .unwrap()
        .history
        .index()
        .pages()
        .iter()
        .map(|page| page.address().text().to_owned())
        .collect();
    assert_eq!(pages, ["https://a.org/", "https://c.org/"]);
}

#[test]
fn clearing_history_takes_what_it_clears_off_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut opened = History::open(&path).unwrap();
    opened
        .history
        .record(&visit("secret.org", "", 10, Transition::Typed))
        .unwrap();
    opened
        .history
        .record(&visit("kept.org", "", 20, Transition::Typed))
        .unwrap();
    opened
        .history
        .clear_site(&Site::named("secret.org").unwrap())
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(6).any(|part| part == b"secret"));
    opened.history.clear(Span::ALL).unwrap();
    assert_eq!(opened.history.index().pages(), []);
    assert_eq!(std::fs::read(&path).unwrap(), b"atomos-web-history\n");
}

#[test]
fn a_log_grown_past_twice_its_compacted_size_is_compacted() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history");
    let mut opened = History::open(&path).unwrap();
    opened
        .history
        .record(&visit("a.org", "", 10, Transition::Typed))
        .unwrap();
    let title = "t".repeat(64 * 1024);
    for _ in 0..20 {
        opened
            .history
            .retitle(&Retitled::new("https://a.org/".to_owned(), title.clone()))
            .unwrap();
    }
    // Twenty titles of 64 KiB passed twice nothing and a mebibyte: the log
    // holds the one title left, not twenty.
    let length = std::fs::metadata(&path).unwrap().len();
    assert!(length < 10 * 64 * 1024, "{length}");
}

#[test]
fn a_history_that_cannot_be_written_says_so() {
    let directory = tempfile::tempdir().unwrap();
    assert!(History::open(&directory.path().join("absent/history")).is_err());
    let path = directory.path().join("history");
    // A record that says it is longer than a record may be: no crash's.
    std::fs::write(&path, b"atomos-web-history\n\xff\xff\xff\xff\0\0\0\0").unwrap();
    assert!(History::open(&path).is_err());
}

/// A visit drawn among a few pages and moments, of every transition.
fn visits() -> impl Strategy<Value = Vec<Visit>> {
    prop::collection::vec((0_u8..6, 0_i64..1_000, 0_usize..6, any::<bool>()), 0..60).prop_map(
        |drawn| {
            drawn
                .into_iter()
                .map(|(page, seconds, transition, titled)| {
                    let mut made = visit(
                        "p.org",
                        &page.to_string(),
                        seconds,
                        Transition::RECORDED[transition],
                    );
                    if !titled {
                        made.title = None;
                    }
                    made
                })
                .collect()
        },
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Compaction loses no visit and keeps their order: the log written
    /// from an index reads back as that index.
    #[test]
    fn compaction_loses_no_visit_and_keeps_their_order(visits in visits()) {
        let mut index = Index::new();
        for visit in &visits {
            index.add(visit);
        }
        let read = read(&written(&index).unwrap()).unwrap();
        assert_eq!(read.index.visits(), index.visits());
        assert_eq!(read.index, index);
        let order: Vec<Moment> = read.index.visits().iter().map(|visited| visited.at).collect();
        let drawn: Vec<Moment> = visits.iter().map(Visit::at).collect();
        assert_eq!(order, drawn);
    }

    /// A page's frecency counted from its own visits is what the walk of
    /// every visit gives it, before and after a clear.
    #[test]
    fn a_page_s_own_frecency_is_the_whole_walk_s(visits in visits(), now in 0_i64..2_000_000_000, start in 0_i64..1_000) {
        let mut index = Index::new();
        for visit in &visits {
            index.add(visit);
        }
        let cleared = index.cleared(Span { start: at(start), end: at(start + 100) });
        for index in [index, cleared] {
            let all = index.frecencies(at(now));
            let own: Vec<u64> = (0..index.pages().len()).map(|page| index.frecency(page, at(now))).collect();
            assert_eq!(own, all);
        }
    }

    /// Clearing a span leaves exactly the visits outside it, in order.
    #[test]
    fn clearing_a_span_leaves_exactly_the_visits_outside_it(visits in visits(), start in 0_i64..1_000, length in 0_i64..1_000) {
        let mut index = Index::new();
        for visit in &visits {
            index.add(visit);
        }
        let span = Span { start: at(start), end: at(start + length) };
        let kept: Vec<Moment> = index.cleared(span).visits().iter().map(|visited| visited.at).collect();
        let expected: Vec<Moment> = visits.iter().map(Visit::at).filter(|moment| !span.holds(*moment)).collect();
        assert_eq!(kept, expected);
    }
}
