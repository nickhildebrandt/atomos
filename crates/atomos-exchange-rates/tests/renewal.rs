// SPDX-License-Identifier: Apache-2.0

//! A run of the fetcher against a publisher on the loopback that stands
//! for the ECB over HTTPS, trusted alone: the ECB asked only where the
//! rates held are older than the newest published, the request as it was
//! sent, the document kept only where it reads whole and is of a later
//! day, and each failure keeping the rates held and said (decision 0369).

mod common;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_exchange_rates::cache::{Cache, DOCUMENT};
use atomos_exchange_rates::fetch::{Error, Fetcher, USER_AGENT};
use atomos_exchange_rates::program;
use atomos_exchange_rates::renewal::{Renewed, renew};
use atomos_http_agent::policy::EXCHANGE_RATES;
use atomos_testkit_servers::published::{Document, Published};
use jiff::civil::date;

use common::{Said, at, directory, fetched, of_day, unsaid};

/// The path the publisher publishes the document at, the ECB's.
const PATH: &str = "/stats/eurofxref/eurofxref-daily.xml";

/// Nothing judged by revocation: the publisher is of the test's own world.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// A fetcher of `published`'s document under the program's policy,
/// trusting its certificate alone, its host handed in.
fn fetcher(published: &Published) -> Fetcher {
    let url = published.url(PATH);
    Fetcher::new(
        atomos_https::Client::trusting_only(
            EXCHANGE_RATES,
            published.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reaching(&url),
        &url,
    )
}

/// A publisher of `body` at the ECB's path.
fn publishing(body: Vec<u8>) -> Published {
    let published = Published::start();
    published.publish(
        PATH,
        Document {
            body,
            ..Document::default()
        },
    );
    published
}

/// Verifies: REQ-RATES-4, REQ-RATES-7. Technique: state transition,
/// nothing held, then the newest held, then a later working day's moment
/// passed. Oracle: specification, the ECB asked only where the rates held
/// are older than the newest published, and what it answered kept.
#[test]
fn the_ecb_is_asked_only_once_a_newer_day_s_rates_are_published() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    let published = publishing(fetched());
    let fetcher = fetcher(&published);
    // Christmas Day 2026: 24 December's are the newest.
    let christmas = at("2026-12-25T12:00:00Z");
    let renewed = renew(&cache, &fetcher, christmas, &mut unsaid).expect("renewed");
    assert!(
        matches!(renewed, Renewed::Kept { date: kept, newest } if kept == date(2026, 12, 24) && newest == kept),
        "{renewed:?}"
    );
    assert_eq!(published.heard().len(), 1);
    assert_eq!(
        std::fs::read(directory.path().join(DOCUMENT)).expect("held"),
        fetched()
    );
    // Held: the next starts that day, on 26 December and on Monday morning
    // ask nothing.
    for now in [
        "2026-12-25T23:20:00Z",
        "2026-12-26T14:20:00Z",
        "2026-12-28T14:20:00Z",
    ] {
        let renewed = renew(&cache, &fetcher, at(now), &mut unsaid).expect("renewed");
        assert!(
            matches!(renewed, Renewed::Newest(held) if held == date(2026, 12, 24)),
            "{now}"
        );
    }
    assert_eq!(published.heard().len(), 1);
    // Monday 28 December after 16:00 in Frankfurt: asked, and the ECB's
    // document of that day kept.
    published.publish(
        PATH,
        Document {
            body: of_day("2026-12-28"),
            ..Document::default()
        },
    );
    let renewed =
        renew(&cache, &fetcher, at("2026-12-28T15:20:00Z"), &mut unsaid).expect("renewed");
    assert!(
        matches!(renewed, Renewed::Kept { date: kept, .. } if kept == date(2026, 12, 28)),
        "{renewed:?}"
    );
    let heard = published.heard();
    assert_eq!(heard.len(), 2);
    assert!(
        heard
            .iter()
            .all(|request| request.path == PATH && !request.conditional)
    );
    assert_eq!(
        cache.held().expect("read").expect("held").date,
        date(2026, 12, 28)
    );
}

/// Verifies: REQ-RATES-1. Technique: scenario, the request as the
/// publisher heard it, and a redirect answered. Oracle: specification,
/// decision 0369: a `GET` of the ECB's path that says its User-Agent,
/// accepts nothing packed, says nothing of the machine or a person, and
/// follows no redirect.
#[test]
fn the_request_says_only_its_user_agent_and_follows_no_redirect() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    let published = publishing(fetched());
    renew(
        &cache,
        &fetcher(&published),
        at("2026-12-25T12:00:00Z"),
        &mut unsaid,
    )
    .expect("renewed");
    let heard = published.heard();
    assert_eq!(heard.len(), 1);
    // Which fields, in any order: RFC 9110 section 5.3 gives the order of
    // fields of different names no meaning.
    let mut names: Vec<String> = heard[0]
        .headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["accept", "accept-encoding", "host", "user-agent"],
        "{:?}",
        heard[0].headers
    );
    let said = |wanted: &str| {
        heard[0]
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.clone())
    };
    assert_eq!(said("user-agent").as_deref(), Some(USER_AGENT));
    assert_eq!(said("accept").as_deref(), Some("*/*"));
    assert_eq!(said("accept-encoding").as_deref(), Some("identity"));
    // Sent elsewhere by a redirect: not followed, the rates held stay.
    let elsewhere = Published::start();
    elsewhere.publish(
        PATH,
        Document {
            body: of_day("2026-12-28"),
            ..Document::default()
        },
    );
    published.publish(
        PATH,
        Document {
            status: Some(301),
            location: Some(elsewhere.url(PATH)),
            ..Document::default()
        },
    );
    let renewed = renew(
        &cache,
        &fetcher(&published),
        at("2026-12-28T16:00:00Z"),
        &mut unsaid,
    )
    .expect("renewed");
    assert!(
        matches!(renewed, Renewed::Unfetched(Error::Status(301))),
        "{renewed:?}"
    );
    assert_eq!(published.heard().len(), 2);
    assert_eq!(elsewhere.heard().len(), 0);
    assert_eq!(
        cache.held().expect("read").expect("held").date,
        date(2026, 12, 24)
    );
}

/// Verifies: REQ-RATES-7. Technique: state transition, the ECB not yet
/// published (its document of the day held) and a copy older than the
/// day held. Oracle: specification, the rates held never go back, and a
/// document of the day held is not kept again.
#[test]
fn a_document_of_the_day_held_or_an_earlier_one_is_not_kept() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    cache.keep(&of_day("2026-12-23")).expect("kept");
    let modified = std::fs::metadata(cache.path())
        .expect("held")
        .modified()
        .expect("a time");
    for (answer, answered) in [
        ("2026-12-23", date(2026, 12, 23)),
        ("2026-12-22", date(2026, 12, 22)),
    ] {
        let published = publishing(of_day(answer));
        let renewed = renew(
            &cache,
            &fetcher(&published),
            at("2026-12-24T16:00:00Z"),
            &mut unsaid,
        )
        .expect("renewed");
        assert!(
            matches!(renewed, Renewed::Unpublished { answered: day, newest } if day == answered && newest == date(2026, 12, 24)),
            "{renewed:?}"
        );
        assert_eq!(published.heard().len(), 1);
    }
    assert_eq!(
        cache.held().expect("read").expect("held").date,
        date(2026, 12, 23)
    );
    assert_eq!(
        std::fs::metadata(cache.path())
            .expect("held")
            .modified()
            .expect("a time"),
        modified
    );
}

/// Verifies: REQ-RATES-7. Technique: boundary, a document of the day
/// after the machine's in Frankfurt at the last second of its day and at
/// the first of the next, and rates held of a day after it. Oracle:
/// specification, no rates of a day not yet begun in Frankfurt are kept,
/// and rates held of one are not the newest.
#[test]
fn no_rates_of_a_day_after_frankfurt_s_are_kept_or_taken_for_the_newest() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    cache.keep(&of_day("2026-12-23")).expect("kept");
    let published = publishing(of_day("2026-12-25"));
    // 23:59:59 on 24 December in Frankfurt: the 25th has not begun.
    let renewed = renew(
        &cache,
        &fetcher(&published),
        at("2026-12-24T22:59:59Z"),
        &mut unsaid,
    )
    .expect("renewed");
    assert!(
        matches!(renewed, Renewed::Ahead { answered, today } if answered == date(2026, 12, 25) && today == date(2026, 12, 24)),
        "{renewed:?}"
    );
    assert_eq!(
        cache.held().expect("read").expect("held").date,
        date(2026, 12, 23)
    );
    // Midnight in Frankfurt: it has.
    let renewed = renew(
        &cache,
        &fetcher(&published),
        at("2026-12-24T23:00:00Z"),
        &mut unsaid,
    )
    .expect("renewed");
    assert!(
        matches!(renewed, Renewed::Kept { date: kept, .. } if kept == date(2026, 12, 25)),
        "{renewed:?}"
    );
    // Rates held of 28 December on Christmas Day, the clock set back: not
    // the newest, and the ECB's of 24 December take their place.
    cache.keep(&of_day("2026-12-28")).expect("kept");
    let published = publishing(fetched());
    let renewed = renew(
        &cache,
        &fetcher(&published),
        at("2026-12-25T12:00:00Z"),
        &mut unsaid,
    )
    .expect("renewed");
    assert!(
        matches!(renewed, Renewed::Kept { date: kept, .. } if kept == date(2026, 12, 24)),
        "{renewed:?}"
    );
    assert_eq!(published.heard().len(), 1);
}

/// Verifies: REQ-RATES-8. Technique: fault injection, each failure of
/// the fetch the fetcher tells apart: a status, a packed answer, one too
/// large -- the bound, read whole, and a byte past it -- one cut short, no
/// answer, and one that is no day's rates. Oracle: specification, the
/// rates held stay, and the failure is its own.
#[test]
fn each_failed_fetch_keeps_the_rates_held() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    cache.keep(&of_day("2026-12-23")).expect("kept");
    let now = at("2026-12-24T16:00:00Z");
    let answering = |document: Document| {
        let published = Published::start();
        published.publish(PATH, document);
        let renewed = renew(&cache, &fetcher(&published), now, &mut unsaid).expect("renewed");
        assert_eq!(published.heard().len(), 1);
        renewed
    };
    let failed = answering(Document {
        status: Some(503),
        ..Document::default()
    });
    assert!(
        matches!(failed, Renewed::Unfetched(Error::Status(503))),
        "{failed:?}"
    );
    let packed = answering(Document {
        body: fetched(),
        headers: vec![("Content-Encoding".to_owned(), "gzip".to_owned())],
        ..Document::default()
    });
    let Renewed::Unfetched(error @ Error::Encoding(_)) = &packed else {
        panic!("refused as packed: {packed:?}");
    };
    assert_eq!(
        atomos_error::said(error),
        "the ECB's answer is packed, which was not asked for: the answer is coded as it was \
         not asked for: the body is coded in gzip, which was not accepted"
    );
    // The largest document itself is read whole, and one a byte longer
    // refused for its length.
    let largest = atomos_testkit_servers::bound::holds(
        atomos_exchange_rates::rates::LARGEST as u64,
        |length| {
            let published = Published::start();
            published.publish(
                PATH,
                Document {
                    body: vec![b' '; usize::try_from(length).expect("a length")],
                    ..Document::default()
                },
            );
            fetcher(&published).fetch()
        },
        |error| matches!(error, Error::TooLarge),
    );
    assert_eq!(largest, vec![b' '; atomos_exchange_rates::rates::LARGEST]);
    let cut = answering(Document {
        body: fetched(),
        cut: true,
        ..Document::default()
    });
    assert!(
        matches!(cut, Renewed::Unfetched(Error::Unread(_))),
        "{cut:?}"
    );
    let identity = answering(Document {
        body: of_day("2026-12-24"),
        headers: vec![("Content-Encoding".to_owned(), "identity".to_owned())],
        ..Document::default()
    });
    assert!(matches!(identity, Renewed::Kept { .. }), "{identity:?}");
    cache.keep(&of_day("2026-12-23")).expect("kept");
    // Nobody at the address.
    let gone = Published::start();
    let address = gone.url(PATH);
    drop(gone);
    let unasked = renew(
        &cache,
        &Fetcher::new(
            atomos_https::Client::new(EXCHANGE_RATES, unchecked()).reaching(&address),
            &address,
        ),
        now,
        &mut unsaid,
    )
    .expect("renewed");
    assert!(
        matches!(unasked, Renewed::Unfetched(Error::Unasked(_))),
        "{unasked:?}"
    );
    assert_eq!(
        cache.held().expect("read").expect("held").date,
        date(2026, 12, 23)
    );
}

/// Verifies: REQ-RATES-8. Technique: fault injection, a held document
/// that does not read. Oracle: specification, it is said, and the ECB's
/// document takes its place.
#[test]
fn a_held_document_that_does_not_read_is_said_and_replaced() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    std::fs::write(cache.path(), b"<html/>").expect("written");
    let published = publishing(fetched());
    let mut said = Vec::new();
    let renewed = renew(
        &cache,
        &fetcher(&published),
        at("2026-12-25T12:00:00Z"),
        &mut |error| {
            said.push(atomos_error::said(error));
        },
    )
    .expect("renewed");
    assert!(matches!(renewed, Renewed::Kept { .. }), "{renewed:?}");
    assert_eq!(said.len(), 1);
    assert!(
        said[0].starts_with("the rates held are no day's reference rates: "),
        "{said:?}"
    );
}

/// Verifies: REQ-RATES-8. Technique: state transition, a held document
/// that does not read while the ECB cannot be asked, over two runs.
/// Oracle: specification, the coordinator's ruling on decision 0369: a
/// state is said once, as it changes -- the document is set aside as it is
/// said -- and the next run says only its own outcome.
#[test]
fn a_held_document_that_does_not_read_is_said_once_and_set_aside() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    std::fs::write(cache.path(), b"<html/>").expect("written");
    let published = publishing(Vec::new());
    published.publish(
        PATH,
        Document {
            status: Some(503),
            ..Document::default()
        },
    );
    let mut said = Vec::new();
    for _ in 0..2 {
        let renewed = renew(
            &cache,
            &fetcher(&published),
            at("2026-12-25T12:00:00Z"),
            &mut |error| {
                said.push(atomos_error::said(error));
            },
        )
        .expect("renewed");
        assert!(
            matches!(renewed, Renewed::Unfetched(Error::Status(503))),
            "{renewed:?}"
        );
    }
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(!cache.path().exists());
    assert_eq!(published.heard().len(), 2);
}

/// Verifies: REQ-RATES-4, REQ-RATES-7, REQ-RATES-8. Technique: partition,
/// every outcome of a run as the program says it, and its exit status.
/// Oracle: specification, the lines decision 0369 gives each.
#[test]
fn the_fetcher_says_each_outcome_and_fails_only_for_its_own_fault() {
    let directory = directory();
    let held = directory.path().to_owned();
    let published = publishing(of_day("2026-12-23"));
    let run = |now: &str| {
        let said = Said::default();
        let mut journal = said.clone();
        let status = program::fetch(
            Some(held.clone()),
            &fetcher(&published),
            at(now),
            &mut journal,
        );
        (status, said.lines())
    };
    // Kept, though the ECB has not published the newest yet.
    assert_eq!(
        run("2026-12-24T16:00:00Z"),
        (
            0,
            "<6>[exchange-rates-kept] the ECB's rates of 2026-12-23 are kept\n\
             <6>[exchange-rates-not-published] the ECB has not published the rates of 2026-12-24 \
             yet\n"
                .to_owned()
        )
    );
    // Still not.
    assert_eq!(
        run("2026-12-24T17:00:00Z"),
        (
            0,
            "<6>[exchange-rates-not-published] the ECB's newest rates are of 2026-12-23, as held; \
             it has not published those of 2026-12-24 yet\n"
                .to_owned()
        )
    );
    // Newest held: nothing asked.
    assert_eq!(
        run("2026-12-24T12:00:00Z"),
        (
            0,
            "<7>[exchange-rates-current] the rates of 2026-12-23 held are the newest published; \
             the ECB was not asked\n"
                .to_owned()
        )
    );
    // Of a day not yet begun in Frankfurt.
    published.publish(
        PATH,
        Document {
            body: of_day("2026-12-25"),
            ..Document::default()
        },
    );
    assert_eq!(
        run("2026-12-24T17:00:00Z"),
        (
            0,
            "<4>[exchange-rates-ahead-of-the-clock] the ECB's document is of 2026-12-25, after \
             2026-12-24, the day in Frankfurt by the machine's clock; the rates held stay\n"
                .to_owned()
        )
    );
    // Unfetched, and malformed.
    published.publish(
        PATH,
        Document {
            status: Some(404),
            ..Document::default()
        },
    );
    assert_eq!(
        run("2026-12-24T17:00:00Z"),
        (
            0,
            "<4>[exchange-rates-not-fetched] the ECB answered 404; the rates held stay\n"
                .to_owned()
        )
    );
    published.publish(
        PATH,
        Document {
            body: b"<html/>".to_vec(),
            ..Document::default()
        },
    );
    let (status, said) = run("2026-12-24T17:00:00Z");
    assert_eq!(status, 0);
    assert!(
        said.starts_with(
            "<4>[exchange-rates-not-fetched] the reference rates' document, at line 1, column 1: "
        ) && said.ends_with("; the rates held stay\n"),
        "{said}"
    );
}

/// Verifies: REQ-RATES-8. Technique: fault injection, a held document
/// that does not read, a cache directory gone, none named. Oracle:
/// specification, the lines decision 0369 gives each, and status 1 for the
/// fetcher's own faults alone.
#[test]
fn the_fetcher_fails_only_for_its_own_fault() {
    let directory = directory();
    let held = directory.path().to_owned();
    let published = publishing(fetched());
    let run = |cache: Option<std::path::PathBuf>| {
        let said = Said::default();
        let mut journal = said.clone();
        let status = program::fetch(
            cache,
            &fetcher(&published),
            at("2026-12-25T12:00:00Z"),
            &mut journal,
        );
        (status, said.lines())
    };
    // A held document that does not read, said before it is replaced.
    std::fs::write(held.join(DOCUMENT), b"<html/>").expect("written");
    let (status, said) = run(Some(held.clone()));
    assert_eq!(status, 0);
    assert!(
        said.starts_with(
            "<4>[exchange-rates-held-unreadable] the rates held are no day's reference rates: "
        ) && said.contains("; the ECB's are fetched in their place\n")
            && said.ends_with("<6>[exchange-rates-kept] the ECB's rates of 2026-12-24 are kept\n"),
        "{said}"
    );
    // Not kept: the directory is gone.
    let gone = held.join("gone");
    let said = Said::default();
    let mut journal = said.clone();
    assert_eq!(
        program::fetch(
            Some(gone),
            &fetcher(&published),
            at("2026-12-25T12:00:00Z"),
            &mut journal
        ),
        1
    );
    assert!(
        said.lines()
            .starts_with("<3>[exchange-rates-not-kept] the rates fetched could not be kept: "),
        "{}",
        said.lines()
    );
    // A directory in the document's place: it reads as nothing and cannot
    // be set aside, the fetcher's own fault.
    let blocked = directory.path().join("blocked");
    std::fs::create_dir_all(blocked.join(DOCUMENT)).expect("a directory in its place");
    let (status, said) = run(Some(blocked));
    assert_eq!(status, 1);
    assert!(
        said.contains(
            "\n<3>[exchange-rates-not-kept] the rates held that do not read could not be set \
             aside: "
        ),
        "{said}"
    );
    // No cache directory named.
    let (status, said) = run(None);
    assert_eq!(status, 1);
    assert_eq!(
        said,
        "<3>[exchange-rates-no-cache] it keeps the rates in the cache directory systemd names, and \
         systemd named none (CACHE_DIRECTORY)\n"
    );
}
