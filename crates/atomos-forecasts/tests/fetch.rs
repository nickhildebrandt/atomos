// SPDX-License-Identifier: Apache-2.0

//! The request MET is sent and what its answer's head says, against a
//! server on the loopback that hears every header and answers with any
//! head: the path with the cell's centre alone, the User-Agent MET's terms
//! ask for, gzip accepted, `If-Modified-Since` where a date is held; a 203
//! read and said once a day; MET's lifetime -- `Expires` less `Date` --
//! followed whatever the machine's clock says, an `Expires` that does not
//! read or is past none, one too far six hours, and an answer that is no
//! forecast waited out for it; a cut or overlong answer and a server that
//! cannot be reached each a failure with its cause. Plain HTTP, which the
//! program's own policy refuses, so that the test reads the request as it
//! was sent.

mod common;

use atomos_forecasts::fetch::{Error, Fetched, Fetcher, LARGEST_TRANSFER};
use atomos_forecasts::interface::Request;
use atomos_forecasts::service::{Answer, Service};
use atomos_forecasts_interface::reply::Cause;
use atomos_http_agent::Failure;
use atomos_http_agent::policy::FORECASTS;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_FETCHED, FORECASTS_NOT_FETCHED, FORECASTS_PRODUCT_DEPRECATED,
};
use atomos_testkit_servers::http::{self, Asked, Cut, Origin, Server, Settings};

use common::{MODIFIED, Moved, NOW, PATH, Said, cache_in, oslo, oslo_answer, packed, unchecked};

/// A server on the loopback that answers every request with `answer`, as
/// MET does: the base address to ask, and the server, which keeps what it
/// heard.
fn answering(answer: http::Answer) -> (String, Server<impl Origin>) {
    let server = Server::start(
        move |_: &Asked<'_>| answer.clone(),
        Settings::closing("the stand-in for MET"),
    );
    (format!("http://{}{PATH}", server.address()), server)
}

/// The one request `server` heard, its head read by the one reader of
/// HTTP/1.1's heads.
fn heard(server: &Server<impl Origin>) -> atomos_http::Request {
    server.record(|record| {
        assert_eq!(record.exchanges.len(), 1, "{record:?}");
        record.exchanges[0].request.clone()
    })
}

/// A fetcher of `base` over plain HTTP, reaching its host, under the
/// program's policy otherwise.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's server on the loopback, asked over plain HTTP (CONTRIBUTING.md §5d rule 38)"
)]
fn fetcher(base: &str) -> Fetcher {
    let policy = FORECASTS.plain("a test's server on the loopback");
    Fetcher::new(
        atomos_https::Client::new(policy, unchecked()).reaching(base),
        base,
    )
}

/// An answer of `status`, with `fields` and `body`.
fn answer(status: u16, fields: &[(&str, &str)], body: Vec<u8>) -> http::Answer {
    fields
        .iter()
        .fold(http::Answer::new(status), |answer, (name, value)| {
            answer.with(name, value)
        })
        .with_body(body)
}

#[test]
fn met_is_asked_for_the_cell_s_centre_as_its_terms_ask_and_a_203_is_read() {
    let body = packed(&oslo_answer());
    let (base, server) = answering(answer(
        203,
        &[
            ("Content-Encoding", "gzip"),
            ("Last-Modified", MODIFIED),
            ("Expires", "Mon, 21 Dec 2026 01:37:13 GMT"),
            ("Date", "Mon, 21 Dec 2026 01:07:13 GMT"),
        ],
        body,
    ));
    let fetch = fetcher(&base).fetch(&oslo(), None, NOW);
    assert_eq!(
        fetch.expires.as_deref(),
        Some("Mon, 21 Dec 2026 01:37:13 GMT")
    );
    assert_eq!(fetch.date.as_deref(), Some("Mon, 21 Dec 2026 01:07:13 GMT"));
    let fetched = fetch.outcome.expect("fetched");
    let heard = heard(&server);
    assert_eq!(
        (heard.method(), heard.target()),
        ("GET", format!("{PATH}?lat=59.92&lon=10.76").as_str())
    );
    assert_eq!(
        heard.fields().text("user-agent"),
        Some(concat!(
            "atomos-forecasts/",
            env!("CARGO_PKG_VERSION"),
            " +https://atomos.ts13.de"
        ))
    );
    assert_eq!(
        heard.fields().text("user-agent"),
        Some(atomos_forecasts::USER_AGENT)
    );
    assert_eq!(heard.fields().text("accept-encoding"), Some("gzip"));
    assert_eq!(heard.fields().text("if-modified-since"), None);
    // Nothing else of the machine's or a person's: no cookie, no
    // referrer, no language.
    let names: Vec<String> = heard
        .fields()
        .iter()
        .map(|field| field.name().to_ascii_lowercase())
        .collect();
    for name in &names {
        assert!(
            ["host", "user-agent", "accept-encoding", "accept"].contains(&name.as_str()),
            "{names:?}"
        );
    }
    let Fetched::Forecast {
        answer,
        modified,
        deprecated,
    } = fetched
    else {
        panic!("a forecast: {fetched:?}");
    };
    assert!(deprecated);
    assert_eq!(modified.as_deref(), Some(MODIFIED));
    assert_eq!(answer.updated, 1_797_812_932);
}

#[test]
fn a_forecast_held_is_asked_whether_it_changed_since_its_date() {
    let (base, server) = answering(answer(304, &[], Vec::new()));
    let fetch = fetcher(&base).fetch(&oslo(), Some(MODIFIED), NOW);
    assert_eq!(fetch.outcome.expect("fetched"), Fetched::Unchanged);
    assert_eq!((fetch.expires, fetch.date), (None, None));
    assert_eq!(
        heard(&server).fields().text("if-modified-since"),
        Some(MODIFIED)
    );
}

/// A server that answers 203 with MET's answer for Oslo and `fields`
/// beside its Last-Modified.
fn deprecated(fields: &[(&str, &str)]) -> (String, Server<impl Origin>) {
    let fields = [&[("Last-Modified", MODIFIED)][..], fields].concat();
    answering(answer(203, &fields, oslo_answer()))
}

#[test]
fn met_s_lifetime_is_followed_by_the_machine_s_clock_and_a_deprecation_said_once_a_day() {
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let service_of = |base: &str| {
        Service::new(
            cache_in(directory.path()),
            fetcher(base),
            clock.clock(),
            said.journal(),
        )
    };
    let current = |fields: &[(&str, &str)]| {
        let (base, server) = deprecated(fields);
        let Answer::Forecast(forecast) = service_of(&base).answer(Request::Forecast(oslo()), 1_000)
        else {
            panic!("a forecast");
        };
        (forecast, heard(&server))
    };
    // MET's Date 01:07:13 and Expires 01:37:13, the machine's clock at
    // 01:31:04: half an hour from now, not six minutes.
    let (forecast, _) = current(&[
        ("Date", "Mon, 21 Dec 2026 01:07:13 GMT"),
        ("Expires", "Mon, 21 Dec 2026 01:37:13 GMT"),
    ]);
    assert_eq!(forecast.expires, NOW + 1_800);
    assert!(
        said.carried(&FORECASTS_FETCHED, Priority::Info, &["203", " 1800 s"]),
        "{:?}",
        said.recording()
    );
    // The clock two hours slow: half an hour from now, not two and a half.
    clock.to(1_800);
    let (forecast, heard) = current(&[
        ("Date", "Mon, 21 Dec 2026 04:01:04 GMT"),
        ("Expires", "Mon, 21 Dec 2026 04:31:04 GMT"),
    ]);
    assert_eq!(heard.fields().text("if-modified-since"), Some(MODIFIED));
    assert_eq!(forecast.expires, NOW + 1_800 + 1_800);
    // Each 203 said once that day.
    let warned = || {
        said.texts(&FORECASTS_PRODUCT_DEPRECATED, Priority::Warning)
            .len()
    };
    assert_eq!(warned(), 1, "{:?}", said.recording());
    // An Expires of 0, one that is no date, and one before Date: none,
    // and a minute.
    for (at, expires) in [
        (3_600, "0"),
        (3_660, "soon"),
        (3_720, "Mon, 21 Dec 2026 01:00:00 GMT"),
    ] {
        clock.to(at);
        let (forecast, _) = current(&[
            ("Date", "Mon, 21 Dec 2026 01:07:13 GMT"),
            ("Expires", expires),
        ]);
        assert_eq!(forecast.expires, NOW + at + 60, "{expires}");
    }
    // A year: six hours.
    clock.to(3_780);
    let (forecast, _) = current(&[
        ("Date", "Mon, 21 Dec 2026 01:07:13 GMT"),
        ("Expires", "Tue, 21 Dec 2027 01:07:13 GMT"),
    ]);
    assert_eq!(forecast.expires, NOW + 3_780 + 6 * 3_600);
    // None: half an hour; and a day later, the deprecation said again.
    clock.to(86_400 + 3_780);
    let (forecast, _) = current(&[]);
    assert_eq!(forecast.expires, NOW + 86_400 + 3_780 + 1_800);
    assert_eq!(warned(), 2, "{:?}", said.recording());
}

#[test]
fn an_answer_that_is_no_forecast_is_not_asked_again_before_its_lifetime() {
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let (base, server) = answering(answer(
        200,
        &[
            ("Date", "Mon, 21 Dec 2026 01:07:13 GMT"),
            ("Expires", "Mon, 21 Dec 2026 01:17:13 GMT"),
        ],
        b"{}".to_vec(),
    ));
    let service = Service::new(
        cache_in(directory.path()),
        fetcher(&base),
        clock.clock(),
        said.journal(),
    );
    assert_eq!(
        service.answer(Request::Forecast(oslo()), 1_000),
        Answer::Unavailable(Cause::Malformed)
    );
    heard(&server);
    drop(server);
    // Said with its wait, the answer's own lifetime, and its cause.
    assert!(
        said.carried(
            &FORECASTS_NOT_FETCHED,
            Priority::Warning,
            &[" 600 s: ", "MET's answer is no forecast"]
        ),
        "{:?}",
        said.recording()
    );
    // The server is gone: a request would be a failure of the network.
    clock.to(599);
    assert_eq!(
        service.answer(Request::Forecast(oslo()), 1_000),
        Answer::Unavailable(Cause::Malformed)
    );
    clock.to(600);
    assert_eq!(
        service.answer(Request::Forecast(oslo()), 1_000),
        Answer::Unavailable(Cause::Network)
    );
}

#[test]
fn an_answer_cut_short_too_long_or_not_reached_is_a_failure_with_its_cause() {
    // Cut: its whole length said, half of it sent.
    let body = oslo_answer();
    let (base, server) = answering(
        http::Answer::new(200)
            .with_body(body)
            .cut_after(100, Cut::Closed),
    );
    let error = fetcher(&base)
        .fetch(&oslo(), None, NOW)
        .outcome
        .expect_err("cut");
    heard(&server);
    assert!(
        matches!(error, Error::Unread(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.cause(), Cause::Network);
    // As long as read, read whole -- MET's answer padded to it -- and a
    // byte longer refused for its length.
    let read = atomos_testkit_servers::bound::holds(
        LARGEST_TRANSFER,
        |length| {
            let mut body = oslo_answer();
            body.resize(usize::try_from(length).expect("a length"), b' ');
            let (base, server) = answering(answer(200, &[], body));
            let outcome = fetcher(&base).fetch(&oslo(), None, NOW).outcome;
            heard(&server);
            outcome
        },
        |error| matches!(error, Error::TooLarge),
    );
    assert!(matches!(read, Fetched::Forecast { .. }), "{read:?}");
    // Nobody there.
    let (_held, refusing) = atomos_testkit_network::listening::refusing();
    let error = fetcher(&format!("http://{refusing}{PATH}"))
        .fetch(&oslo(), None, NOW)
        .outcome
        .expect_err("refused");
    assert!(
        matches!(error, Error::Unasked(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.cause(), Cause::Network);
    assert!(
        atomos_error::said(&error).starts_with("MET could not be asked: "),
        "{}",
        atomos_error::said(&error)
    );
    // The program's own policy asks nothing over plain HTTP, even of a host
    // it was handed: refused before anything is sent.
    let plain = format!("http://{refusing}{PATH}");
    let error = Fetcher::new(
        atomos_https::Client::new(FORECASTS, unchecked()).reaching(&plain),
        &plain,
    )
    .fetch(&oslo(), None, NOW)
    .outcome
    .expect_err("refused");
    assert!(
        matches!(error, Error::Unasked(Failure::Insecure { .. })),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: MET's answer is unpacked by the one client within the bound
/// it is read within, and what is not gzip as asked is a failure with its
/// cause. Technique: partition -- packed, `identity`, a coding not asked
/// for, a stream that is no gzip, a bomb that unpacks past the bound.
/// Oracle: the forecast itself, and each failure's documented cause.
#[test]
fn a_packed_answer_unpacks_within_its_bound_or_is_a_failure_with_its_cause() {
    let fetched = |fields: &[(&str, &str)], body: Vec<u8>| {
        let (base, server) = answering(answer(200, fields, body));
        let outcome = fetcher(&base).fetch(&oslo(), None, NOW).outcome;
        heard(&server);
        outcome
    };
    for (fields, body) in [
        (&[("Content-Encoding", "gzip")][..], packed(&oslo_answer())),
        (&[("Content-Encoding", "identity")][..], oslo_answer()),
    ] {
        let outcome = fetched(fields, body);
        assert!(
            matches!(outcome, Ok(Fetched::Forecast { .. })),
            "{fields:?}: {outcome:?}"
        );
    }
    let brotli = fetched(&[("Content-Encoding", "br")], oslo_answer()).expect_err("refused");
    assert!(matches!(brotli, Error::Encoding(_)), "{brotli:?}");
    assert_eq!(brotli.cause(), Cause::Malformed);
    assert_eq!(
        atomos_error::said(&brotli),
        "MET's answer is packed as it was not asked for: the answer is coded as it was not \
         asked for: the body is coded in \"br\", which is no coding atomos decodes"
    );
    let plain = fetched(&[("Content-Encoding", "gzip")], b"plain".to_vec()).expect_err("refused");
    assert!(matches!(plain, Error::Unpacking(_)), "{plain:?}");
    assert_eq!(plain.cause(), Cause::Malformed);
    assert!(
        atomos_error::said(&plain).starts_with("MET's answer is no stream packed as it says: "),
        "{}",
        atomos_error::said(&plain)
    );
    // A bomb: two mebibytes of spaces, packed to a few kilobytes.
    let bomb = packed(&vec![b' '; 2 << 20]);
    assert!(bomb.len() < 16 * 1024, "{}", bomb.len());
    let error = fetched(&[("Content-Encoding", "gzip")], bomb).expect_err("refused");
    assert!(
        matches!(error, Error::TooLarge),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_program_s_fetcher_asks_met_and_nowhere_else() {
    let met = Fetcher::met(unchecked());
    assert_eq!(
        met.address(&oslo()),
        "https://api.met.no/weatherapi/locationforecast/2.0/complete?lat=59.92&lon=10.76"
    );
}
