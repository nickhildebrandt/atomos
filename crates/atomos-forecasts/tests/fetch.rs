// SPDX-License-Identifier: Apache-2.0

//! The request MET is sent and what its answer's head says, against a
//! server on the loopback that hears every header and answers with any
//! head: the path with the cell's centre alone, the User-Agent MET's terms
//! ask for, gzip accepted, `If-Modified-Since` where a date is held; a 203
//! read and said once a day; MET's lifetime -- `Expires` less `Date` --
//! followed whatever the machine's clock says, an `Expires` that does not
//! read or is past none, one too far six hours, and an answer that is no
//! forecast waited out for it; a cut or overlong answer and a server that
//! cannot be reached each a failure with its cause. Plain HTTP, the one thing the program's own agent refuses
//! (`https_only`), so that the test reads the request as it was sent.

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::thread::JoinHandle;

use atomos_forecasts::fetch::{Error, Fetched, Fetcher, LARGEST_TRANSFER, configuration};
use atomos_forecasts::interface::{Cause, Request};
use atomos_forecasts::service::{Answer, Service};
use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_FETCHED, FORECASTS_NOT_FETCHED, FORECASTS_PRODUCT_DEPRECATED,
};

use common::{MODIFIED, Moved, NOW, PATH, Said, cache_in, oslo, oslo_answer, packed};

/// A request as the server heard it: its line, and its headers by their
/// names in lower case.
#[derive(Debug)]
struct Heard {
    line: String,
    headers: Vec<(String, String)>,
}

impl Heard {
    /// The value of the header `name`, where it was sent.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(heard, _)| heard == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A server on the loopback that answers one request with `head` -- its
/// status line and headers, without the blank line -- and `body`: the base
/// address to ask, and what it heard once it answered.
fn answering(head: &str, body: Vec<u8>) -> (String, JoinHandle<Heard>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
    let address = listener.local_addr().expect("its address");
    let head = head.to_owned();
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("the fetch's connection");
        let mut reader = BufReader::new(stream.try_clone().expect("the connection twice"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("the request's line");
        let mut headers = Vec::new();
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).expect("a header");
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(": ").expect("a header's name and value");
            headers.push((name.to_ascii_lowercase(), value.to_owned()));
        }
        let mut writer = stream;
        writer
            .write_all(format!("{head}\r\nConnection: close\r\n\r\n").as_bytes())
            .expect("the answer's head");
        // A client that stopped reading a body too long for it is no
        // failure of the server's.
        let _ = writer.write_all(&body);
        Heard {
            line: line.trim_end().to_owned(),
            headers,
        }
    });
    (format!("http://{address}{PATH}"), thread)
}

/// A fetcher of `base` over plain HTTP, as the program's is configured
/// otherwise.
fn fetcher(base: &str) -> Fetcher {
    Fetcher::new(atomos_https::agent(configuration().https_only(false)), base)
}

/// An answer's head of `status`, its body `length` bytes long, and
/// `headers`.
fn head(status: &str, length: usize, headers: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Length: {length}{headers}")
}

#[test]
fn met_is_asked_for_the_cell_s_centre_as_its_terms_ask_and_a_203_is_read() {
    let body = packed(&oslo_answer());
    let (base, server) = answering(
        &head(
            "203 Non-Authoritative Information",
            body.len(),
            &format!(
                "\r\nContent-Encoding: gzip\r\nLast-Modified: {MODIFIED}\r\nExpires: Mon, 21 Dec \
                 2026 01:37:13 GMT\r\nDate: Mon, 21 Dec 2026 01:07:13 GMT"
            ),
        ),
        body,
    );
    let fetch = fetcher(&base).fetch(&oslo(), None, NOW);
    assert_eq!(
        fetch.expires.as_deref(),
        Some("Mon, 21 Dec 2026 01:37:13 GMT")
    );
    assert_eq!(fetch.date.as_deref(), Some("Mon, 21 Dec 2026 01:07:13 GMT"));
    let fetched = fetch.outcome.expect("fetched");
    let heard = server.join().expect("heard");
    assert_eq!(
        heard.line,
        format!("GET {PATH}?lat=59.92&lon=10.76 HTTP/1.1")
    );
    assert_eq!(
        heard.header("user-agent"),
        Some(concat!(
            "atomos-forecasts/",
            env!("CARGO_PKG_VERSION"),
            " +https://atomos.ts13.de"
        ))
    );
    assert_eq!(
        heard.header("user-agent"),
        Some(atomos_forecasts::USER_AGENT)
    );
    assert_eq!(heard.header("accept-encoding"), Some("gzip"));
    assert_eq!(heard.header("if-modified-since"), None);
    // Nothing else of the machine's or a person's: no cookie, no
    // referrer, no language.
    let names: Vec<&str> = heard
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    for name in &names {
        assert!(
            ["host", "user-agent", "accept-encoding", "accept"].contains(name),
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
    let (base, server) = answering(&head("304 Not Modified", 0, ""), Vec::new());
    let fetch = fetcher(&base).fetch(&oslo(), Some(MODIFIED), NOW);
    assert_eq!(fetch.outcome.expect("fetched"), Fetched::Unchanged);
    assert_eq!((fetch.expires, fetch.date), (None, None));
    assert_eq!(
        server.join().expect("heard").header("if-modified-since"),
        Some(MODIFIED)
    );
}

/// A server that answers one request 203 with MET's answer for Oslo and
/// `headers` beside its Last-Modified.
fn deprecated(headers: &str) -> (String, JoinHandle<Heard>) {
    let body = oslo_answer();
    answering(
        &head(
            "203 Non-Authoritative Information",
            body.len(),
            &format!("\r\nLast-Modified: {MODIFIED}{headers}"),
        ),
        body,
    )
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
    let current = |headers: &str| {
        let (base, server) = deprecated(headers);
        let Answer::Forecast(forecast) = service_of(&base).answer(Request::Forecast(oslo()), 1_000)
        else {
            panic!("a forecast");
        };
        (forecast, server.join().expect("heard"))
    };
    // MET's Date 01:07:13 and Expires 01:37:13, the machine's clock at
    // 01:31:04: half an hour from now, not six minutes.
    let (forecast, _) = current(
        "\r\nDate: Mon, 21 Dec 2026 01:07:13 GMT\r\nExpires: Mon, 21 Dec 2026 01:37:13 GMT",
    );
    assert_eq!(forecast.expires, NOW + 1_800);
    assert!(
        said.carried(&FORECASTS_FETCHED, Priority::Info, &["203", " 1800 s"]),
        "{:?}",
        said.recording()
    );
    // The clock two hours slow: half an hour from now, not two and a half.
    clock.to(1_800);
    let (forecast, heard) = current(
        "\r\nDate: Mon, 21 Dec 2026 04:01:04 GMT\r\nExpires: Mon, 21 Dec 2026 04:31:04 GMT",
    );
    assert_eq!(heard.header("if-modified-since"), Some(MODIFIED));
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
        let (forecast, _) = current(&format!(
            "\r\nDate: Mon, 21 Dec 2026 01:07:13 GMT\r\nExpires: {expires}"
        ));
        assert_eq!(forecast.expires, NOW + at + 60, "{expires}");
    }
    // A year: six hours.
    clock.to(3_780);
    let (forecast, _) = current(
        "\r\nDate: Mon, 21 Dec 2026 01:07:13 GMT\r\nExpires: Tue, 21 Dec 2027 01:07:13 GMT",
    );
    assert_eq!(forecast.expires, NOW + 3_780 + 6 * 3_600);
    // None: half an hour; and a day later, the deprecation said again.
    clock.to(86_400 + 3_780);
    let (forecast, _) = current("");
    assert_eq!(forecast.expires, NOW + 86_400 + 3_780 + 1_800);
    assert_eq!(warned(), 2, "{:?}", said.recording());
}

#[test]
fn an_answer_that_is_no_forecast_is_not_asked_again_before_its_lifetime() {
    let directory = tempfile::tempdir().expect("a directory");
    let (said, clock) = (Said::default(), Moved::new());
    let (base, server) = answering(
        &head(
            "200 OK",
            2,
            "\r\nDate: Mon, 21 Dec 2026 01:07:13 GMT\r\nExpires: Mon, 21 Dec 2026 01:17:13 GMT",
        ),
        b"{}".to_vec(),
    );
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
    server.join().expect("heard");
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
    let (base, server) = answering(&head("200 OK", body.len(), ""), body[..100].to_vec());
    let error = fetcher(&base)
        .fetch(&oslo(), None, NOW)
        .outcome
        .expect_err("cut");
    server.join().expect("heard");
    assert!(
        matches!(error, Error::Unread(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.cause(), Cause::Network);
    // Longer than read.
    let length = usize::try_from(LARGEST_TRANSFER).expect("a length") + 1;
    let (base, server) = answering(&head("200 OK", length, ""), vec![b' '; length]);
    let error = fetcher(&base)
        .fetch(&oslo(), None, NOW)
        .outcome
        .expect_err("too long");
    server.join().expect("heard");
    assert!(
        matches!(error, Error::TooLarge),
        "{}",
        atomos_error::said(&error)
    );
    // As long as read, and no longer: an answer of its own, read whole.
    let mut exactly = oslo_answer();
    exactly.resize(usize::try_from(LARGEST_TRANSFER).expect("a length"), b' ');
    let (base, server) = answering(&head("200 OK", exactly.len(), ""), exactly);
    let read = fetcher(&base).fetch(&oslo(), None, NOW).outcome;
    server.join().expect("heard");
    assert!(
        matches!(read, Ok(Fetched::Forecast { .. })),
        "{:?}",
        read.map_err(|error| atomos_error::said(&error))
    );
    // Nobody there.
    let (_held, refusing) = atomos_testkit::listening::refusing();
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
    // The program's own agent asks nothing over plain HTTP.
    let error = Fetcher::new(
        atomos_https::agent(configuration()),
        &format!("http://{refusing}{PATH}"),
    )
    .fetch(&oslo(), None, NOW)
    .outcome
    .expect_err("refused");
    assert!(
        matches!(error, Error::Unasked(_)),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_program_s_fetcher_asks_met_and_nowhere_else() {
    let met = Fetcher::met();
    assert_eq!(
        met.address(&oslo()),
        "https://api.met.no/weatherapi/locationforecast/2.0/complete?lat=59.92&lon=10.76"
    );
}
