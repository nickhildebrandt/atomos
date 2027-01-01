// SPDX-License-Identifier: Apache-2.0

//! One connection answered, as a caller sees it: its calls in turn, the
//! rates held with their day and whether they are the newest, `NotHeld`
//! where none are, the service interface, the refusals of the interface
//! and of the protocol, and the end of a connection past its patience
//! (decision 0369).

mod common;

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_exchange_rates::answering::{Error, PATIENCE, answer};
use atomos_exchange_rates::cache::Cache;
use atomos_exchange_rates::program;
use atomos_json::{Map, Value, json};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;

use common::{Said, at, directory, fetched, raised, unsaid};

/// How long a test lets a quiet caller be.
const SHORT: Duration = Duration::from_millis(50);

/// Each reply a caller got: its error, and its parameters.
type Replies = Vec<(Option<String>, Value)>;

/// The replies a caller gets to `calls`, each a method and its parameters,
/// from an answerer of `cache` at `now`, and how the answerer ended.
fn asked(cache: &Cache, now: &str, calls: &[(&str, Value)]) -> (Replies, Result<(), Error>) {
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let cache = cache.clone();
    let now = at(now);
    let answering =
        std::thread::spawn(move || answer(ours, &cache, &move || now, PATIENCE, &mut unsaid));
    let mut client = Client::over(theirs, 64 * 1024);
    let mut replies = Vec::new();
    for (method, parameters) in calls {
        let Value::Object(parameters) = parameters.clone() else {
            panic!("an object");
        };
        let answer = client
            .call(
                &atomos_varlink::message::Call::new(method, parameters),
                Vec::new(),
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        replies.push((answer.reply.error, Value::Object(answer.reply.parameters)));
    }
    drop(client);
    (replies, answering.join().expect("answered"))
}

/// Verifies: REQ-RATES-9. Technique: state transition, nothing held, then
/// rates held, at a moment they are the newest and at one they are not.
/// Oracle: specification, the interface's description.
#[test]
fn a_caller_is_answered_the_rates_held_with_their_day_or_none_held() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    let rates = ("de.ts13.atomos.ExchangeRates.Rates", json!({}));
    let (replies, ended) = asked(&cache, "2026-12-25T12:00:00Z", std::slice::from_ref(&rates));
    assert!(ended.is_ok());
    assert_eq!(
        replies,
        [(
            Some("de.ts13.atomos.ExchangeRates.NotHeld".to_owned()),
            json!({})
        )]
    );
    cache.keep(&fetched()).expect("kept");
    let (replies, ended) = asked(
        &cache,
        "2026-12-25T12:00:00Z",
        &[rates.clone(), rates.clone()],
    );
    assert!(ended.is_ok());
    assert_eq!(replies.len(), 2);
    let (error, given) = &replies[0];
    assert_eq!(*error, None);
    assert_eq!(given["date"], json!("2026-12-24"));
    assert_eq!(given["newest"], json!(true));
    assert_eq!(given["rates"]["USD"], json!("1.0695"));
    assert_eq!(given["rates"]["SEK"], json!("11.2380"));
    assert_eq!(given["rates"].as_object().map(Map::len), Some(29));
    assert_eq!(replies[1], replies[0]);
    // On 28 December after 16:00 in Frankfurt, 24 December's are not the
    // newest.
    let (replies, _) = asked(&cache, "2026-12-28T15:00:00Z", std::slice::from_ref(&rates));
    assert_eq!(replies[0].1["newest"], json!(false));
    assert_eq!(replies[0].1["date"], json!("2026-12-24"));
    // At 23:59:59 on 23 December in Frankfurt, the clock behind them: not
    // the newest either, and at midnight they are.
    for (now, newest) in [
        ("2026-12-23T22:59:59Z", false),
        ("2026-12-23T23:00:00Z", true),
    ] {
        let (replies, _) = asked(&cache, now, std::slice::from_ref(&rates));
        assert_eq!(replies[0].1["newest"], json!(newest), "{now}");
    }
}

/// Verifies: REQ-RATES-10. Technique: partition, the service interface's
/// two methods, a parameter `Rates` does not take, a method the interface
/// does not have, another interface. Oracle: specification, the Varlink
/// specification's service interface and errors.
#[test]
fn the_service_interface_is_answered_and_every_other_call_refused() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    let (replies, ended) = asked(
        &cache,
        "2026-12-25T12:00:00Z",
        &[
            ("org.varlink.service.GetInfo", json!({})),
            (
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "de.ts13.atomos.ExchangeRates" }),
            ),
            (
                "de.ts13.atomos.ExchangeRates.Rates",
                json!({ "date": "2026-12-24" }),
            ),
            ("de.ts13.atomos.ExchangeRates.Fetch", json!({})),
            ("org.example.Other.Rates", json!({})),
        ],
    );
    assert!(ended.is_ok());
    assert_eq!(replies[0].0, None);
    assert_eq!(replies[0].1["product"], json!("atomos-exchange-rates"));
    assert_eq!(replies[0].1["vendor"], json!("atomos"));
    assert_eq!(replies[0].1["version"], json!(atomos_version::STATED));
    assert_eq!(replies[0].1["url"], json!("https://atomos.ts13.de"));
    assert_eq!(
        replies[0].1["interfaces"],
        json!(["org.varlink.service", "de.ts13.atomos.ExchangeRates"])
    );
    assert!(
        replies[1].1["description"].as_str().is_some_and(
            |description| description.contains("interface de.ts13.atomos.ExchangeRates")
        )
    );
    let errors: Vec<Option<String>> = replies[2..]
        .iter()
        .map(|(error, _)| error.clone())
        .collect();
    assert_eq!(
        errors,
        [
            Some("org.varlink.service.InvalidParameter".to_owned()),
            Some("org.varlink.service.MethodNotFound".to_owned()),
            Some("org.varlink.service.InterfaceNotFound".to_owned()),
        ]
    );
    assert_eq!(replies[2].1, json!({ "parameter": "date" }));
}

/// Verifies: REQ-RATES-10. Technique: boundary and partition, a call
/// that wants no reply, a reply sent where calls are answered, a message
/// longer than the answerer reads, a caller gone before its reply, a
/// caller that says nothing. Oracle:
/// specification, the connection ends at each, its patience bounded.
#[test]
fn a_caller_that_breaks_the_protocol_or_says_nothing_is_ended() {
    let directory = directory();
    let cache = Cache::new(directory.path().to_owned());
    cache.keep(&fetched()).expect("kept");
    let ended = |sent: &[u8], patience: Duration| {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs.write_all(sent).expect("sent");
        let cache = cache.clone();
        let answering = std::thread::spawn(move || {
            answer(
                ours,
                &cache,
                &|| at("2026-12-25T12:00:00Z"),
                patience,
                &mut unsaid,
            )
        });
        let ended = answering.join().expect("answered");
        let mut rest = Vec::new();
        theirs.read_to_end(&mut rest).expect("read");
        (ended, rest)
    };
    // A call that wants no reply is given none, and the next is answered.
    let (outcome, rest) = ended(
        b"{\"method\":\"de.ts13.atomos.ExchangeRates.Rates\",\"oneway\":true}\0\
          {\"method\":\"de.ts13.atomos.ExchangeRates.Rates\"}\0",
        SHORT,
    );
    assert!(
        matches!(
            outcome,
            Err(Error::Varlink(atomos_varlink::connection::Error::TimedOut(
                _
            )))
        ),
        "{outcome:?}"
    );
    let replies: Vec<&[u8]> = rest.split(|byte| *byte == 0).collect();
    assert_eq!(replies.len(), 2, "{}", String::from_utf8_lossy(&rest));
    assert_eq!(replies[1], b"");
    let reply: Value = atomos_json::from_slice(replies[0]).expect("a reply");
    assert_eq!(reply["parameters"]["date"], json!("2026-12-24"));
    assert_eq!(PATIENCE, Duration::from_secs(10));
    let (outcome, _) = ended(b"{\"parameters\":{}}\0", PATIENCE);
    assert!(
        matches!(
            outcome,
            Err(Error::Varlink(
                atomos_varlink::connection::Error::Unexpected("reply")
            ))
        ),
        "{outcome:?}"
    );
    let long = vec![b' '; atomos_exchange_rates::interface::LONGEST + 1];
    let (outcome, _) = ended(&long, PATIENCE);
    assert!(
        matches!(
            outcome,
            Err(Error::Varlink(atomos_varlink::connection::Error::Framing(
                atomos_varlink::framer::Error::TooLong(_)
            )))
        ),
        "{outcome:?}"
    );
    // A caller gone before its reply: the reply cannot be sent.
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    theirs
        .write_all(b"{\"method\":\"de.ts13.atomos.ExchangeRates.Rates\"}\0")
        .expect("sent");
    drop(theirs);
    let outcome = answer(
        ours,
        &cache,
        &|| at("2026-12-25T12:00:00Z"),
        PATIENCE,
        &mut unsaid,
    );
    assert!(
        matches!(
            outcome,
            Err(Error::Varlink(atomos_varlink::connection::Error::Socket(_)))
        ),
        "{outcome:?}"
    );
    let began = Instant::now();
    let (outcome, _) = ended(b"", SHORT);
    assert!(began.elapsed() >= SHORT);
    assert!(
        matches!(
            outcome,
            Err(Error::Varlink(atomos_varlink::connection::Error::TimedOut(
                _
            )))
        ),
        "{outcome:?}"
    );
}

/// Verifies: REQ-RATES-9, REQ-RATES-13. Technique: partition, the answerer's run as
/// the program makes it: a connection answered, one broken, a document
/// held that does not read, no cache directory, no connection. Oracle:
/// specification, the exit status and the lines decision 0369 gives each,
/// none naming a caller, a caller's fault said at Debug with status 0.
#[test]
fn the_answerer_says_only_its_own_faults_and_never_a_caller() {
    let directory = directory();
    let held = directory.path().to_owned();
    let run = |sent: &[u8], cache: Option<std::path::PathBuf>| {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs.write_all(sent).expect("sent");
        theirs.shutdown(std::net::Shutdown::Write).expect("ended");
        let said = Said::default();
        let mut journal = raised(&said);
        let status = program::answer(
            cache,
            Ok(OwnedFd::from(ours)),
            &|| at("2026-12-25T12:00:00Z"),
            &mut journal,
        );
        // What came before the answerer ended: a connection it ended with
        // the caller's bytes unread is reset after them, which the cases
        // that read a reply do not meet.
        let mut rest = Vec::new();
        let _ = theirs.read_to_end(&mut rest);
        (
            status,
            said.lines(),
            String::from_utf8_lossy(&rest).into_owned(),
        )
    };
    let call = b"{\"method\":\"de.ts13.atomos.ExchangeRates.Rates\"}\0";
    let (status, said, reply) = run(call, Some(held.clone()));
    assert_eq!((status, said.as_str()), (0, ""));
    assert!(
        reply.contains("de.ts13.atomos.ExchangeRates.NotHeld"),
        "{reply}"
    );
    let (status, said, _) = run(b"{\"method\":", Some(held.clone()));
    assert_eq!(status, 0);
    assert_eq!(
        said,
        "<7>[exchange-rates-connection-ended] the connection was ended: the peer ended the \
         connection in the middle of a message\n"
    );
    std::fs::write(
        held.join(atomos_exchange_rates::cache::DOCUMENT),
        b"<html/>",
    )
    .expect("written");
    // Asked twice on one connection: answered twice, said once.
    let (status, said, reply) = run(&[&call[..], &call[..]].concat(), Some(held.clone()));
    assert_eq!(status, 0);
    assert_eq!(said.lines().count(), 1, "{said}");
    assert_eq!(
        said,
        "<7>atomos-exchange-rates: a caller was answered that no rates are held\n"
    );
    assert_eq!(
        reply
            .matches("de.ts13.atomos.ExchangeRates.NotHeld")
            .count(),
        2,
        "{reply}"
    );
    let (status, said, _) = run(call, None);
    assert_eq!(status, 1);
    assert_eq!(
        said,
        "<3>[exchange-rates-no-cache] it reads the rates in the cache directory systemd names, and \
         systemd named none (CACHE_DIRECTORY)\n"
    );
    let said = Said::default();
    let mut journal = raised(&said);
    let status = program::answer(
        Some(held),
        Err(std::io::Error::from_raw_os_error(9)),
        &|| at("2026-12-25T12:00:00Z"),
        &mut journal,
    );
    assert_eq!(status, 1);
    assert_eq!(
        said.lines(),
        "<3>[exchange-rates-connection-untaken] standard input, the connection, could not be \
         taken: Bad file descriptor (os error 9)\n"
    );
}

/// The image's `varlinkctl` -- Debian's, pinned (decision 0077) -- with
/// `arguments`: whether it succeeded, and what it printed and said.
fn varlinkctl(arguments: &[&str]) -> (bool, String) {
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = atomos_testkit::run::Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(arguments)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// Verifies: REQ-RATES-9. Technique: syntax, the interface's description
/// as written. Oracle: differential, systemd's own Varlink tool reads it.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interface_s_description_valid() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data/de.ts13.atomos.ExchangeRates.varlink");
    let (valid, said) = varlinkctl(&["validate-idl", path.to_str().expect("a path")]);
    assert!(valid, "{said}");
}

/// Verifies: REQ-RATES-9, REQ-RATES-10. Technique: scenario, systemd's
/// Varlink tool asks the answerer as a caller does, a connection of its
/// own for each question, as the socket unit hands them. Oracle:
/// differential, systemd's own Varlink tool checks each reply against the
/// interface's description.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn systemd_s_varlinkctl_speaks_with_the_answerer() {
    let directory = directory();
    let cache = Cache::new(directory.path().join("cache"));
    std::fs::create_dir(cache.directory()).expect("the cache's directory");
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies.
    let sockets =
        atomos_testkit::shallow::directory("rates-varlink").expect("a directory of the test's own");
    let socket = sockets.path().join("socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
    let address = format!("unix:{}", socket.display());
    let questions = 4;
    let answering = {
        let cache = cache.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(questions) {
                let stream = stream.expect("a connection");
                answer(
                    stream,
                    &cache,
                    &|| at("2026-12-25T12:00:00Z"),
                    PATIENCE,
                    &mut unsaid,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            }
        })
    };
    let (answered, refused) = varlinkctl(&[
        "call",
        "--graceful=de.ts13.atomos.ExchangeRates.NotHeld",
        &address,
        "de.ts13.atomos.ExchangeRates.Rates",
        "{}",
    ]);
    assert!(answered, "{refused}");
    cache.keep(&fetched()).expect("kept");
    let (answered, info) = varlinkctl(&["info", &address]);
    assert!(answered, "{info}");
    assert!(info.contains("atomos-exchange-rates"), "{info}");
    let (answered, introspected) = varlinkctl(&[
        "introspect",
        &address,
        atomos_exchange_rates::interface::INTERFACE,
    ]);
    assert!(answered, "{introspected}");
    assert!(introspected.contains("method Rates("), "{introspected}");
    let (answered, rates) =
        varlinkctl(&["call", &address, "de.ts13.atomos.ExchangeRates.Rates", "{}"]);
    assert!(answered, "{rates}");
    let rates: Value = atomos_json::from_str(&rates).expect("JSON");
    assert_eq!(
        (&rates["date"], &rates["newest"], &rates["rates"]["USD"]),
        (&json!("2026-12-24"), &json!(true), &json!("1.0695"))
    );
    answering.join().expect("answered");
}

/// Verifies: REQ-RATES-13. Technique: partition, the answerer's run as the
/// program makes it over what the kernel hands it: a real connection whose
/// caller asked and hung up before its answer, and a descriptor that is no
/// socket. Oracle: CONTRIBUTING §6 and decision 0369: the caller's doing
/// at Debug with status 0, the service's own at Error with status 1.
#[test]
fn a_caller_that_hung_up_ends_well_and_a_descriptor_that_is_no_socket_fails() {
    let directory = directory();
    let held = directory.path();
    let call = b"{\"method\":\"de.ts13.atomos.ExchangeRates.Rates\"}\0";
    // A caller that asked and hung up before its answer, as the kernel
    // fails the answer's write: its doing, at Debug, 0 (CONTRIBUTING §6).
    let (ours, mut theirs) = UnixStream::pair().expect("a pair");
    theirs.write_all(call).expect("sent");
    drop(theirs);
    let said = Said::default();
    let mut journal = said.clone();
    let status = program::answer(
        Some(held.to_owned()),
        Ok(OwnedFd::from(ours)),
        &|| at("2026-12-25T12:00:00Z"),
        &mut journal,
    );
    let said = said.lines();
    assert_eq!(status, 0, "{said}");
    assert!(
        said.starts_with("<7>[exchange-rates-connection-ended] the connection was ended: ")
            && said.lines().count() == 1,
        "{said}"
    );
    // A descriptor that is no socket, opened only to read, where systemd
    // hands the connection: no caller's doing, the service's own fault,
    // at Error, 1.
    let said = Said::default();
    let mut journal = said.clone();
    let status = program::answer(
        Some(held.to_owned()),
        Ok(OwnedFd::from(
            std::fs::File::open("/dev/null").expect("opened"),
        )),
        &|| at("2026-12-25T12:00:00Z"),
        &mut journal,
    );
    let said = said.lines();
    assert_eq!(status, 1, "{said}");
    assert!(
        said.starts_with(
            "<3>[exchange-rates-connection-ended] the connection was ended: the connection's \
             socket failed: "
        ),
        "{said}"
    );
}
