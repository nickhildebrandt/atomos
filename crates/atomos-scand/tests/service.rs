// SPDX-License-Identifier: Apache-2.0

//! The service end to end (decision 0224): an app's calls over
//! `de.ts13.atomos.Scanner` on a connection the service answers, against the
//! eSCL scanners of `atomos_escl_simulator` -- over TLS, its key confirmed
//! or not, and over plain HTTP -- found by a discovery that hands their
//! instances over as a browse would.

mod common;

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::name::Name;
use atomos_escl_simulator::{Device, Faults, Scanner};
use atomos_journal::notify::{SHORTEST_BEAT, Supervisor, Systemd};
use atomos_json::{Value, json};
use atomos_mdns::browse::{Instance, Unasked};
use atomos_scand::service::{Discovery, Network};
use atomos_scand::serving::{self, Ended};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use common::{Served, ask, failed, next, service_with};

/// The scanners a test stands up, as a browse would find them: each
/// instance of the service its scheme names, at loopback, with `UUID`.
struct Standing(Mutex<Vec<Instance>>);

impl Discovery for Standing {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        Ok(self.0.lock().expect("the instances").clone())
    }

    // The test's scanners are this machine's own.
    fn admits(&self, address: IpAddr) -> bool {
        address.is_loopback()
    }
}

/// The instance `scanner` is found as, its device's UUID `uuid`.
fn instance(scanner: &Scanner, uuid: &str) -> Instance {
    let base = scanner.base();
    let port: u16 = base
        .rsplit_once(':')
        .and_then(|(_, rest)| rest.split('/').next())
        .and_then(|port| port.parse().ok())
        .expect("a port");
    instance_at(port, base.starts_with("https"), uuid)
}

/// The instance a browse finds at `port` of the loopback -- of the service
/// over TLS where `secure`, of the one over plain HTTP elsewhere -- its
/// device's UUID `uuid`.
fn instance_at(port: u16, secure: bool, uuid: &str) -> Instance {
    let service = Name::from_str(if secure {
        "_uscans._tcp.local"
    } else {
        "_uscan._tcp.local"
    })
    .expect("a service");
    Instance {
        name: Name::below(b"Canon LiDE 400", &service).expect("a name"),
        instance: "Canon LiDE 400".to_owned(),
        service,
        host: Name::from_str("scanner.local").expect("a host"),
        port,
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        text: atomos_mdns::text::read(&[
            format!("UUID={uuid}").into_bytes(),
            b"ty=Canon LiDE 400".to_vec(),
            b"rs=eSCL".to_vec(),
        ])
        .expect("a TXT record"),
    }
}

const SECURE: &str = "00000000-0000-1000-8000-001912000001";
const PLAIN: &str = "00000000-0000-1000-8000-001912000002";

fn service_of(instances: Vec<Instance>) -> Served<Standing> {
    service_with(Standing(Mutex::new(instances)), "keys", |service| service)
}

fn id(uuid: &str) -> String {
    format!("uuid:{uuid}")
}

/// The error parameters that name the key `scanner` shows, beside
/// `others`: its fingerprint, the key's SHA-256 and the whole
/// certificate's SHA-256 in colon-separated hex -- the last worked out here
/// from the certificate's PEM, as a browser hashes the DER it was sent.
fn shown_by(scanner: &Scanner, others: &Value) -> Value {
    let fingerprint = scanner.fingerprint().expect("a key");
    let body: String = scanner
        .certificate()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = atomos_cryptography::base64::decode(&body).expect("the certificate's DER");
    let digits: Vec<String> = atomos_cryptography::digest::content(&der)
        .iter()
        .map(|byte| hex::encode_upper([*byte]))
        .collect();
    let mut shown = others.clone();
    shown["fingerprint"] = json!(fingerprint.to_string());
    shown["keySha256"] = json!(fingerprint.hex());
    shown["certificateSha256"] = json!(digits.join(":"));
    shown
}

/// The service's scanner over TLS, its key confirmed.
fn confirmed<D: Discovery + 'static>(served: &Served<D>, client: &mut Client, scanner: &Scanner) {
    let fingerprint = scanner.fingerprint().expect("a key");
    let answer = ask(
        client,
        "ConfirmKey",
        &json!({ "scanner": id(SECURE), "fingerprint": fingerprint.to_string() }),
        false,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
}

#[test]
fn the_scanners_found_are_listed_tls_first_with_their_keys_unconfirmed() {
    let tls =
        Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost").expect("a scanner");
    let plain = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE), instance(&plain, PLAIN)]);
    let mut client = served.connect();
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(
        Value::Object(answer.reply.parameters),
        json!({ "scanners": [
            { "id": id(SECURE), "name": "Canon LiDE 400", "address": "127.0.0.1",
              "secure": true, "keyConfirmed": false },
            { "id": id(PLAIN), "name": "Canon LiDE 400", "address": "127.0.0.1",
              "secure": false, "keyConfirmed": false },
        ], "pending": [] })
    );
    confirmed(&served, &mut client, &tls);
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(
        answer.reply.parameters["scanners"][0]["keyConfirmed"],
        json!(true)
    );
}

#[test]
fn a_scanner_whose_key_nobody_confirmed_is_not_spoken_to_until_a_person_does() {
    let tls =
        Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost").expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.KeyUnconfirmed"),
            shown_by(&tls, &json!({ "scanner": id(SECURE) }))
        )
    );
    assert_eq!(
        tls.requests(),
        Vec::<String>::new(),
        "nothing was asked of it"
    );
    confirmed(&served, &mut client, &tls);
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
    let parameters = Value::Object(answer.reply.parameters);
    assert_eq!(parameters["makeAndModel"], json!("Canon LiDE 400"));
    let platen = &parameters["sources"][0];
    assert_eq!(platen["input"], json!("platen"));
    assert_eq!(platen["duplex"], json!(false));
    assert_eq!(platen["modes"], json!(["greyscale8", "rgb24"]));
    assert_eq!(
        platen["lossless"],
        json!(false),
        "the LiDE 400 offers JPEG and PDF alone"
    );
    assert_eq!(platen["maxWidth"], json!(2550));
}

#[test]
fn a_key_the_scanner_does_not_show_is_not_confirmed() {
    let tls =
        Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost").expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    let shown = tls.fingerprint().expect("a key").to_string();
    let other = atomos_cryptography::tls::Fingerprint::of(b"another key").to_string();
    let expected = shown_by(&tls, &json!({ "scanner": id(SECURE), "confirmed": other }));
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id(SECURE), "fingerprint": other }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (Some("de.ts13.atomos.Scanner.KeyChanged"), expected)
    );
    assert_eq!(tls.requests(), Vec::<String>::new(), "nothing was asked");
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(
        answer.reply.parameters["scanners"][0]["keyConfirmed"],
        json!(false),
        "nothing was kept"
    );
    // The key it shows is, and the person who confirmed it is said.
    confirmed(&served, &mut client, &tls);
    assert!(
        served.said().contains(&format!(
            "<5>atomos-scand: the key {shown} is confirmed for the scanner {} by the user {}",
            id(SECURE),
            user()
        )),
        "{}",
        served.said()
    );
}

#[test]
fn a_scanner_that_shows_another_key_than_the_one_confirmed_is_refused() {
    let mut tls =
        Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost").expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let was = tls.fingerprint().expect("a key").to_string();
    tls.presenting_another().expect("another certificate");
    let answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.KeyChanged"),
            shown_by(&tls, &json!({ "scanner": id(SECURE), "confirmed": was }))
        )
    );
}

#[test]
fn a_scan_hands_over_each_page_as_a_descriptor_read_to_its_end() {
    let page: Vec<u8> = (0..200_000_u32).map(|index| (index % 251) as u8).collect();
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(2, &page, "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen", "resolution": 300 }),
        true,
    );
    for number in 1..=2 {
        assert_eq!(answer.reply.error, None, "{}", served.said());
        assert!(answer.reply.continues);
        assert_eq!(
            Value::Object(answer.reply.parameters.clone()),
            json!({ "page": number, "descriptor": 0 })
        );
        let mut read = Vec::new();
        std::fs::File::from(answer.descriptors.remove(0))
            .read_to_end(&mut read)
            .expect("the page");
        assert_eq!(read, page, "page {number}");
        answer = next(&mut client);
        assert!(answer.reply.continues);
        assert_eq!(
            Value::Object(answer.reply.parameters.clone()),
            json!({ "page": number, "format": "image/jpeg", "bytes": page.len() })
        );
        answer = next(&mut client);
    }
    assert!(!answer.reply.continues);
    assert_eq!(
        Value::Object(answer.reply.parameters),
        json!({ "pages": 2, "lossy": true })
    );
    let posted = tls.settings_posted();
    assert_eq!(posted.len(), 1);
    let settings = String::from_utf8_lossy(&posted[0]);
    assert!(
        settings.contains("RGB24") && settings.contains(">300<"),
        "{settings}"
    );
    assert_eq!(tls.deleted(), 0, "a scan that ended is no cancelled one");
}

#[test]
fn a_page_of_no_bytes_is_an_empty_descriptor_and_a_page_all_the_same() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, b"", "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    let mut read = Vec::new();
    std::fs::File::from(answer.descriptors.remove(0))
        .read_to_end(&mut read)
        .expect("the page");
    assert_eq!(read, b"");
    assert_eq!(next(&mut client).reply.parameters["bytes"], json!(0));
    assert_eq!(next(&mut client).reply.parameters["pages"], json!(1));
}

#[test]
fn a_second_app_is_told_the_scanner_is_busy_and_the_first_cancels_by_going() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, &vec![1_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut first = served.connect();
    confirmed(&served, &mut first, &tls);
    let mut begun = ask(
        &mut first,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(
        begun.reply.parameters["page"],
        json!(1),
        "{}",
        served.said()
    );
    let page = read_to_the_hold(begun.descriptors.remove(0), 10_000, 1);
    let mut second = served.connect();
    let busy = ask(
        &mut second,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(
        failed(&busy),
        (
            Some("de.ts13.atomos.Scanner.Busy"),
            json!({ "scanner": id(SECURE), "user": user() })
        )
    );
    drop(page);
    drop(first);
    // The scanner is told to stop, and is free again once the first app's
    // scan has ended.
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "no job cancelled"
    );
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        let answer = ask(
            &mut second,
            "Scan",
            &json!({ "scanner": id(SECURE), "input": "platen", "mode": "rgb48" }),
            true,
        );
        // Free, the scan goes as far as the setting the scanner lacks.
        if failed(&answer).0 == Some("de.ts13.atomos.Scanner.Unsupported") {
            break;
        }
        assert_eq!(failed(&answer).0, Some("de.ts13.atomos.Scanner.Busy"));
        assert!(std::time::Instant::now() < deadline, "still busy");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the scanner free once the first app's scan ended, \
                      asked again every 10 ms; the event it should wait on instead: the service's \
                      word that the scan ended, which it does not yet say"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// The page `page` read as far as the stand-in scanner sends it before
/// its hold, `held` bytes of `byte`, and kept open: the service wrote them
/// all and waits on the scanner alone, where only the app's going, watched
/// beside the page, can end the scan. The read is bounded by the hold
/// ([`Timeout::Answer`]), after which the service ends the page.
fn read_to_the_hold(page: std::os::fd::OwnedFd, held: usize, byte: u8) -> std::fs::File {
    let mut page = std::fs::File::from(page);
    let mut read = vec![0; held];
    page.read_exact(&mut read)
        .expect("the bytes sent before the hold");
    assert!(read.iter().all(|&each| each == byte), "the page's bytes");
    page
}

#[test]
fn an_app_that_stops_reading_a_page_ends_the_scan_once_the_service_s_patience_is_out() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, &vec![3_u8; 300_000], "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_with(
        Standing(Mutex::new(vec![instance(&tls, SECURE)])),
        "keys",
        |service| service.with_patience(std::time::Duration::from_millis(200)),
    );
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let begun = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(
        begun.reply.parameters["page"],
        json!(1),
        "{}",
        served.said()
    );
    // The page is kept open and never read.
    let stalled = next(&mut client);
    assert_eq!(
        failed(&stalled),
        (Some("de.ts13.atomos.Scanner.ReaderStalled"), json!({}))
    );
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the job was stopped"
    );
    drop(begun);
}

#[test]
fn a_page_the_scanner_cuts_off_is_no_page_and_the_job_is_stopped() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, &vec![4_u8; 100_000], "image/jpeg"),
        Faults {
            cut_page_after: Some(1000),
            refuse_delete: true,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    // Its first bytes came: the page was handed over, and ends short.
    if answer.reply.error.is_none() {
        assert_eq!(answer.reply.parameters["page"], json!(1));
        let mut read = Vec::new();
        std::fs::File::from(answer.descriptors.remove(0))
            .read_to_end(&mut read)
            .expect("the page");
        assert!(read.len() < 100_000, "{}", read.len());
        answer = next(&mut client);
    }
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.Unreachable"),
            json!({ "scanner": id(SECURE) })
        ),
        "{}",
        served.said()
    );
    // The scanner refused to stop: said, and nothing more to do.
    assert!(tls.wait_deleted(1, Timeout::Answer.duration()));
    assert!(
        served.says("could not be told to stop its job", Timeout::Answer),
        "{}",
        served.said()
    );
}

#[test]
fn keys_that_cannot_be_read_or_kept_are_said_and_nothing_is_confirmed() {
    let tls =
        Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost").expect("a scanner");
    // The keys' file is a directory: it reads as nothing, and takes nothing.
    let served = service_with(
        Standing(Mutex::new(vec![instance(&tls, SECURE)])),
        "",
        |service| service,
    );
    let mut client = served.connect();
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(
        answer.reply.parameters["scanners"][0]["keyConfirmed"],
        json!(false)
    );
    assert!(
        served
            .said()
            .contains("<3>atomos-scand: the keys confirmed could not be read: "),
        "{}",
        served.said()
    );
    // A scanner is not asked without them.
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.KeysUnavailable"),
            json!({ "scanner": id(SECURE) })
        )
    );
    assert_eq!(tls.requests(), Vec::<String>::new());
    let fingerprint = tls.fingerprint().expect("a key");
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id(SECURE), "fingerprint": fingerprint.to_string() }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.KeysUnavailable"),
            json!({ "scanner": id(SECURE) })
        )
    );
    assert!(
        served.said().contains(&format!(
            "the keys could not be read or kept for the scanner {}",
            id(SECURE)
        )),
        "{}",
        served.said()
    );
}

#[test]
fn the_network_is_asked_and_what_could_not_be_asked_is_said() {
    // A responder that never answers: nothing found, nothing wrong.
    let quiet = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
    let served = service_with(
        Network::at(
            quiet.local_addr().expect("its address"),
            std::time::Duration::from_millis(100),
        ),
        "keys",
        |service| service,
    );
    let mut client = served.connect();
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.parameters["scanners"], json!([]));
    assert_eq!(served.said(), "");
    // A broadcast, which no socket of a browse may send to: the browse
    // cannot ask, which is said, and nothing is found.
    let served = service_with(
        Network::at(
            (Ipv4Addr::BROADCAST, 5353).into(),
            std::time::Duration::from_millis(100),
        ),
        "keys",
        |service| service,
    );
    let mut client = served.connect();
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.parameters["scanners"], json!([]));
    assert!(
        served
            .said()
            .starts_with("<4>atomos-scand: the local network could not be asked for scanners: "),
        "{}",
        served.said()
    );
}

#[test]
fn a_reply_sent_where_calls_are_answered_ends_the_connection() {
    let served = service_of(Vec::new());
    let (mut ours, theirs) = UnixStream::pair().expect("a pair");
    let service = Arc::clone(&served.service);
    let user = atomos_peer::User::of(&theirs).expect("named");
    let conversing = std::thread::spawn(move || serving::converse(&service, theirs, user));
    ours.write_all(b"{\"parameters\":{}}\0").expect("sent");
    let mut rest = Vec::new();
    Uninterrupted::new(ours, Timeout::Answer.duration())
        .read_to_end(&mut rest)
        .expect("the end");
    assert_eq!(rest, b"", "no reply");
    let ended = conversing.join().expect("ended");
    assert!(
        matches!(ended, Err(serving::Unanswered::Connection(_))),
        "{ended:?}"
    );
}

/// systemd as the test hears it, watching for `watchdog`.
struct Told {
    watchdog: Option<std::time::Duration>,
    said: Vec<String>,
}

impl Supervisor for Told {
    fn tell(&mut self, state: &str) {
        self.said.push(state.to_owned());
    }

    fn watchdog(&self) -> Option<std::time::Duration> {
        self.watchdog
    }
}

/// Requirement: D-20261224-1434-20 item 1 -- the scan service, watched as
/// every service of atomos's own that runs until it is stopped, tells
/// systemd it is alive while it waits for a connection, its wait cut at
/// each beat. Technique: a watchdog of two shortest beats and nobody
/// connecting for a hundred, until the service ends idle. Oracle:
/// `sd_watchdog_enabled(3)` -- told every half of the watchdog's time; a
/// wait not cut would wait the hundred out at once, and tell nothing.
#[test]
fn the_service_is_alive_at_every_beat_while_nobody_asks() {
    let served = service_of(Vec::new());
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    // Bound by the directory's descriptor: an address holds 107 bytes.
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}/s", held.as_raw_fd()));
    let listener = UnixListener::bind(&path).expect("a socket");
    let mut told = Told {
        watchdog: Some(SHORTEST_BEAT * 2),
        said: Vec::new(),
    };
    let ended = serving::serve(&listener, &served.service, SHORTEST_BEAT * 100, &mut told);
    assert_eq!(ended, Ok(Ended::Idle));
    assert_ne!(told.said, Vec::<String>::new());
    assert!(
        told.said.iter().all(|said| said == "WATCHDOG=1"),
        "{:?}",
        told.said
    );
}

#[test]
fn one_user_s_apps_hold_a_bounded_number_of_connections() {
    let served = service_of(Vec::new());
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}/s", held.as_raw_fd()));
    let listener = UnixListener::bind(&path).expect("a socket");
    let service = Arc::clone(&served.service);
    let serving = std::thread::spawn(move || {
        serving::serve(
            &listener,
            &service,
            std::time::Duration::from_millis(300),
            &mut Systemd::default(),
        )
    });
    let mut clients: Vec<Client> = (0..serving::MOST_PER_USER)
        .map(|_| {
            let mut client = Client::connect(&path, 1024 * 1024).expect("connected");
            let answer = ask(&mut client, "ListScanners", &json!({}), false);
            assert_eq!(answer.reply.error, None);
            client
        })
        .collect();
    // One more of the same user's is closed as it is accepted.
    let crowded = UnixStream::connect(&path).expect("connected");
    let mut rest = Vec::new();
    Uninterrupted::new(crowded, Timeout::Answer.duration())
        .read_to_end(&mut rest)
        .expect("closed");
    assert_eq!(rest, b"");
    assert!(
        served.said().contains(&format!(
            "a connection is closed: the user {}'s apps hold {} connections already",
            user(),
            serving::MOST_PER_USER
        )),
        "{}",
        served.said()
    );
    // One that goes makes room for the next.
    clients.pop();
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut again = loop {
        let mut client = Client::connect(&path, 1024 * 1024).expect("connected");
        let call = Call::new(
            "de.ts13.atomos.Scanner.ListScanners",
            atomos_json::Map::new(),
        );
        if let Ok(answer) = client.call(&call, Vec::new(), Timeout::Answer.duration()) {
            assert_eq!(answer.reply.error, None);
            break client;
        }
        assert!(std::time::Instant::now() < deadline, "no room");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): room for a connection once one went, a connection \
                      tried again every 10 ms; the event it should wait on instead: the service's \
                      word that the connection ended, which it does not yet say"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let answer = ask(&mut again, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.error, None);
    drop(again);
    drop(clients);
    assert_eq!(serving.join().expect("ended"), Ok(Ended::Idle));
}

/// The user the test runs as: who owns its process.
fn user() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").expect("our process").uid()
}

#[test]
fn an_app_that_closes_a_page_ends_the_scan_and_the_job() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, &vec![2_u8; 300_000], "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let mut begun = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    // Closed at once, wherever the service stands: its poll sees the page
    // closed (POLLERR), or its write does (EPIPE), and either is the page's
    // sink failing -- the app's doing, one way to `Cancelled`.
    drop(begun.descriptors.remove(0));
    let ended = next(&mut client);
    assert_eq!(
        failed(&ended),
        (Some("de.ts13.atomos.Scanner.Cancelled"), json!({}))
    );
    // Stopped on a thread of its own, once.
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the job was stopped"
    );
    assert_eq!(tls.deleted(), 1);
}

/// Scanners a test moves: what a browse finds, changed while the service
/// runs.
struct Moving(Arc<Mutex<Vec<Instance>>>);

impl Discovery for Moving {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        Ok(self.0.lock().expect("the instances").clone())
    }

    // The test's scanners are this machine's own.
    fn admits(&self, address: IpAddr) -> bool {
        address.is_loopback()
    }
}

#[test]
fn a_scanner_that_moved_is_found_again_by_a_browse_before_its_call_is_refused() {
    // Roadmap M22.96: a scanner that cannot be reached where the last
    // browse found it is looked for by a browse, and asked where it is now,
    // before the call is refused. Technique: state transition -- found at
    // one address, gone from it, found at another, gone altogether. Oracle:
    // the scanner at the new address answers each call -- its key confirmed
    // against what it shows, its page read -- with no ListScanners between,
    // and the journal says where it was found; gone from the network, the
    // call is refused as unreachable. Where it was, nobody answers: a port
    // held, refusing, which no other test's scanner is given.
    let (_left, before) = atomos_testkit::listening::refusing();
    let before = instance_at(before.port(), true, SECURE);
    let page = b"a page scanned where the scanner is now".to_vec();
    let after = Scanner::start_tls(
        Device::lide_400().with_pages(1, &page, "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let found = Arc::new(Mutex::new(vec![before]));
    let served = service_with(Moving(Arc::clone(&found)), "keys", |service| service);
    let mut client = served.connect();
    let listed = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(
        listed.reply.parameters["scanners"][0]["id"],
        json!(id(SECURE))
    );
    *found.lock().expect("the instances") = vec![instance(&after, SECURE)];

    confirmed(&served, &mut client, &after);
    assert!(
        served.said().contains(&format!(
            "the scanner {} could not be reached at 127.0.0.1:",
            id(SECURE)
        )),
        "{}",
        served.said()
    );
    assert!(
        served
            .said()
            .contains(", and was found again at 127.0.0.1:")
    );
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
    let mut read = Vec::new();
    std::fs::File::from(answer.descriptors.remove(0))
        .read_to_end(&mut read)
        .expect("the page");
    assert_eq!(read, page);
    while answer.reply.continues {
        answer = next(&mut client);
        assert_eq!(answer.reply.error, None, "{}", served.said());
    }
    assert_eq!(answer.reply.parameters["pages"], json!(1));

    // Gone from the network altogether: refused, once a browse no longer
    // finds it. Its port is kept, so that no other test's scanner answers
    // there.
    found.lock().expect("the instances").clear();
    let _kept = after.gone().expect("its port kept");
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.Unreachable"),
            json!({ "scanner": id(SECURE) })
        )
    );
}

#[test]
fn a_scanner_without_tls_is_listed_and_refused() {
    let plain = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
    let served = service_of(vec![instance(&plain, PLAIN)]);
    let mut client = served.connect();
    let answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(PLAIN), "input": "platen" }),
        true,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.Unencrypted"),
            json!({ "scanner": id(PLAIN) })
        )
    );
    // No key is confirmed for it: it has none.
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id(PLAIN), "fingerprint": atomos_cryptography::tls::Fingerprint::of(b"k").to_string() }),
        false,
    );
    assert_eq!(
        answer.reply.error.as_deref(),
        Some("de.ts13.atomos.Scanner.Unencrypted")
    );
    assert_eq!(plain.requests(), Vec::<String>::new());
}

#[test]
fn a_scanner_not_found_or_gone_is_said_so() {
    let served = service_of(Vec::new());
    let mut client = served.connect();
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.NoSuchScanner"),
            json!({ "scanner": id(SECURE) })
        )
    );
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id(SECURE), "fingerprint": atomos_cryptography::tls::Fingerprint::of(b"k").to_string() }),
        false,
    );
    assert_eq!(
        answer.reply.error.as_deref(),
        Some("de.ts13.atomos.Scanner.NoSuchScanner")
    );
    // Found, then gone: nobody answers at its address. The port is held,
    // refusing, for as long as the test asks: a scanner's port given back
    // could be given to another test's scanner meanwhile, which answers
    // with a key nobody confirmed (5 of 735 runs, 2026-12-26).
    let (_held, gone) = atomos_testkit::listening::refusing();
    let served = service_of(vec![instance_at(gone.port(), true, SECURE)]);
    let mut client = served.connect();
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.Unreachable"),
            json!({ "scanner": id(SECURE) })
        )
    );
}

#[test]
fn a_device_s_state_or_a_setting_it_lacks_stops_a_scan_before_its_job() {
    let feeder = Scanner::start_tls(
        Device::lide_400().with_state("Processing"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&feeder, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &feeder);
    for (parameters, error) in [
        (
            json!({ "scanner": id(SECURE), "input": "platen" }),
            json!({ "scanner": id(SECURE), "condition": "busy" }),
        ),
        (
            json!({ "scanner": id(SECURE), "input": "feeder" }),
            json!({ "setting": "input" }),
        ),
        (
            json!({ "scanner": id(SECURE), "input": "platen", "duplex": true }),
            json!({ "setting": "duplex" }),
        ),
        (
            json!({ "scanner": id(SECURE), "input": "platen", "mode": "rgb48" }),
            json!({ "setting": "mode" }),
        ),
    ] {
        let answer = ask(&mut client, "Scan", &parameters, true);
        assert_eq!(failed(&answer).1, error, "{parameters}");
    }
    assert_eq!(
        feeder.settings_posted(),
        Vec::<Vec<u8>>::new(),
        "no job was posted"
    );
}

#[test]
fn a_device_that_answers_as_no_escl_scanner_does_is_said_to_have_failed() {
    let broken = Scanner::start_tls(
        Device::lide_400().with_capabilities(b"<nonsense"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&broken, SECURE)]);
    let mut client = served.connect();
    // Its key is shown, but nothing it says reads: it is not confirmed.
    let fingerprint = broken.fingerprint().expect("a key");
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id(SECURE), "fingerprint": fingerprint.to_string() }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.DeviceFailed"),
            json!({ "scanner": id(SECURE) })
        )
    );
    assert!(
        served.said().contains("answered as no eSCL scanner does"),
        "{}",
        served.said()
    );
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id(SECURE) }),
        false,
    );
    assert_eq!(
        failed(&answer).0,
        Some("de.ts13.atomos.Scanner.KeyUnconfirmed"),
        "nothing was kept"
    );
}

#[test]
fn the_service_says_what_it_is_and_refuses_what_is_no_call() {
    let served = service_of(Vec::new());
    let mut client = served.connect();
    let call = Call::new("org.varlink.service.GetInfo", atomos_json::Map::new());
    client
        .send(&call, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    let info = next(&mut client);
    assert_eq!(
        info.reply.parameters["interfaces"],
        json!(["org.varlink.service", "de.ts13.atomos.Scanner"])
    );
    let answer = ask(&mut client, "Print", &json!({}), false);
    assert_eq!(
        answer.reply.error.as_deref(),
        Some("org.varlink.service.MethodNotFound")
    );
    // A call that wants no reply gets none; the next one is answered.
    let mut oneway = Call::new(
        "de.ts13.atomos.Scanner.ListScanners",
        atomos_json::Map::new(),
    );
    oneway.oneway = true;
    client
        .send(&oneway, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.parameters["scanners"], json!([]));
}

#[test]
fn the_service_ends_once_nobody_asked_for_its_idle_time() {
    let served = service_of(Vec::new());
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    // Bound through the directory's descriptor (§5d rule 31).
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}/s", held.as_raw_fd()));
    let listener = UnixListener::bind(&path).expect("a socket");
    let service = Arc::clone(&served.service);
    let serving = std::thread::spawn(move || {
        serving::serve(
            &listener,
            &service,
            std::time::Duration::from_millis(300),
            &mut Systemd::default(),
        )
    });
    // A connection keeps it while it is open.
    let mut client = Client::connect(&path, 1024 * 1024).expect("connected");
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.error, None);
    drop(client);
    assert_eq!(serving.join().expect("ended"), Ok(Ended::Idle));
}

/// The capabilities of a scanner with a feeder alone, of both sides where
/// `duplex`.
fn feeder(duplex: bool) -> Vec<u8> {
    let options = if duplex {
        "<scan:AdfOptions><scan:AdfOption>Duplex</scan:AdfOption></scan:AdfOptions>"
    } else {
        ""
    };
    format!(
        concat!(
            r#"<?xml version="1.0"?><scan:ScannerCapabilities xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03" xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">"#,
            "<pwg:Version>2.6</pwg:Version><pwg:MakeAndModel>Feeder</pwg:MakeAndModel>",
            "<scan:Adf><scan:AdfSimplexInputCaps><scan:MinWidth>16</scan:MinWidth>",
            "<scan:MaxWidth>2550</scan:MaxWidth><scan:MinHeight>16</scan:MinHeight>",
            "<scan:MaxHeight>4200</scan:MaxHeight><scan:SettingProfiles><scan:SettingProfile>",
            "<scan:ColorModes><scan:ColorMode>Grayscale8</scan:ColorMode></scan:ColorModes>",
            "<scan:DocumentFormats><scan:DocumentFormatExt>image/png</scan:DocumentFormatExt>",
            "</scan:DocumentFormats><scan:SupportedResolutions><scan:DiscreteResolutions>",
            "<scan:DiscreteResolution><scan:XResolution>300</scan:XResolution>",
            "<scan:YResolution>300</scan:YResolution></scan:DiscreteResolution>",
            "</scan:DiscreteResolutions></scan:SupportedResolutions></scan:SettingProfile>",
            "</scan:SettingProfiles></scan:AdfSimplexInputCaps>{options}</scan:Adf>",
            "</scan:ScannerCapabilities>"
        ),
        options = options
    )
    .into_bytes()
}

#[test]
fn a_feeder_scans_both_sides_where_it_can_and_says_where_it_cannot() {
    for duplex in [true, false] {
        let tls = Scanner::start_tls(
            Device::lide_400()
                .with_capabilities(&feeder(duplex))
                .with_feeder("ScannerAdfLoaded")
                .with_pages(1, b"a page", "image/png"),
            Faults::default(),
            "localhost",
        )
        .expect("a scanner");
        let served = service_of(vec![instance(&tls, SECURE)]);
        let mut client = served.connect();
        confirmed(&served, &mut client, &tls);
        let described = ask(
            &mut client,
            "GetCapabilities",
            &json!({ "scanner": id(SECURE) }),
            false,
        );
        let sources: Vec<(Value, Value, Value)> = described.reply.parameters["sources"]
            .as_array()
            .expect("sources")
            .iter()
            .map(|source| {
                (
                    source["input"].clone(),
                    source["duplex"].clone(),
                    source["modes"].clone(),
                )
            })
            .collect();
        let mut expected = vec![(json!("feeder"), json!(false), json!(["greyscale8"]))];
        if duplex {
            expected.push((json!("feeder"), json!(true), json!(["greyscale8"])));
        }
        assert_eq!(sources, expected, "{}", served.said());
        let mut answer = ask(
            &mut client,
            "Scan",
            &json!({ "scanner": id(SECURE), "input": "feeder", "duplex": true }),
            true,
        );
        if !duplex {
            assert_eq!(
                failed(&answer),
                (
                    Some("de.ts13.atomos.Scanner.Unsupported"),
                    json!({ "setting": "duplex" })
                )
            );
            continue;
        }
        assert_eq!(answer.reply.error, None, "{}", served.said());
        let mut read = Vec::new();
        std::fs::File::from(answer.descriptors.remove(0))
            .read_to_end(&mut read)
            .expect("the page");
        assert_eq!(read, b"a page");
        assert_eq!(
            next(&mut client).reply.parameters["format"],
            json!("image/png")
        );
        let last = next(&mut client);
        assert_eq!(
            Value::Object(last.reply.parameters),
            json!({ "pages": 1, "lossy": false })
        );
        let settings = String::from_utf8_lossy(&tls.settings_posted()[0]).into_owned();
        assert!(
            settings.contains(">Feeder<") && settings.contains("<scan:Duplex>true</scan:Duplex>"),
            "{settings}"
        );
    }
}

#[test]
fn a_connection_that_fails_is_said_and_one_that_reads_late_is_answered_in_full() {
    let served = service_of(Vec::new());
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}/s", held.as_raw_fd()));
    let listener = UnixListener::bind(&path).expect("a socket");
    let service = Arc::clone(&served.service);
    let serving = std::thread::spawn(move || {
        serving::serve(
            &listener,
            &service,
            std::time::Duration::from_millis(300),
            &mut Systemd::default(),
        )
    });
    // A reply where calls are answered: the connection ends, said.
    let mut failing = UnixStream::connect(&path).expect("connected");
    failing.write_all(b"{\"parameters\":{}}\0").expect("sent");
    let mut rest = Vec::new();
    Uninterrupted::new(failing, Timeout::Answer.duration())
        .read_to_end(&mut rest)
        .expect("the end");
    assert_eq!(rest, b"");
    assert!(
        served.says(
            "<6>atomos-scand: a connection ended: the connection failed",
            Timeout::Answer
        ),
        "{}",
        served.said()
    );
    // More replies than the socket holds, asked before any is read: the
    // service waits for the app to take what it sent, and all come.
    let stream = UnixStream::connect(&path).expect("connected");
    let peeked = stream.try_clone().expect("a copy");
    let mut client = Client::over(stream, 1024 * 1024);
    let asked = 100;
    for _ in 0..asked {
        let call = Call::new(
            "org.varlink.service.GetInterfaceDescription",
            json!({ "interface": "de.ts13.atomos.Scanner" })
                .as_object()
                .expect("an object")
                .clone(),
        );
        client
            .send(&call, Vec::new(), Timeout::Answer.duration())
            .expect("sent");
    }
    // Nothing is read until what came stops growing, far short of all
    // the replies: the service waits on its full socket.
    let mut buffer = vec![0_u8; 1024 * 1024];
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut before = 0;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the service's sends stopped on a full socket, \
                      what came peeked every 100 ms until it stops growing; the event it should \
                      wait on instead: the serving thread blocked on the socket's room, which no \
                      call says"
        )]
        std::thread::sleep(std::time::Duration::from_millis(100));
        let came = atomos_syscall::net::recv(
            &peeked,
            &mut buffer,
            atomos_syscall::net::RecvFlags::PEEK | atomos_syscall::net::RecvFlags::DONTWAIT,
        )
        .map_or(0, |(put, _)| put);
        if came > 0 && came == before {
            assert!(came < asked * 4000, "{came} bytes came: all of them");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{came} bytes came");
        before = came;
    }
    drop(peeked);
    for _ in 0..asked {
        let answer = next(&mut client);
        assert!(
            answer.reply.parameters["description"]
                .as_str()
                .is_some_and(|text| text.contains("method Scan(")),
            "{:?}",
            answer.reply
        );
    }
    drop(client);
    assert_eq!(serving.join().expect("ended"), Ok(Ended::Idle));
}

#[test]
fn a_device_whose_status_does_not_read_is_said_to_have_failed_before_its_job() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_state("<"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id(SECURE), "input": "platen" }),
        true,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.DeviceFailed"),
            json!({ "scanner": id(SECURE) })
        )
    );
    assert_eq!(tls.settings_posted(), Vec::<Vec<u8>>::new());
}

#[test]
fn an_app_that_goes_while_the_scanner_is_not_ready_for_its_job_ends_the_waiting() {
    let tls = Scanner::start_tls(
        Device::lide_400(),
        Faults {
            unavailable_before_job: 30,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut first = served.connect();
    confirmed(&served, &mut first, &tls);
    let call = {
        let mut call = Call::new(
            "de.ts13.atomos.Scanner.Scan",
            json!({ "scanner": id(SECURE), "input": "platen" })
                .as_object()
                .expect("an object")
                .clone(),
        );
        call.more = true;
        call
    };
    first
        .send(&call, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    // The job asked for, and refused: the service waits to ask again.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while tls.settings_posted().is_empty() {
        assert!(std::time::Instant::now() < deadline, "no job asked for");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the job posted to the scanner, its list asked \
                      again every 10 ms; the event it should wait on instead: the test kit \
                      scanner's word of a post, as wait_deleted waits for a delete"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let gone = std::time::Instant::now();
    drop(first);
    // The waiting ends at once: the scanner is free well before its
    // thirty retries would have ended.
    let mut second = served.connect();
    loop {
        let answer = ask(
            &mut second,
            "Scan",
            &json!({ "scanner": id(SECURE), "input": "platen", "mode": "rgb48" }),
            true,
        );
        if failed(&answer).0 == Some("de.ts13.atomos.Scanner.Unsupported") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "still busy");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the scanner free once the app that waited went, \
                      asked again every 10 ms; the event it should wait on instead: the service's \
                      word that the waiting ended, which it does not yet say"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        gone.elapsed() < Timeout::Answer.duration() / 3,
        "{:?}",
        gone.elapsed()
    );
}

/// An app that takes the first reply of a scan and then goes.
struct Going {
    ours: UnixStream,
    _theirs: UnixStream,
    sent: usize,
    pages: Vec<std::os::fd::OwnedFd>,
}

impl atomos_scand::service::Answering for Going {
    fn send(
        &mut self,
        _reply: &atomos_varlink::message::Reply,
        descriptors: Vec<std::os::fd::OwnedFd>,
    ) -> std::io::Result<()> {
        self.sent += 1;
        if self.sent > 1 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.pages.extend(descriptors);
        Ok(())
    }

    fn watched(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.ours.as_fd()
    }
}

/// An app whose pages are handed to the test as they come, and whose
/// going is the test's: its far end, which the test keeps.
struct Handing {
    ours: UnixStream,
    pages: std::sync::mpsc::Sender<std::os::fd::OwnedFd>,
}

impl atomos_scand::service::Answering for Handing {
    fn send(
        &mut self,
        _reply: &atomos_varlink::message::Reply,
        descriptors: Vec<std::os::fd::OwnedFd>,
    ) -> std::io::Result<()> {
        for descriptor in descriptors {
            self.pages
                .send(descriptor)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }

    fn watched(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.ours.as_fd()
    }
}

// Requirement: an app that goes while the scanner holds a page back ends
// the scan at once as `Cancelled`, and the scanner is told to stop its job
// (decision 0224, SC-8). Technique: the stand-in scanner holds the page
// after its first bytes, the test reads them all -- the service then waits
// on the scanner alone -- and hangs up; oracle: the scan's own answer and
// the job's DELETE.
#[test]
fn an_app_that_goes_while_the_scanner_holds_a_page_is_answered_cancelled() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, &vec![5_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let (handed, pages) = std::sync::mpsc::channel();
    let mut handing = Handing {
        ours,
        pages: handed,
    };
    let asked = atomos_scand::interface::Asked {
        scanner: id(SECURE),
        input: atomos_escl::capabilities::Input::Platen,
        duplex: false,
        mode: None,
        resolution: None,
        region: None,
    };
    let ended = std::thread::scope(|scope| {
        let scanning = scope.spawn(|| served.service.scan(&asked, user(), &mut handing));
        let page = pages
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|_| panic!("no page handed over: {}", served.said()));
        let page = read_to_the_hold(page, 10_000, 5);
        drop(theirs);
        let ended = scanning.join().expect("the scan's thread");
        drop(page);
        ended
    });
    assert_eq!(
        ended.map(|reply| reply.parameters),
        Err(atomos_scand::service::Refusal::Cancelled),
        "{}",
        served.said()
    );
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the job was stopped"
    );
    assert_eq!(tls.deleted(), 1, "told once");
}

#[test]
fn an_app_gone_before_a_page_s_last_reply_ends_the_scan() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(2, b"a page", "image/jpeg"),
        Faults::default(),
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut client = served.connect();
    confirmed(&served, &mut client, &tls);
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let mut going = Going {
        ours,
        _theirs: theirs,
        sent: 0,
        pages: Vec::new(),
    };
    let asked = atomos_scand::interface::Asked {
        scanner: id(SECURE),
        input: atomos_escl::capabilities::Input::Platen,
        duplex: false,
        mode: None,
        resolution: None,
        region: None,
    };
    let ended = served.service.scan(&asked, user(), &mut going);
    assert_eq!(
        ended.map(|reply| reply.parameters),
        Err(atomos_scand::service::Refusal::Cancelled)
    );
    assert_eq!(going.sent, 2, "the page's descriptor, then nothing");
    assert!(
        served
            .said()
            .contains("<6>atomos-scand: a scan's app went before its reply: "),
        "{}",
        served.said()
    );
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the job was stopped"
    );
}

// Requirement: while a job's cancel is unanswered, the scanner stays
// claimed -- another app's scan of it is `Busy` -- and it is free once the
// scanner answered (decision 0224, amended 2026-12-23). Technique: state
// transition -- a scan, its app gone and its job's cancel asked and held
// unanswered, the cancel answered. Oracle: the scanner's count of cancels
// heard -- one, its answer held -- and the other app's replies: `Busy`,
// naming the first app's user, until the scanner answered; then a scan
// accepted and read to its end.
#[test]
fn a_scanner_whose_cancel_is_unanswered_is_busy_until_the_scanner_answers_it() {
    let tls = Scanner::start_tls(
        Device::lide_400().with_pages(1, b"a page", "image/jpeg"),
        Faults {
            held_delete: true,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a scanner");
    let served = service_of(vec![instance(&tls, SECURE)]);
    let mut other = served.connect();
    confirmed(&served, &mut other, &tls);
    // The first app goes after its page's descriptor: the scan ends -- its
    // call returns -- and the job is told to stop.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let mut going = Going {
        ours,
        _theirs: theirs,
        sent: 0,
        pages: Vec::new(),
    };
    let asked = atomos_scand::interface::Asked {
        scanner: id(SECURE),
        input: atomos_escl::capabilities::Input::Platen,
        duplex: false,
        mode: None,
        resolution: None,
        region: None,
    };
    assert_eq!(
        served
            .service
            .scan(&asked, user(), &mut going)
            .map(|reply| reply.parameters),
        Err(atomos_scand::service::Refusal::Cancelled)
    );
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the cancel heard"
    );
    let scan = json!({ "scanner": id(SECURE), "input": "platen" });
    let busy = ask(&mut other, "Scan", &scan, true);
    assert_eq!(
        failed(&busy),
        (
            Some("de.ts13.atomos.Scanner.Busy"),
            json!({ "scanner": id(SECURE), "user": user() })
        ),
        "{}",
        served.said()
    );
    assert_eq!(tls.deleted(), 1, "one cancel, unanswered");
    tls.let_go_of_cancels();
    // Answered, the claim is let go as the thread that stopped the job
    // ends, which says so: a scan is accepted, and read to its end.
    assert!(
        served.says(
            &format!("the scanner {} was told to stop its job", id(SECURE)),
            Timeout::Answer
        ),
        "{}",
        served.said()
    );
    let mut answer = ask(&mut other, "Scan", &scan, true);
    assert_eq!(answer.reply.error, None, "{}", served.said());
    let mut read = Vec::new();
    std::fs::File::from(answer.descriptors.remove(0))
        .read_to_end(&mut read)
        .expect("the page");
    assert_eq!(read, b"a page");
    assert_eq!(next(&mut other).reply.parameters["bytes"], json!(6));
    assert_eq!(next(&mut other).reply.parameters["pages"], json!(1));
    assert_eq!(tls.deleted(), 1, "a scan that ended is no cancelled one");
}

/// Scanners a test stands up, as [`Standing`] finds them, and how many
/// times the network was browsed for them.
struct Counted {
    instances: Vec<Instance>,
    browses: Arc<AtomicUsize>,
}

impl Discovery for Counted {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        self.browses.fetch_add(1, Ordering::SeqCst);
        Ok(self.instances.clone())
    }

    // The test's scanners are this machine's own.
    fn admits(&self, address: IpAddr) -> bool {
        address.is_loopback()
    }
}

// Requirement: a scanner not reached where the last browse found it is
// looked for by a browse before its call is refused -- but one a browse
// has just found, for the call itself, is not browsed for a second time,
// which would only delay the refusal by a browse's window (roadmap
// M22.96). Technique: state transition -- a scanner not known yet, then
// known from the browse before. Oracle: the discovery's count of browses,
// one for each call.
#[test]
fn a_scanner_a_call_s_own_browse_found_is_not_browsed_for_again() {
    // Where the browse finds it, nobody answers: a port held, refusing,
    // which no other test's scanner is given.
    let (_held, gone) = atomos_testkit::listening::refusing();
    let gone = instance_at(gone.port(), true, SECURE);
    let browses = Arc::new(AtomicUsize::new(0));
    let served = service_with(
        Counted {
            instances: vec![gone],
            browses: Arc::clone(&browses),
        },
        "keys",
        |service| service,
    );
    let mut client = served.connect();
    let refused = (
        Some("de.ts13.atomos.Scanner.Unreachable"),
        json!({ "scanner": id(SECURE) }),
    );
    let described = json!({ "scanner": id(SECURE) });
    // Not known: found by the call's own browse, and refused at once.
    let answer = ask(&mut client, "GetCapabilities", &described, false);
    assert_eq!(failed(&answer), refused);
    assert_eq!(browses.load(Ordering::SeqCst), 1, "one browse");
    // Known from that browse: not reached there, it is browsed for once.
    let answer = ask(&mut client, "GetCapabilities", &described, false);
    assert_eq!(failed(&answer), refused);
    assert_eq!(browses.load(Ordering::SeqCst), 2, "one browse more");
}

#[test]
fn an_app_that_takes_no_reply_within_the_service_s_patience_is_let_go() {
    let served = service_with(Standing(Mutex::new(Vec::new())), "keys", |service| {
        service.with_patience(std::time::Duration::from_millis(200))
    });
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let service = Arc::clone(&served.service);
    let user = atomos_peer::User::of(&theirs).expect("named");
    let conversing = std::thread::spawn(move || serving::converse(&service, theirs, user));
    let mut client = Client::over(ours, 1024 * 1024);
    // More replies than its socket holds, and none read.
    for _ in 0..100 {
        let call = Call::new(
            "org.varlink.service.GetInterfaceDescription",
            json!({ "interface": "de.ts13.atomos.Scanner" })
                .as_object()
                .expect("an object")
                .clone(),
        );
        client
            .send(&call, Vec::new(), Timeout::Answer.duration())
            .expect("sent");
    }
    let ended = conversing.join().expect("ended");
    match ended {
        Err(serving::Unanswered::Sending(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        }
        other => panic!("not let go: {other:?}"),
    }
}

/// The variable that makes this test binary a run that connects to the
/// service and hands its connection over (`atomos_testkit::peers`).
const HANDING: &str = "ATOMOS_SCAND_TEST_HANDING";

/// The run's part: connect as its variable says, hand the connection over,
/// and end.
#[test]
fn a_run_hands_its_connection_over_where_its_variable_says() {
    atomos_testkit::peers::hand_over_where_asked(HANDING);
}

// Requirement: an app's connection is counted and answered as its user's
// (decision 0224; the caller named by atomos-peer, decision 0216), the
// user it connected as, never refused for a process that has ended since.
// Technique: a connection whose process ended before the service took it;
// oracle: it is admitted and answered as a connection of the test's own.
#[test]
fn a_connection_whose_process_ended_before_it_was_taken_is_answered_as_its_user_s() {
    let served = service_of(Vec::new());
    // Shallow (§5d rule 31): the run connects to the socket by its path.
    let at = atomos_testkit::shallow::directory("scand").expect("a directory");
    let path = at.path().join("s");
    let listener = UnixListener::bind(&path).expect("a socket");
    let (stream, _) = atomos_testkit::peers::handed_over(
        (
            "a_run_hands_its_connection_over_where_its_variable_says",
            HANDING,
        ),
        &path,
        None,
        at.path(),
    );
    let service = Arc::clone(&served.service);
    let listening = std::thread::spawn(move || {
        serving::serve(
            &listener,
            &service,
            std::time::Duration::from_millis(300),
            &mut Systemd::default(),
        )
    });
    let mut client = Client::over(stream, 1024 * 1024);
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert_eq!(answer.reply.error, None);
    assert_eq!(answer.reply.parameters["scanners"], json!([]));
    drop(client);
    assert_eq!(listening.join().expect("ended"), Ok(Ended::Idle));
}
