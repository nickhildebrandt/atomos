// SPDX-License-Identifier: GPL-3.0-or-later

//! The client of the scan service, over `de.ts13.atomos.Scanner` as the service
//! itself speaks it: the real service (`atomos_scand`) answering on a
//! socket of the test's, scanning from the eSCL scanners of
//! `atomos_escl_simulator` -- the scanners listed, a key confirmed, a page
//! from the platen and every page of the feeder read and decoded, a scan
//! stopped from another thread, and what a scanner's state stops said as
//! what to do. And a service of the test's own that answers as no service
//! should -- out of order, a page longer or shorter than it says, a page
//! that cannot be read, a connection ended -- each refused by name.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use atomos_dns::name::Name;
use atomos_document_scanner_model::advice::{self, Advice};
use atomos_document_scanner_model::options::{self, Choices, DocumentType, PageSide, ScanType};
use atomos_document_scanner_model::page;
use atomos_document_scanner_model::pixels::Colour;
use atomos_document_scanner_model::scanner::{self, Condition, Input, Mode, Refusal, Request};
use atomos_escl_simulator::{Device, Faults, Scanner};
use atomos_json::{Value, json};
use atomos_mdns::browse::{Instance, Unasked};
use atomos_scand::keys;
use atomos_scand::service::Discovery;
use atomos_scand::serving;
use atomos_scanner_interface::reply;
use atomos_scanner_interface::service::{Error, MAXIMUM_PAGE_BYTES, Scan, Scanned, Service};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors};
use atomos_varlink::message::{Call, Message, Reply};

/// A page as a scanner sends it: 16 by 8 pixels of three samples, as the
/// model's tests decode it (`atomos-document-scanner-model`'s
/// `tests/fixtures/pages/make-fixtures.sh` makes it).
const RGB_JPEG: &[u8] = include_bytes!("fixtures/pages/rgb.jpg");

/// The scanners a test stands up, as a browse would find them.
struct Standing(Vec<Instance>);

impl Discovery for Standing {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        Ok(self.0.clone())
    }

    // The test's scanners are this machine's own.
    fn admits(&self, address: IpAddr) -> bool {
        address.is_loopback()
    }
}

/// The device's UUID every test's scanner announces.
const UUID: &str = "00000000-0000-1000-8000-001912000001";

/// The id the service names the scanner by.
fn id() -> String {
    format!("uuid:{UUID}")
}

/// The instance `scanner`, over TLS, is found as.
fn instance(scanner: &Scanner) -> Instance {
    let port: u16 = scanner
        .base()
        .rsplit_once(':')
        .and_then(|(_, rest)| rest.split('/').next())
        .and_then(|port| port.parse().ok())
        .expect("a port");
    let service: Name = "_uscans._tcp.local".parse().expect("a service");
    Instance {
        name: Name::below(b"Canon LiDE 400", &service).expect("a name"),
        instance: "Canon LiDE 400".to_owned(),
        service,
        host: "scanner.local".parse().expect("a host"),
        port,
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        text: atomos_mdns::text::read(&[
            format!("UUID={UUID}").into_bytes(),
            b"ty=Canon LiDE 400".to_vec(),
            b"rs=eSCL".to_vec(),
        ])
        .expect("a TXT record"),
    }
}

/// What the service's journal is written to.
struct Journal(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The scan service answering on a socket of the test's, its keys in a
/// directory of the test's, its journal kept.
struct Served {
    socket: PathBuf,
    journal: Arc<Mutex<Vec<u8>>>,
    _directory: atomos_syscall_process::temporary::TemporaryDirectory,
    _keys: atomos_syscall_process::temporary::TemporaryDirectory,
}

impl Served {
    /// The client of the service.
    fn client(&self) -> Service {
        Service::at(&self.socket)
    }

    /// What the service said.
    fn said(&self) -> String {
        String::from_utf8_lossy(&self.journal.lock().expect("the journal")).into_owned()
    }
}

/// The service, finding the scanners `found`, answering each connection
/// on its socket on a thread of its own, as `atomos-scand` does.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn served(found: &[&Scanner]) -> Served {
    let keys = atomos_testkit::directory!();
    let journal = Arc::new(Mutex::new(Vec::new()));
    let service = Arc::new(atomos_scand::service::Service::new(
        Standing(found.iter().map(|scanner| instance(scanner)).collect()),
        keys::Store::at(&keys.path().join("keys")),
        Box::new(Journal(Arc::clone(&journal))),
    ));
    // The client is handed the socket's path, as the app is handed
    // /run/atomos-scand's, and connects to it by that path: a shallow
    // directory, whose path leaves room for the socket's name in an address
    // wherever the checkout lies (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("document-scanner")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let socket = directory.path().join("de.ts13.atomos.Scanner");
    let listener = UnixListener::bind(&socket)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The thread waits for connections until the test's process ends.
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let service = Arc::clone(&service);
            let user = atomos_peer::User::of(&stream).expect("named");
            std::thread::spawn(move || {
                let _ = serving::converse(&service, stream, user);
            });
        }
    });
    Served {
        socket,
        journal,
        _directory: directory,
        _keys: keys,
    }
}

/// A scanner over TLS of `device`, with `faults`.
fn tls_scanner(device: Device, faults: Faults) -> Scanner {
    Scanner::start_tls(device, faults, "localhost").expect("a scanner")
}

/// The scanner's key confirmed through the client.
fn confirmed(served: &Served, scanner: &Scanner) {
    let fingerprint = scanner.fingerprint().expect("a key").to_string();
    served
        .client()
        .confirm_key(&id(), &fingerprint)
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()));
}

/// The refusal `error` is, where it is one.
fn refused_as(error: &Error) -> Option<Refusal> {
    error.refusal().cloned()
}

/// The heading and advice of `advice`.
fn advised(advice: &Advice) -> (atomos_gettext::Message, atomos_gettext::Message) {
    (advice.heading.message, advice.advice.message)
}

/// The capabilities of a scanner with a feeder alone, of PNG pages in grey
/// at 300 dpi, turning the sheet where `duplex`.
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

/// The choices of a scan of `scan_type` and `document_type`, both sides.
fn choices(scan_type: ScanType, document_type: DocumentType) -> Choices {
    Choices {
        scan_type,
        document_type,
        text_resolution: 300,
        photo_resolution: 300,
        page_side: PageSide::Both,
        paper: None,
    }
}

/// The scan `choices` ask of the served scanner, begun.
fn begun(served: &Served, choices: &Choices) -> Scan {
    let client = served.client();
    let capabilities = client
        .capabilities(&id())
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()));
    let request = options::request(&id(), &capabilities, choices)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    client
        .scan(&request)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_scanners_found_are_listed_and_a_service_not_running_is_said_so() {
    let tls = tls_scanner(Device::lide_400(), Faults::default());
    let served = served(&[&tls]);
    let listed = served
        .client()
        .scanners()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        listed,
        vec![scanner::Scanner {
            id: id(),
            name: "Canon LiDE 400".to_owned(),
            address: "127.0.0.1".to_owned(),
            secure: true,
            key_confirmed: false,
        }]
    );
    // The client is handed the socket's path, as the app is handed
    // /run/atomos-scand's, and connects to it by that path: a shallow
    // directory, whose path leaves room for the socket's name in an address
    // wherever the checkout lies (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("document-scanner")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let missing = Service::at(&directory.path().join("de.ts13.atomos.Scanner"));
    assert_eq!(
        missing,
        Service::at(&directory.path().join("de.ts13.atomos.Scanner"))
    );
    let error = missing.scanners().expect_err("nobody listens");
    assert!(
        matches!(&error, Error::Socket(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(refused_as(&error), None);
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::UNABLE_TO_CONNECT, advice::SERVICE_MISSING)
    );
    assert!(matches!(missing.capabilities(&id()), Err(Error::Socket(_))));
    assert!(matches!(
        missing.confirm_key(&id(), "SHA256:x"),
        Err(Error::Socket(_))
    ));
    assert_eq!(
        Service::at(Path::new(atomos_scanner_interface::service::SOCKET)),
        Service::at(Path::new("/run/atomos-scand/de.ts13.atomos.Scanner"))
    );
}

#[test]
fn a_key_nobody_confirmed_is_refused_until_the_person_confirms_the_one_shown() {
    let tls = tls_scanner(Device::lide_400(), Faults::default());
    let other = tls_scanner(Device::lide_400(), Faults::default());
    let served = served(&[&tls]);
    let client = served.client();
    let error = client.capabilities(&id()).expect_err("not confirmed");
    let fingerprint = tls.fingerprint().expect("a key");
    let Some(Refusal::KeyUnconfirmed(shown)) = refused_as(&error) else {
        panic!("{}: {}", atomos_error::said(&error), served.said());
    };
    assert_eq!(shown.fingerprint, fingerprint.to_string());
    assert_eq!(shown.key_sha256, fingerprint.hex());
    assert_eq!(shown.certificate_sha256.split(':').count(), 32);
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::UNABLE_TO_CONNECT, advice::KEY_UNCONFIRMED)
    );
    // Another key than the one it shows: refused, nothing kept.
    let another = other.fingerprint().expect("a key").to_string();
    let error = client
        .confirm_key(&id(), &another)
        .expect_err("not the key it shows");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::KeyChanged {
            shown: shown.clone(),
            confirmed: another,
        })
    );
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::UNABLE_TO_CONNECT, advice::KEY_CHANGED)
    );
    client
        .confirm_key(&id(), &shown.fingerprint)
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()));
    let capabilities = client
        .capabilities(&id())
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()));
    assert_eq!(capabilities.make_and_model, "Canon LiDE 400");
    let platen = capabilities.source(Input::Platen).expect("a platen");
    assert_eq!(platen.modes, [Mode::Greyscale8, Mode::Rgb24]);
    assert!(!platen.lossless, "the LiDE 400 offers JPEG and PDF alone");
    assert_eq!(platen.max_width, 2550);
    assert_eq!(capabilities.source(Input::Feeder), None);
    let listed = client
        .scanners()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(listed[0].key_confirmed);
}

#[test]
fn a_page_scanned_from_the_platen_is_read_whole_and_decoded() {
    let tls = tls_scanner(
        Device::lide_400().with_pages(1, RGB_JPEG, "image/jpeg"),
        Faults::default(),
    );
    let served = served(&[&tls]);
    confirmed(&served, &tls);
    let mut scan = begun(&served, &choices(ScanType::Single, DocumentType::Photo));
    let page = scan
        .next_page()
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()))
        .expect("a page");
    assert_eq!(
        page,
        Scanned {
            page: 1,
            format: "image/jpeg".to_owned(),
            bytes: RGB_JPEG.to_vec(),
        }
    );
    let decoded = page::Scan::new(&page.format, page.bytes, 200)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (
            decoded.header().width,
            decoded.header().height,
            decoded.header().colour
        ),
        (16, 8, Colour::Rgb)
    );
    assert_eq!(scan.next_page().ok(), Some(None), "{}", served.said());
    assert_eq!(scan.next_page().ok(), Some(None), "finished, it stays so");
    // In colour, at the person's 300 dpi, which the scanner offers.
    let settings = String::from_utf8_lossy(&tls.settings_posted()[0]).into_owned();
    assert!(
        settings.contains("RGB24") && settings.contains("<scan:XResolution>300<"),
        "{settings}"
    );
    assert_eq!(tls.deleted(), 0);
}

#[test]
fn every_page_of_a_feeder_scan_comes_in_order_both_sides_and_decodes() {
    let pixels = page::Scan::new("image/jpeg", RGB_JPEG.to_vec(), 300)
        .and_then(|scan| scan.decoded())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tls = tls_scanner(
        Device::lide_400()
            .with_capabilities(&feeder(true))
            .with_feeder("ScannerAdfLoaded")
            .with_pages(3, RGB_JPEG, "image/jpeg"),
        Faults::default(),
    );
    let served = served(&[&tls]);
    confirmed(&served, &tls);
    let mut scan = begun(&served, &choices(ScanType::Feeder, DocumentType::Text));
    let mut numbers = Vec::new();
    while let Some(page) = scan
        .next_page()
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), served.said()))
    {
        assert_eq!(page.format, "image/jpeg");
        let decoded = page::Scan::new(&page.format, page.bytes, 300)
            .and_then(|scan| scan.decoded())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(decoded, pixels);
        numbers.push(page.page);
    }
    assert_eq!(numbers, [1, 2, 3]);
    let settings = String::from_utf8_lossy(&tls.settings_posted()[0]).into_owned();
    assert!(
        settings.contains(">Feeder<")
            && settings.contains("<scan:Duplex>true</scan:Duplex>")
            && settings.contains("Grayscale8"),
        "{settings}"
    );
}

#[test]
fn a_scan_stopped_from_another_thread_ends_cancelled_and_the_scanner_is_told_to_stop() {
    let tls = tls_scanner(
        Device::lide_400().with_pages(1, &vec![7_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
    );
    let served = served(&[&tls]);
    confirmed(&served, &tls);
    let mut scan = begun(&served, &choices(ScanType::Single, DocumentType::Text));
    let stopper = scan
        .stopper()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!stopper.stopped());
    let (sent, scanned) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(scan.next_page());
    });
    // The page is in flight, held by the scanner.
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !tls
        .requests()
        .iter()
        .any(|request| request.ends_with("/NextDocument"))
    {
        assert!(std::time::Instant::now() < deadline, "{}", served.said());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the scanner's NextDocument request, the fake's requests looked at every 10 ms; the event it should wait on instead: the fake's word of each request, a channel received within the bound"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    stopper.stop();
    assert!(stopper.stopped());
    let ended = scanned
        .recv_timeout(Timeout::Answer.duration())
        .expect("the scan ended");
    let error = ended.expect_err("stopped");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::Cancelled),
        "{}",
        served.said()
    );
    assert_eq!(error.advice(), None, "no failure to advise on");
    assert!(
        tls.wait_deleted(1, Timeout::Answer.duration()),
        "the job was stopped"
    );
    // Stopped again, it has nothing more to stop.
    stopper.stop();
}

#[test]
fn a_scanner_s_state_or_a_setting_it_lacks_is_said_as_what_to_do() {
    let empty = tls_scanner(
        Device::lide_400()
            .with_capabilities(&feeder(false))
            .with_feeder("ScannerAdfEmpty"),
        Faults::default(),
    );
    let served_empty = served(&[&empty]);
    confirmed(&served_empty, &empty);
    let mut scan = begun(
        &served_empty,
        &choices(ScanType::Feeder, DocumentType::Text),
    );
    let error = scan.next_page().expect_err("no paper");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::Condition(Some(Condition::FeederEmpty))),
        "{}",
        served_empty.said()
    );
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::FEEDER_EMPTY, advice::CONDITION_FEEDER_EMPTY)
    );
    let busy = tls_scanner(
        Device::lide_400().with_state("Processing"),
        Faults::default(),
    );
    let served_busy = served(&[&busy]);
    confirmed(&served_busy, &busy);
    let mut scan = begun(
        &served_busy,
        &choices(ScanType::Single, DocumentType::Photo),
    );
    let error = scan.next_page().expect_err("busy");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::Condition(Some(Condition::Busy)))
    );
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::UNABLE_TO_START, advice::CONDITION_BUSY)
    );
    // A mode the scanner lacks, asked all the same.
    let request = Request {
        scanner: id(),
        input: Input::Platen,
        duplex: None,
        mode: Some(Mode::Rgb48),
        resolution: None,
        region: None,
    };
    let mut scan = served_busy
        .client()
        .scan(&request)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let error = scan.next_page().expect_err("unsupported");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::Unsupported {
            setting: "mode".to_owned()
        })
    );
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::UNABLE_TO_START, advice::UNSUPPORTED_SETTINGS)
    );
}

/// A service of the test's own on a socket of its own, which answers one
/// connection as the test says.
struct Fake {
    socket: PathBuf,
    _directory: atomos_syscall_process::temporary::TemporaryDirectory,
}

/// The connection the fake service answers.
struct Peer {
    read: UnixStream,
    connection: Connection,
}

impl Peer {
    /// The call the client sent.
    fn call(&mut self) -> Call {
        let mut bytes = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            let read = self
                .read
                .read(&mut byte)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(read, 1, "the client went before its call");
            if byte[0] == 0 {
                break;
            }
            bytes.push(byte[0]);
        }
        match atomos_varlink::message::read(&bytes) {
            Ok(Message::Call(call)) => call,
            Ok(Message::Reply(reply)) => panic!("a reply where a call is awaited: {reply:?}"),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }

    /// `reply` sent with `descriptors`.
    fn send(&mut self, reply: &Reply, descriptors: Vec<OwnedFd>) {
        self.connection.send(&reply.json(), descriptors);
        assert_eq!(self.connection.flush().ok(), Some(true), "sent whole");
    }

    /// A reply of `parameters` that more follow, with `descriptors`.
    fn more(&mut self, parameters: &Value, descriptors: Vec<OwnedFd>) {
        let mut reply = Reply::new(parameters.as_object().expect("an object").clone());
        reply.continues = true;
        self.send(&reply, descriptors);
    }

    /// Waits until the client is gone.
    fn gone(&mut self) {
        let mut rest = Vec::new();
        let _ = self.read.read_to_end(&mut rest);
    }
}

/// A fake service that answers the next connection by `answer`, on a
/// thread of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn fake(answer: impl FnOnce(&mut Peer) + Send + 'static) -> Fake {
    // The client is handed the socket's path, as the app is handed
    // /run/atomos-scand's, and connects to it by that path: a shallow
    // directory, whose path leaves room for the socket's name in an address
    // wherever the checkout lies (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("document-scanner")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let socket = directory.path().join("de.ts13.atomos.Scanner");
    let listener = UnixListener::bind(&socket)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let read = stream.try_clone().expect("a copy of the connection");
        let mut peer = Peer {
            read,
            connection: Connection::new(stream, 1 << 20, Descriptors::Refused),
        };
        answer(&mut peer);
    });
    Fake {
        socket,
        _directory: directory,
    }
}

/// A scan of the platen asked of `fake`.
fn scan_of(fake: &Fake) -> Scan {
    Service::at(&fake.socket)
        .scan(&Request {
            scanner: id(),
            input: Input::Platen,
            duplex: None,
            mode: None,
            resolution: None,
            region: None,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A pipe holding `bytes`, its writing end closed: what the scan's next
/// page reads.
fn pipe_of(bytes: &[u8]) -> OwnedFd {
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(bytes).expect("written");
    OwnedFd::from(reader)
}

/// The scan of `fake`'s first page.
fn first_page(answer: impl FnOnce(&mut Peer) + Send + 'static) -> Result<Option<Scanned>, Error> {
    let fake = fake(move |peer| {
        let call = peer.call();
        assert_eq!(call.method, "de.ts13.atomos.Scanner.Scan");
        assert!(call.more);
        answer(peer);
        peer.gone();
    });
    scan_of(&fake).next_page()
}

#[test]
fn replies_of_a_scan_out_of_their_order_are_refused() {
    let out_of_order: [fn(&mut Peer); 4] = [
        // A page ended that never began.
        |peer| {
            peer.more(
                &json!({ "page": 1, "format": "image/png", "bytes": 0 }),
                Vec::new(),
            );
        },
        // A page whose descriptor is not beside its reply.
        |peer| peer.more(&json!({ "page": 1, "descriptor": 1 }), vec![pipe_of(b"")]),
        // A page begun twice.
        |peer| {
            peer.more(&json!({ "page": 1, "descriptor": 0 }), vec![pipe_of(b"ab")]);
            peer.more(&json!({ "page": 1, "descriptor": 0 }), vec![pipe_of(b"ab")]);
        },
        // Another page ended than the one begun.
        |peer| {
            peer.more(&json!({ "page": 1, "descriptor": 0 }), vec![pipe_of(b"ab")]);
            peer.more(
                &json!({ "page": 2, "format": "image/png", "bytes": 2 }),
                Vec::new(),
            );
        },
    ];
    for answer in out_of_order {
        let error = first_page(answer).expect_err("out of order");
        assert!(
            matches!(error, Error::OutOfOrder),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            advised(&error.advice().expect("advice")),
            (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED)
        );
    }
}

#[test]
fn a_page_longer_or_shorter_than_the_service_says_is_refused() {
    let error = first_page(|peer| {
        peer.more(
            &json!({ "page": 1, "descriptor": 0 }),
            vec![pipe_of(b"abcd")],
        );
        peer.more(
            &json!({ "page": 1, "format": "image/png", "bytes": 10 }),
            Vec::new(),
        );
    })
    .expect_err("short");
    assert!(
        matches!(error, Error::Truncated { read: 4, said: 10 }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "a page ended after 4 of 10 bytes");
    let error = first_page(|peer| {
        peer.more(
            &json!({ "page": 1, "descriptor": 0 }),
            vec![pipe_of(b"abcd")],
        );
        peer.more(
            &json!({ "page": 1, "format": "image/png", "bytes": 2 }),
            Vec::new(),
        );
    })
    .expect_err("long");
    assert!(
        matches!(error, Error::TooLong { limit: 2 }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "a page was longer than 2 bytes");
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::FAILED_TO_SCAN, advice::PAGE_LOST)
    );
}

#[test]
fn a_page_beyond_the_largest_the_app_takes_is_refused_at_the_bound() {
    // A descriptor that never ends: read to the bound and a byte, no more.
    let error = first_page(|peer| {
        let endless = std::fs::File::open("/dev/zero").expect("/dev/zero");
        peer.more(
            &json!({ "page": 1, "descriptor": 0 }),
            vec![OwnedFd::from(endless)],
        );
    })
    .expect_err("too long");
    assert!(
        matches!(error, Error::TooLong { limit } if limit == MAXIMUM_PAGE_BYTES),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_descriptor_that_cannot_be_read_loses_the_page() {
    let error = first_page(|peer| {
        let directory = std::fs::File::open("/").expect("a directory");
        peer.more(
            &json!({ "page": 1, "descriptor": 0 }),
            vec![OwnedFd::from(directory)],
        );
    })
    .expect_err("unreadable");
    assert!(
        matches!(error, Error::Page(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "a page could not be read from the scan service"
    );
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::FAILED_TO_SCAN, advice::PAGE_LOST)
    );
}

#[test]
fn a_reply_that_breaks_the_interface_or_refuses_is_said_so() {
    let error = first_page(|peer| peer.more(&json!({}), Vec::new())).expect_err("malformed");
    assert!(
        matches!(
            error,
            Error::Answer(reply::Error::Malformed { field: "page" })
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(refused_as(&error), None);
    assert_eq!(error.to_string(), "the scan service's answer was not taken");
    let error = first_page(|peer| {
        peer.send(
            &Reply::failed(
                "de.ts13.atomos.Scanner.ReaderStalled",
                atomos_json::Map::new(),
            ),
            Vec::new(),
        );
    })
    .expect_err("refused");
    assert_eq!(refused_as(&error), Some(Refusal::ReaderStalled));
}

#[test]
fn a_connection_the_service_ends_is_a_conversation_that_failed() {
    let ended = fake(|peer| {
        let call = peer.call();
        assert_eq!(call.method, "de.ts13.atomos.Scanner.ListScanners");
    });
    let error = Service::at(&ended.socket).scanners().expect_err("ended");
    assert!(
        matches!(error, Error::Connection(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "the scan service could not be spoken to");
    assert_eq!(
        advised(&error.advice().expect("advice")),
        (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED)
    );
    // In the middle of a scan, unasked.
    let ended = fake(|peer| {
        let _ = peer.call();
    });
    let error = scan_of(&ended).next_page().expect_err("ended");
    assert!(
        matches!(error, Error::Connection(_)),
        "{}",
        atomos_error::said(&error)
    );
    let socket = Error::Socket(std::io::ErrorKind::NotFound.into());
    assert_eq!(
        socket.to_string(),
        "the scan service's socket could not be connected to"
    );
    assert_eq!(
        Error::OutOfOrder.to_string(),
        "the scan service's replies came out of order"
    );
}

#[test]
fn a_scan_stopped_while_its_reply_is_awaited_ends_cancelled() {
    let fake = fake(|peer| {
        let _ = peer.call();
        peer.gone();
    });
    let mut scan = scan_of(&fake);
    scan.stopper()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .stop();
    let error = scan.next_page().expect_err("stopped");
    assert_eq!(refused_as(&error), Some(Refusal::Cancelled));
}

#[test]
fn a_scan_stopped_while_its_page_is_read_ends_cancelled() {
    let (reading, read) = mpsc::channel();
    let fake = fake(move |peer| {
        let _ = peer.call();
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        peer.more(
            &json!({ "page": 1, "descriptor": 0 }),
            vec![OwnedFd::from(reader)],
        );
        // More than a pipe holds: once it is written, the app reads.
        writer.write_all(&vec![1_u8; 1 << 20]).expect("written");
        let _ = reading.send(());
        // The page ends only once the app is gone, as the service ends it.
        peer.gone();
        drop(writer);
    });
    let mut scan = scan_of(&fake);
    let stopper = scan
        .stopper()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (sent, scanned) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(scan.next_page());
    });
    read.recv_timeout(Timeout::Answer.duration())
        .expect("the page is being read");
    stopper.stop();
    let ended = scanned
        .recv_timeout(Timeout::Answer.duration())
        .expect("the scan ended");
    let error = ended.expect_err("stopped");
    assert_eq!(
        refused_as(&error),
        Some(Refusal::Cancelled),
        "{}",
        atomos_error::said(&error)
    );
}
