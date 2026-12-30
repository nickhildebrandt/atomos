// SPDX-License-Identifier: Apache-2.0

//! The client against the eSCL simulator (`atomos_escl_simulator`), over
//! HTTP and over TLS: documents read, jobs started, pages streamed and
//! cancelled -- and each fault real devices show met as SC-22 says, each
//! quirk's scenario failing without it and passing with it (SC-23).

use std::cell::RefCell;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_escl::Malformed;
use atomos_escl::capabilities::{Input, Mode};
use atomos_escl::client::{Error, Job, Page, Patience, Scanner};
use atomos_escl::condition::Condition;
use atomos_escl::quirks::{self, Quirks};
use atomos_escl::settings::{Region, Settings};
use atomos_escl::status::State;
use atomos_escl_simulator::{self as simulator, Device, Faults};
use atomos_http_agent::policy::{self, Policy};
use atomos_http_agent::{Came, Failure, Given, Late, Step, Unread};
use atomos_https::Client;
use atomos_testkit::http::{self, Answer, Asked, Cut, Origin};
use atomos_testkit::timeout::Timeout;

/// The scan service's policy, over plain HTTP to the simulator.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's simulated scanner on the loopback, asked over plain HTTP (CONTRIBUTING.md §5d rule 38)"
)]
const PLAIN: Policy = policy::SCANNER.plain("a test's simulated scanner on the loopback");

/// A client of the scan service's policy, over plain HTTP.
fn plain() -> Client {
    Client::new(PLAIN, Checked::Not(Unchecked::TestAuthority))
}

/// A client trusting `simulated`'s certificate alone, of the scan
/// service's policy.
fn trusting(simulated: &simulator::Scanner) -> Client {
    Client::trusting_only(
        policy::SCANNER,
        simulated.certificate(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A client of `simulated`, with `quirks`.
fn client(simulated: &simulator::Scanner, quirks: Quirks) -> Scanner {
    Scanner::new(plain(), &simulated.base()).with_quirks(quirks)
}

/// A patience that waits for nothing, keeps each pause it was asked to
/// wait, and cancels once it was asked more than `until` times.
struct Counted {
    until: usize,
    pauses: RefCell<Vec<u128>>,
}

impl Counted {
    fn until(until: usize) -> Self {
        Self {
            until,
            pauses: RefCell::new(Vec::new()),
        }
    }

    fn waited(&self) -> usize {
        self.pauses.borrow().len()
    }
}

impl Patience for Counted {
    fn wait(&self, pause: std::time::Duration) -> bool {
        self.pauses.borrow_mut().push(pause.as_millis());
        self.pauses.borrow().len() <= self.until
    }
}

/// A patience that never cancels.
fn endless() -> Counted {
    Counted::until(usize::MAX)
}

/// A patience that waits each pause out, as the scan service's does, keeps
/// it, and never cancels.
#[derive(Default)]
struct Sleeping {
    pauses: RefCell<Vec<Duration>>,
}

impl Patience for Sleeping {
    fn wait(&self, pause: Duration) -> bool {
        #[expect(
            clippy::disallowed_methods,
            reason = "a product's backoff, really waited: the client's patience, the pauses it asks for recorded by the case"
        )]
        std::thread::sleep(pause);
        self.pauses.borrow_mut().push(pause);
        true
    }
}

/// A sink that keeps what it is given, and how much each write was.
#[derive(Default)]
struct Kept {
    bytes: Vec<u8>,
    writes: Vec<usize>,
}

impl Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.writes.push(bytes.len());
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A sink whose disk is full.
struct Full;
impl Write for Full {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the disk is full"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A sink that says when the page began to arrive.
struct Begun(mpsc::Sender<Vec<u8>>);
impl Write for Begun {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The settings of a colour scan of the platen, as JPEG.
fn settings(input: Input) -> Settings {
    Settings {
        version: "2.63".to_owned(),
        input,
        duplex: false,
        mode: Mode::Rgb24,
        format: "image/jpeg".to_owned(),
        resolution: 300,
        region: Region {
            x: 0,
            y: 0,
            width: 2550,
            height: 3508,
        },
        compression: Some(0),
    }
}

fn said<T>(result: Result<T, Error>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `simulated` with `faults`, a job started on it, and the client that
/// started it.
fn started(device: Device, faults: Faults, quirks: Quirks) -> (simulator::Scanner, Scanner, Job) {
    let simulated = simulator::Scanner::start(device, faults).expect("a scanner");
    let scanner = client(&simulated, quirks);
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    (simulated, scanner, job)
}

#[test]
fn the_client_is_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Scanner>();
    shared::<Job>();
    shared::<Error>();
}

#[test]
fn a_scanners_documents_are_read_over_http() {
    let simulated =
        simulator::Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
    let scanner = client(&simulated, Quirks::default());
    let capabilities = said(scanner.capabilities(&endless()));
    assert_eq!(capabilities.make_and_model, "Canon LiDE 400");
    assert_eq!(quirks::of(&capabilities.make_and_model), Quirks::default());
    let status = said(scanner.status(&endless()));
    assert_eq!((status.state, status.feeder), (State::Idle, None));
    assert_eq!(
        simulated.requests(),
        ["GET /eSCL/ScannerCapabilities", "GET /eSCL/ScannerStatus"]
    );
    // A base written with its slash is the same base.
    let slashed = Scanner::new(plain(), &format!("{}/", simulated.base()));
    assert_eq!(said(slashed.status(&endless())).state, State::Idle);
}

#[test]
fn a_pinned_scanner_is_read_over_tls_and_an_impostor_is_not() {
    let mut simulated =
        simulator::Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost")
            .expect("a scanner");
    let pinned = simulated.certificate().to_owned();
    let pinning = || {
        Client::trusting_only(
            policy::SCANNER,
            &pinned,
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let scanner = Scanner::new(pinning(), &simulated.base());
    assert!(simulated.base().starts_with("https://localhost:"));
    assert_eq!(said(scanner.capabilities(&endless())).version, "2.63");
    simulated.presenting_another().expect("another certificate");
    let fooled = Scanner::new(pinning(), &simulated.base());
    let error = fooled.capabilities(&endless()).expect_err("an impostor");
    assert!(
        matches!(error, Error::Unreachable(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(simulated.requests(), ["GET /eSCL/ScannerCapabilities"]);
}

#[test]
fn a_document_that_cannot_be_used_is_refused_and_said() {
    // Boundary (`atomos_testkit::bound`): a document of 1 MiB itself is
    // read whole -- and is no capabilities -- and one a byte longer is
    // refused for its length.
    atomos_testkit::bound::holds(
        1024 * 1024,
        |length| {
            let blank = vec![b' '; usize::try_from(length).expect("a length")];
            let simulated = simulator::Scanner::start(
                Device::lide_400().with_capabilities(&blank),
                Faults::default(),
            )
            .expect("a scanner");
            match client(&simulated, Quirks::default()).capabilities(&endless()) {
                Err(Error::Malformed(_)) => Ok(()),
                read => read.map(|_| ()),
            }
        },
        |error| {
            matches!(
                error,
                Error::Unread(Unread::Oversized {
                    most: 1_048_576,
                    ..
                })
            )
        },
    );
    let simulated =
        simulator::Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
    let elsewhere = Scanner::new(plain(), &format!("{}/elsewhere", simulated.base()));
    assert!(matches!(
        elsewhere.status(&endless()),
        Err(Error::Answered { status: 404 })
    ));
    let other = simulator::Scanner::start(
        Device::lide_400().with_capabilities(b"<other/>"),
        Faults::default(),
    )
    .expect("a scanner");
    let error = client(&other, Quirks::default())
        .capabilities(&endless())
        .expect_err("no capabilities");
    assert!(
        matches!(
            error,
            Error::Malformed(Malformed::Unexpected {
                expected: "scan:ScannerCapabilities"
            })
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "the scanner's answer could not be read: the document is no scan:ScannerCapabilities"
    );
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let unreachable = Scanner::new(plain(), &format!("http://{refusing}/eSCL"));
    assert!(matches!(
        unreachable.capabilities(&endless()),
        Err(Error::Unreachable(_))
    ));
    assert!(matches!(
        unreachable.start(&settings(Input::Platen), &endless()),
        Err(Error::Unreachable(_))
    ));
}

#[test]
fn a_document_not_ready_is_asked_for_again_ten_times() {
    for (unavailable, read) in [(10, true), (11, false)] {
        let simulated = simulator::Scanner::start(
            Device::lide_400(),
            Faults {
                unavailable_before_document: unavailable,
                ..Faults::default()
            },
        )
        .expect("a scanner");
        let patience = endless();
        let result = client(&simulated, Quirks::default()).capabilities(&patience);
        if read {
            assert_eq!(said(result).make_and_model, "Canon LiDE 400");
        } else {
            assert!(matches!(result, Err(Error::Answered { status: 503 })));
        }
        assert_eq!(*patience.pauses.borrow(), vec![1000; 10], "a second each");
        assert_eq!(simulated.requests().len(), 11);
    }
    let simulated = simulator::Scanner::start(
        Device::lide_400(),
        Faults {
            unavailable_before_document: 1,
            ..Faults::default()
        },
    )
    .expect("a scanner");
    assert!(matches!(
        client(&simulated, Quirks::default()).status(&Counted::until(0)),
        Err(Error::Cancelled)
    ));
}

#[test]
fn a_scanner_that_never_says_a_word_is_left_at_the_bound() {
    // The bound is the test's subject: a fifth of a second in place of
    // thirty, so that the test does not wait them out.
    let bound = Duration::from_millis(200);
    for tls in [false, true] {
        let silent = Faults {
            silent: true,
            ..Faults::default()
        };
        let simulated = if tls {
            simulator::Scanner::start_tls(Device::lide_400(), silent, "localhost")
                .expect("a scanner")
        } else {
            simulator::Scanner::start(Device::lide_400(), silent).expect("a scanner")
        };
        let client = if tls { trusting(&simulated) } else { plain() };
        let scanner = Scanner::new(client, &simulated.base()).with_bounds(bound, bound);
        let started = Instant::now();
        let error = scanner.status(&endless()).expect_err("silence");
        assert!(
            matches!(error, Error::Unreachable(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < bound * 10,
            "ended by the bound, TLS: {tls}"
        );
        // A job started is held to the same bounds as a document.
        let started = Instant::now();
        let error = scanner
            .start(&settings(Input::Platen), &endless())
            .expect_err("silence");
        assert!(
            matches!(error, Error::Unreachable(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            started.elapsed() < bound * 10,
            "a job's start ended by the bound, TLS: {tls}"
        );
        assert_eq!(simulated.requests(), [] as [String; 0]);
    }
}

#[test]
fn a_job_is_started_with_its_settings_and_found_at_its_location() {
    let simulated =
        simulator::Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
    let scanner = client(&simulated, Quirks::default());
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    assert_eq!(job.location(), format!("{}/ScanJobs/1", simulated.base()));
    assert_eq!(simulated.settings_posted(), [settings(Input::Platen).xml()]);
    // A job's address names another host: its path is kept, on the
    // scanner that was asked.
    let elsewhere = simulator::Scanner::start(
        Device::lide_400(),
        Faults {
            location: Some("http://192.0.2.1:9/eSCL/ScanJobs/1/".to_owned()),
            ..Faults::default()
        },
    )
    .expect("a scanner");
    let scanner = client(&elsewhere, Quirks::default());
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    assert_eq!(job.location(), format!("{}/ScanJobs/1", elsewhere.base()));
    assert!(said(scanner.next(&job, &mut Kept::default(), &endless())).is_some());
    // No address at all, or a job's collection refusing it.
    let nowhere = simulator::Scanner::start(
        Device::lide_400(),
        Faults {
            location: Some(String::new()),
            ..Faults::default()
        },
    )
    .expect("a scanner");
    assert!(matches!(
        client(&nowhere, Quirks::default()).start(&settings(Input::Platen), &endless()),
        Err(Error::Malformed(Malformed::Location))
    ));
    let refusing = Scanner::new(plain(), &format!("{}/ScannerStatus", simulated.base()));
    assert!(matches!(
        refusing.start(&settings(Input::Platen), &endless()),
        Err(Error::Answered { status: 404 })
    ));
}

#[test]
fn a_job_refused_as_unavailable_is_asked_again_ten_times() {
    for (unavailable, started) in [(10, true), (11, false)] {
        let simulated = simulator::Scanner::start(
            Device::lide_400(),
            Faults {
                unavailable_before_job: unavailable,
                ..Faults::default()
            },
        )
        .expect("a scanner");
        let patience = endless();
        let result =
            client(&simulated, Quirks::default()).start(&settings(Input::Platen), &patience);
        assert_eq!(result.is_ok(), started, "{unavailable}");
        if !started {
            assert!(matches!(result, Err(Error::Condition(Condition::Busy))));
        }
        assert_eq!(*patience.pauses.borrow(), vec![1000; 10], "a second each");
        assert_eq!(simulated.settings_posted().len(), 11);
    }
}

#[test]
fn a_busy_scanner_is_said_as_the_condition_its_status_shows() {
    let busy = Faults {
        busy: true,
        ..Faults::default()
    };
    let simulated = simulator::Scanner::start(Device::lide_400(), busy.clone()).expect("a scanner");
    let error = client(&simulated, Quirks::default())
        .start(&settings(Input::Platen), &endless())
        .expect_err("busy");
    assert!(matches!(error, Error::Condition(Condition::Busy)));
    assert_eq!(
        atomos_error::said(&error),
        "the scanner is busy with another scan; wait until it is done, then scan again"
    );
    assert_eq!(
        simulated.requests().last().map(String::as_str),
        Some("GET /eSCL/ScannerStatus"),
        "the status read after the last refusal"
    );
    let empty = simulator::Scanner::start(Device::lide_400().with_feeder("ScannerAdfEmpty"), busy)
        .expect("a scanner");
    assert!(matches!(
        client(&empty, Quirks::default()).start(&settings(Input::Feeder), &endless()),
        Err(Error::Condition(Condition::FeederEmpty))
    ));
}

#[test]
fn a_cancel_while_a_request_waits_to_be_made_again_ends_it() {
    let simulated = simulator::Scanner::start(
        Device::lide_400(),
        Faults {
            unavailable_before_job: 1,
            unavailable_before_page: 1,
            ..Faults::default()
        },
    )
    .expect("a scanner");
    let scanner = client(&simulated, Quirks::default());
    let cancelling = Counted::until(0);
    assert!(matches!(
        scanner.start(&settings(Input::Platen), &cancelling),
        Err(Error::Cancelled)
    ));
    assert_eq!(
        (cancelling.waited(), simulated.settings_posted().len()),
        (1, 1)
    );
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    let cancelling = Counted::until(0);
    let mut sink = Kept::default();
    assert!(matches!(
        scanner.next(&job, &mut sink, &cancelling),
        Err(Error::Cancelled)
    ));
    assert_eq!(sink.bytes, b"");
}

#[test]
fn a_page_is_streamed_into_its_sink_never_more_than_64_kib_a_write() {
    let page: Vec<u8> = (0..300 * 1024_u32)
        .map(|index| (index % 251) as u8)
        .collect();
    for device in [Device::lide_400(), Device::lide_400().chunked()] {
        let (simulated, scanner, job) = started(
            device.with_pages(2, &page, "Image/JPEG; charset=binary"),
            Faults::default(),
            Quirks::default(),
        );
        for _ in 0..2 {
            let mut sink = Kept::default();
            let read = said(scanner.next(&job, &mut sink, &endless()));
            assert_eq!(
                read,
                Some(Page {
                    format: "image/jpeg".to_owned(),
                    bytes: page.len() as u64
                })
            );
            assert!(sink.bytes == page, "the page whole");
            assert!(sink.writes.len() >= 5, "{:?}", sink.writes);
            assert!(
                sink.writes.iter().all(|write| *write <= 64 * 1024),
                "{:?}",
                sink.writes
            );
        }
        assert_eq!(
            said(scanner.next(&job, &mut Kept::default(), &endless())),
            None
        );
        assert_eq!(simulated.requests().len(), 4);
    }
    let (_simulated, scanner, job) = started(
        Device::lide_400().with_pages(1, b"raw", ""),
        Faults::default(),
        Quirks::default(),
    );
    let read = said(scanner.next(&job, &mut Kept::default(), &endless())).expect("a page");
    assert_eq!(read.format, "application/octet-stream");
    for (said_type, format) in [
        ("Image/JPEG ; quality=\"a;b\"", "image/jpeg"),
        ("image/jpeg x", "application/octet-stream"),
        ("image/jpeg, image/png", "application/octet-stream"),
    ] {
        let (_simulated, scanner, job) = started(
            Device::lide_400().with_pages(1, b"raw", said_type),
            Faults::default(),
            Quirks::default(),
        );
        let read = said(scanner.next(&job, &mut Kept::default(), &endless())).expect("a page");
        assert_eq!(read.format, format, "{said_type}");
    }
}

#[test]
fn a_page_not_ready_is_asked_for_again_thirty_times() {
    for (unavailable, delivered) in [(30, true), (31, false)] {
        let (simulated, scanner, job) = started(
            Device::lide_400(),
            Faults {
                unavailable_before_page: unavailable,
                ..Faults::default()
            },
            Quirks::default(),
        );
        let patience = endless();
        let mut sink = Kept::default();
        let result = scanner.next(&job, &mut sink, &patience);
        if delivered {
            assert!(said(result).is_some());
        } else {
            assert!(matches!(result, Err(Error::Condition(Condition::Busy))));
        }
        assert_eq!(patience.waited(), 30, "{unavailable}");
        let asked = simulated
            .requests()
            .iter()
            .filter(|request| request.ends_with("/NextDocument"))
            .count();
        assert_eq!(asked, 31);
    }
}

#[test]
fn a_missing_first_page_is_asked_for_again_where_the_quirk_says_so() {
    let missing = Faults {
        missing_first_page: 2,
        ..Faults::default()
    };
    // Without the quirk the job has no page: the scenario fails.
    let (_simulated, scanner, job) =
        started(Device::lide_400(), missing.clone(), Quirks::default());
    assert_eq!(
        said(scanner.next(&job, &mut Kept::default(), &endless())),
        None
    );
    // With it, the page comes, and a missing page after it ends the job.
    let quirks = quirks::of("B205");
    assert!(quirks.retry_on_missing_first_page);
    let (simulated, scanner, job) = started(Device::lide_400(), missing, quirks);
    let patience = endless();
    assert!(said(scanner.next(&job, &mut Kept::default(), &patience)).is_some());
    assert_eq!(patience.waited(), 2);
    assert_eq!(
        said(scanner.next(&job, &mut Kept::default(), &patience)),
        None
    );
    assert_eq!(patience.waited(), 2, "no retry after the first page");
    assert_eq!(simulated.requests().len(), 5);
}

#[test]
fn a_job_left_pending_until_the_status_is_read_is_loaded_where_the_quirk_says_so() {
    let pending = Faults {
        pending_until_status: true,
        ..Faults::default()
    };
    // Without the quirk the page never comes: the scenario fails.
    let (_simulated, scanner, job) =
        started(Device::lide_400(), pending.clone(), Quirks::default());
    assert!(matches!(
        scanner.next(&job, &mut Kept::default(), &endless()),
        Err(Error::Condition(Condition::Busy))
    ));
    // With it, the status is read before each page, which comes.
    let quirks = quirks::of("RICOH IM C3000");
    assert!(quirks.status_before_load);
    let (simulated, scanner, job) = started(Device::lide_400(), pending, quirks);
    let patience = endless();
    assert!(said(scanner.next(&job, &mut Kept::default(), &patience)).is_some());
    assert_eq!(patience.waited(), 0);
    assert_eq!(
        simulated.requests()[1..],
        [
            "GET /eSCL/ScannerStatus",
            "GET /eSCL/ScanJobs/1/NextDocument"
        ]
    );
}

#[test]
fn every_request_after_the_capabilities_names_localhost_where_the_quirk_says_so() {
    let demanding = || {
        simulator::Scanner::start(
            Device::lide_400(),
            Faults {
                demanded_host: Some("localhost".to_owned()),
                ..Faults::default()
            },
        )
        .expect("a scanner")
    };
    // Without the quirk the job names the scanner's address, and is refused
    // every time: the scenario fails.
    let simulated = demanding();
    let error = client(&simulated, Quirks::default())
        .start(&settings(Input::Platen), &endless())
        .expect_err("refused");
    assert!(
        matches!(error, Error::Condition(Condition::Busy)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(simulated.settings_posted().len(), 11);
    // With it, the capabilities' request names the scanner's address, and
    // every request after it localhost -- the status, the job, its page and
    // its cancel -- each of which the device refuses otherwise.
    let quirks = quirks::of("HP Color LaserJet FlowMFP M578");
    assert!(quirks.localhost_as_host);
    let simulated = demanding();
    let scanner = client(&simulated, quirks);
    said(scanner.capabilities(&endless()));
    said(scanner.status(&endless()));
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    assert!(said(scanner.next(&job, &mut Kept::default(), &endless())).is_some());
    said(scanner.cancel(&job));
    let address = simulated
        .base()
        .trim_start_matches("http://")
        .trim_end_matches("/eSCL")
        .to_owned();
    assert_eq!(
        simulated.hosts(),
        [
            address.as_str(),
            "localhost",
            "localhost",
            "localhost",
            "localhost"
        ]
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's simulated scanner, every host it names connected to the simulator's port (CONTRIBUTING.md §5d rule 38)"
)]
fn every_request_after_the_capabilities_names_the_port_where_the_quirk_says_so() {
    // Reached at an address that names no port -- port 80, the scheme's,
    // which the client leaves out of `Host` -- while the simulator listens
    // on its own; a device that demands the port written.
    let demanding = || {
        simulator::Scanner::start(
            Device::lide_400(),
            Faults {
                demanded_host: Some("localhost:80".to_owned()),
                ..Faults::default()
            },
        )
        .expect("a scanner")
    };
    let reached = |simulated: &simulator::Scanner, quirks: Quirks| {
        let base = simulated.base();
        let port: u16 = base
            .strip_prefix("http://localhost:")
            .and_then(|rest| rest.split_once('/'))
            .and_then(|(port, _)| port.parse().ok())
            .expect("the simulator's port");
        let client = Client::connecting_to(
            PLAIN,
            SocketAddr::from(([127, 0, 0, 1], port)),
            Checked::Not(Unchecked::TestAuthority),
        );
        Scanner::new(client, "http://localhost/eSCL").with_quirks(quirks)
    };
    // Without the quirk the job names no port, and is refused every time:
    // the scenario fails.
    let simulated = demanding();
    let error = reached(&simulated, Quirks::default())
        .start(&settings(Input::Platen), &endless())
        .expect_err("refused");
    assert!(
        matches!(error, Error::Condition(Condition::Busy)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(simulated.settings_posted().len(), 11);
    assert_eq!(simulated.hosts()[0], "localhost");
    // With it, every request after the capabilities names the port.
    let quirks = quirks::of("EPSON ET-3750 Series");
    assert!(quirks.port_in_host);
    let simulated = demanding();
    let scanner = reached(&simulated, quirks);
    said(scanner.capabilities(&endless()));
    said(scanner.status(&endless()));
    let job = said(scanner.start(&settings(Input::Platen), &endless()));
    assert_eq!(job.location(), "http://localhost/eSCL/ScanJobs/1");
    assert!(said(scanner.next(&job, &mut Kept::default(), &endless())).is_some());
    said(scanner.cancel(&job));
    assert_eq!(
        simulated.hosts(),
        [
            "localhost",
            "localhost:80",
            "localhost:80",
            "localhost:80",
            "localhost:80"
        ]
    );
}

#[test]
fn pages_from_a_feeder_are_asked_for_a_second_after_the_last_arrived_where_the_quirk_says_so() {
    // The device's feeder says it is empty when asked within 800 ms after
    // a page was sent, however long the page took to scan; the quirk's
    // pause is a second. Each page takes half a second to scan, so that a
    // second counted from the page's request, not its arrival, would ask
    // too soon.
    let second = Duration::from_secs(1);
    let settling = |pages: usize| {
        simulator::Scanner::start(
            Device::lide_400()
                .with_feeder("ScannerAdfLoaded")
                .with_pages(pages, b"page", "image/jpeg")
                .scanning(Duration::from_millis(500)),
            Faults {
                settling_after_page: Some(Duration::from_millis(800)),
                ..Faults::default()
            },
        )
        .expect("a scanner")
    };
    // Without the quirk the second page is asked for at once, and the
    // feeder is said empty: the job ends a page short, the scenario fails.
    let simulated = settling(2);
    let scanner = client(&simulated, Quirks::default());
    let job = said(scanner.start(&settings(Input::Feeder), &endless()));
    let patience = Sleeping::default();
    assert!(said(scanner.next(&job, &mut Kept::default(), &patience)).is_some());
    assert_eq!(
        said(scanner.next(&job, &mut Kept::default(), &patience)),
        None
    );
    assert!(patience.pauses.borrow().is_empty());
    // With it, each page after the first is asked for once a second has
    // gone since the one before arrived, and every page comes: what is left
    // of the second is waited -- all of it at once, less of it after the
    // test held the next request back half a second, none after a second.
    let quirks = quirks::of("Brother MFC-L2710DW series");
    assert!(quirks.pause_between_feeder_pages);
    let simulated = settling(4);
    let scanner = client(&simulated, quirks);
    let job = said(scanner.start(&settings(Input::Feeder), &endless()));
    let patience = Sleeping::default();
    for held_back in [None, None, Some(second / 2), Some(second)] {
        if let Some(held_back) = held_back {
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's subject: a page held back half a second and a second, the feeder's lateness the client waits out"
            )]
            std::thread::sleep(held_back);
        }
        assert!(said(scanner.next(&job, &mut Kept::default(), &patience)).is_some());
    }
    assert_eq!(
        said(scanner.next(&job, &mut Kept::default(), &patience)),
        None
    );
    let pauses = patience.pauses.borrow();
    assert_eq!(pauses.len(), 3, "{pauses:?}");
    assert!(pauses[0] <= second, "{pauses:?}");
    assert!(pauses[1] <= second / 2, "{pauses:?}");
    assert!(pauses[2] <= second, "{pauses:?}");
    // A cancel in the pause ends the job's next request before it is made.
    let simulated = settling(2);
    let scanner = client(&simulated, quirks);
    let job = said(scanner.start(&settings(Input::Feeder), &endless()));
    assert!(said(scanner.next(&job, &mut Kept::default(), &endless())).is_some());
    let cancelling = Counted::until(0);
    assert!(matches!(
        scanner.next(&job, &mut Kept::default(), &cancelling),
        Err(Error::Cancelled)
    ));
    assert_eq!(cancelling.waited(), 1);
    assert_eq!(simulated.requests().len(), 2);
    // From the glass no pause is made.
    let (_simulated, scanner, job) = started(
        Device::lide_400().with_pages(2, b"page", "image/jpeg"),
        Faults::default(),
        quirks,
    );
    let patience = endless();
    for _ in 0..2 {
        assert!(said(scanner.next(&job, &mut Kept::default(), &patience)).is_some());
    }
    assert_eq!(patience.waited(), 0);
}

#[test]
fn a_page_cut_off_is_said_truncated() {
    // Over HTTP, and over TLS, whose connection the scanner ends without
    // TLS's closure (decision 0261, amended 2026-12-23).
    for (device, tls) in [
        (Device::lide_400(), false),
        (Device::lide_400().chunked(), false),
        (Device::lide_400(), true),
        (Device::lide_400().chunked(), true),
    ] {
        let device = device.with_pages(1, &vec![9; 100_000], "image/jpeg");
        let faults = Faults {
            cut_page_after: Some(70_000),
            ..Faults::default()
        };
        let (_simulated, scanner, job) = if tls {
            let simulated =
                simulator::Scanner::start_tls(device, faults, "localhost").expect("a scanner");
            let scanner = Scanner::new(trusting(&simulated), &simulated.base());
            let job = said(scanner.start(&settings(Input::Platen), &endless()));
            (simulated, scanner, job)
        } else {
            started(device, faults, Quirks::default())
        };
        let mut sink = Kept::default();
        let error = scanner
            .next(&job, &mut sink, &endless())
            .expect_err("cut off");
        assert!(
            matches!(
                error,
                Error::Unread(Unread::CutShort { .. } | Unread::Broken(Failure::Malformed { .. }))
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert!(sink.bytes.len() < 100_000);
    }
}

/// A scanner of plain HTTP that takes every job at `/eSCL/ScanJobs/1`
/// and sends ten bytes of each page's hundred, its whole length said, and
/// then ends the page's connection as `cut` says.
fn failing_pages(cut: Cut) -> http::Server<impl Origin> {
    http::Server::start(
        move |asked: &Asked<'_>| {
            if asked.request().method() == "POST" {
                Answer::new(201).with("Location", "/eSCL/ScanJobs/1")
            } else {
                Answer::new(200)
                    .with("Content-Type", "image/jpeg")
                    .with_body(vec![9; 100])
                    .cut_after(10, cut)
            }
        },
        http::Settings::closing("a scanner that fails its pages"),
    )
}

/// Verifies: REQ-PRINT-19, M0.516. Technique: fault-injection. Oracle:
/// specification, the one bounded read's word on a body it did not read
/// (`atomos_http_agent::Unread`), which the client's error carries whole.
///
/// A page the scanner holds back past the page's bound is late, said with
/// that bound, the bytes that came written to the sink; one whose
/// connection the scanner drops by a reset is broken, the system's reset
/// beneath -- neither said as a scanner out of reach, nor as one gone.
#[test]
fn a_page_held_back_is_late_and_one_whose_connection_is_reset_is_broken() {
    let within = Duration::from_secs(2);
    let fetched = |cut, page| {
        let simulated = failing_pages(cut);
        let scanner = Scanner::new(plain(), &format!("http://{}/eSCL", simulated.address()))
            .with_bounds(Timeout::Answer.duration(), page);
        let job = said(scanner.start(&settings(Input::Platen), &endless()));
        let mut sink = Kept::default();
        let error = scanner
            .next(&job, &mut sink, &endless())
            .expect_err("unread");
        (error, sink.bytes.len())
    };
    let (late, written) = fetched(Cut::Still, within);
    assert!(
        matches!(
            &late,
            Error::Unread(Unread::Late(Late { step: Step::Body, given: Given::Step(given), .. }))
                if *given == within
        ),
        "{}",
        atomos_error::said(&late)
    );
    assert_eq!(written, 10);
    let told = atomos_error::said(&late);
    assert!(
        told.starts_with(
            "the scanner's answer could not be read whole within its bound: the answer of "
        ) && told.contains(" had not arrived whole within 2 s"),
        "{told}"
    );
    let (dropped, _) = fetched(Cut::Reset, Timeout::Answer.duration());
    let told = atomos_error::said(&dropped);
    let Error::Unread(Unread::Broken(failure)) = dropped else {
        panic!("not broken: {told}");
    };
    assert!(
        matches!(&failure, Failure::Connection { cause, .. }
            if cause.kind() == std::io::ErrorKind::ConnectionReset),
        "{told}"
    );
    assert!(!failure.device_gone());
    assert!(
        told.starts_with(
            "the scanner's answer could not be read whole within its bound: the connection to "
        ),
        "{told}"
    );
}

#[test]
fn a_page_the_scanner_failed_or_the_sink_refused_is_said() {
    let (_simulated, scanner, job) = started(
        Device::lide_400(),
        Faults {
            failing_page: Some(500),
            ..Faults::default()
        },
        Quirks::default(),
    );
    assert!(matches!(
        scanner.next(&job, &mut Kept::default(), &endless()),
        Err(Error::Answered { status: 500 })
    ));
    let (_simulated, scanner, job) =
        started(Device::lide_400(), Faults::default(), Quirks::default());
    let error = scanner.next(&job, &mut Full, &endless()).expect_err("full");
    assert!(matches!(error, Error::Sink(_)));
    assert_eq!(
        atomos_error::said(&error),
        "the page could not be written: the disk is full"
    );
}

#[test]
fn a_job_is_cancelled_once_and_gone_after() {
    let (simulated, scanner, job) =
        started(Device::lide_400(), Faults::default(), Quirks::default());
    said(scanner.cancel(&job));
    assert_eq!(simulated.deleted(), 1);
    assert_eq!(
        simulated.requests().last().map(String::as_str),
        Some("DELETE /eSCL/ScanJobs/1")
    );
    said(scanner.cancel(&job));
    assert_eq!(simulated.deleted(), 1, "gone already");
    assert_eq!(
        said(scanner.next(&job, &mut Kept::default(), &endless())),
        None
    );
    let (_simulated, scanner, job) = started(
        Device::lide_400(),
        Faults {
            location: Some("/eSCL/ScanJobs".to_owned()),
            ..Faults::default()
        },
        Quirks::default(),
    );
    assert!(matches!(
        scanner.cancel(&job),
        Err(Error::Answered { status: 405 })
    ));
    // A scanner that will not be told to stop says so.
    let (simulated, scanner, job) = started(
        Device::lide_400(),
        Faults {
            refuse_delete: true,
            ..Faults::default()
        },
        Quirks::default(),
    );
    assert!(matches!(
        scanner.cancel(&job),
        Err(Error::Answered { status: 500 })
    ));
    assert!(simulated.wait_deleted(1, Timeout::Answer.duration()));
}

#[test]
fn a_scanner_gone_after_its_job_started_is_unreachable() {
    let (simulated, scanner, job) =
        started(Device::lide_400(), Faults::default(), Quirks::default());
    // Its port is kept, so that no other test's server answers there.
    let _kept = simulated.gone().expect("its port kept");
    assert!(matches!(
        scanner.next(&job, &mut Kept::default(), &endless()),
        Err(Error::Unreachable(_))
    ));
    assert!(matches!(scanner.cancel(&job), Err(Error::Unreachable(_))));
}

#[test]
fn a_page_in_flight_is_ended_by_a_cancel_from_another_thread() {
    let (simulated, scanner, job) = started(
        Device::lide_400().with_pages(1, b"0123456789", "image/jpeg"),
        Faults {
            page_pause: Some(3),
            ..Faults::default()
        },
        Quirks::default(),
    );
    let (scanner, job) = (Arc::new(scanner), Arc::new(job));
    let (begun, beginning) = mpsc::channel();
    let scanning = std::thread::spawn({
        let (scanner, job) = (Arc::clone(&scanner), Arc::clone(&job));
        move || {
            let patience = Counted::until(usize::MAX);
            scanner.next(&job, &mut Begun(begun), &patience)
        }
    });
    let first = beginning
        .recv_timeout(Timeout::Answer.duration())
        .expect("the page's first bytes");
    assert_eq!(first, b"012");
    said(scanner.cancel(&job));
    match scanning.join().expect("the scan's thread") {
        Err(Error::Unread(Unread::CutShort { .. } | Unread::Broken(Failure::Malformed { .. }))) => {
        }
        Err(error) => panic!("{}", atomos_error::said(&error)),
        Ok(page) => panic!("a page whole: {page:?}"),
    }
    assert_eq!(simulated.deleted(), 1);
}

#[test]
fn every_error_says_what_went_wrong() {
    for (error, said) in [
        (
            Error::Answered { status: 503 },
            "the scanner answered with status 503",
        ),
        (
            Error::Condition(Condition::Down),
            "the scanner is out of service; switch it off and on again, then scan again",
        ),
        (Error::Cancelled, "the scan was cancelled"),
    ] {
        assert_eq!(error.to_string(), said);
    }
    let unreachable = Error::Unreachable(Failure::Unconnected {
        at: "192.0.2.1:443".to_owned(),
        cause: std::io::Error::other("refused"),
    });
    assert_eq!(
        atomos_error::said(&unreachable),
        "the scanner could not be reached: no connection to 192.0.2.1:443 could be made: refused"
    );
    let at = || "192.0.2.1:443".to_owned();
    let oversized = Error::Unread(Unread::Oversized {
        at: at(),
        most: 1_048_576,
    });
    assert_eq!(
        atomos_error::said(&oversized),
        "the scanner's answer could not be read whole within its bound: the answer of \
         192.0.2.1:443 is longer than the 1048576 bytes it may be"
    );
    let cut = Error::Unread(Unread::CutShort {
        at: at(),
        came: Came {
            bytes: 5,
            of: Some(100),
        },
    });
    assert_eq!(
        atomos_error::said(&cut),
        "the scanner's answer could not be read whole within its bound: the answer of \
         192.0.2.1:443 was cut short: 5 bytes of 100 came"
    );
    let late = Error::Unreachable(Failure::Late(Late {
        at: at(),
        step: Step::Answer,
        given: Given::Step(std::time::Duration::from_secs(30)),
        came: None,
    }));
    assert_eq!(
        atomos_error::said(&late),
        "the scanner could not be reached: 192.0.2.1:443 had not begun its answer within 30 s"
    );
}
