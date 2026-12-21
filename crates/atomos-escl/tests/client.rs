// SPDX-License-Identifier: Apache-2.0

//! The client against the eSCL simulator (`atomos_testkit::escl`), over
//! HTTP and over TLS: documents read, jobs started, pages streamed and
//! cancelled -- and each fault real devices show met as SC-22 says, each
//! quirk's scenario failing without it and passing with it (SC-23).

use std::cell::RefCell;
use std::io::Write;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_escl::Malformed;
use atomos_escl::capabilities::{Input, Mode};
use atomos_escl::client::{Error, Job, Page, Patience, Scanner};
use atomos_escl::condition::Condition;
use atomos_escl::quirks::{self, Quirks};
use atomos_escl::settings::{Region, Settings};
use atomos_escl::status::State;
use atomos_testkit::escl::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;

/// An agent of the one HTTPS client's.
fn agent() -> ureq::Agent {
    atomos_https::agent(ureq::Agent::config_builder())
}

/// A client of `simulated`, with `quirks`.
fn client(simulated: &simulator::Scanner, quirks: Quirks) -> Scanner {
    Scanner::new(agent(), &simulated.base()).with_quirks(quirks)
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
    result.unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// `simulated` with `faults`, a job started on it, and the client that
/// started it.
fn started(device: Device, faults: Faults, quirks: Quirks) -> (simulator::Scanner, Scanner, Job) {
    let simulated = simulator::Scanner::start(device, faults);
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
    let simulated = simulator::Scanner::start(Device::lide_400(), Faults::default());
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
    let slashed = Scanner::new(agent(), &format!("{}/", simulated.base()));
    assert_eq!(said(slashed.status(&endless())).state, State::Idle);
}

#[test]
fn a_pinned_scanner_is_read_over_tls_and_an_impostor_is_not() {
    let mut simulated =
        simulator::Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost");
    let pinned = simulated.certificate().to_owned();
    let trusting = || {
        atomos_https::agent_trusting_only(ureq::Agent::config_builder(), &pinned)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    };
    let scanner = Scanner::new(trusting(), &simulated.base());
    assert!(simulated.base().starts_with("https://localhost:"));
    assert_eq!(said(scanner.capabilities(&endless())).version, "2.63");
    simulated.presenting_another();
    let fooled = Scanner::new(trusting(), &simulated.base());
    let error = fooled.capabilities(&endless()).expect_err("an impostor");
    assert!(
        matches!(error, Error::Unreachable(_)),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(simulated.requests(), ["GET /eSCL/ScannerCapabilities"]);
}

#[test]
fn a_document_that_cannot_be_used_is_refused_and_said() {
    let simulated = simulator::Scanner::start(
        Device::lide_400().with_capabilities(&vec![b' '; 1024 * 1024 + 1]),
        Faults::default(),
    );
    let scanner = client(&simulated, Quirks::default());
    assert!(matches!(
        scanner.capabilities(&endless()),
        Err(Error::Oversized)
    ));
    let elsewhere = Scanner::new(agent(), &format!("{}/elsewhere", simulated.base()));
    assert!(matches!(
        elsewhere.status(&endless()),
        Err(Error::Answered { status: 404 })
    ));
    let other = simulator::Scanner::start(
        Device::lide_400().with_capabilities(b"<other/>"),
        Faults::default(),
    );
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
        atomos_journal::said(&error)
    );
    assert_eq!(
        atomos_journal::said(&error),
        "the scanner's answer could not be read: the document is no scan:ScannerCapabilities"
    );
    let (_held, refusing) = atomos_testkit::listening::refusing();
    let unreachable = Scanner::new(agent(), &format!("http://{refusing}/eSCL"));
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
        );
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
    );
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
        } else {
            simulator::Scanner::start(Device::lide_400(), silent)
        };
        let agent = if tls {
            atomos_https::agent_trusting_only(
                ureq::Agent::config_builder(),
                simulated.certificate(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
        } else {
            agent()
        };
        let scanner = Scanner::new(agent, &simulated.base()).with_bounds(bound, bound);
        let started = Instant::now();
        let error = scanner.status(&endless()).expect_err("silence");
        assert!(
            matches!(error, Error::Unreachable(_)),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(
            started.elapsed() < bound * 10,
            "ended by the bound, TLS: {tls}"
        );
        assert_eq!(simulated.requests(), [] as [String; 0]);
    }
}

#[test]
fn a_job_is_started_with_its_settings_and_found_at_its_location() {
    let simulated = simulator::Scanner::start(Device::lide_400(), Faults::default());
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
    );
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
    );
    assert!(matches!(
        client(&nowhere, Quirks::default()).start(&settings(Input::Platen), &endless()),
        Err(Error::Malformed(Malformed::Location))
    ));
    let refusing = Scanner::new(agent(), &format!("{}/ScannerStatus", simulated.base()));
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
        );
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
    let simulated = simulator::Scanner::start(Device::lide_400(), busy.clone());
    let error = client(&simulated, Quirks::default())
        .start(&settings(Input::Platen), &endless())
        .expect_err("busy");
    assert!(matches!(error, Error::Condition(Condition::Busy)));
    assert_eq!(
        atomos_journal::said(&error),
        "the scanner is busy with another scan; wait until it is done, then scan again"
    );
    assert_eq!(
        simulated.requests().last().map(String::as_str),
        Some("GET /eSCL/ScannerStatus"),
        "the status read after the last refusal"
    );
    let empty = simulator::Scanner::start(Device::lide_400().with_feeder("ScannerAdfEmpty"), busy);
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
    );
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
fn a_page_cut_off_is_said_truncated() {
    for device in [Device::lide_400(), Device::lide_400().chunked()] {
        let (_simulated, scanner, job) = started(
            device.with_pages(1, &vec![9; 100_000], "image/jpeg"),
            Faults {
                cut_page_after: Some(70_000),
                ..Faults::default()
            },
            Quirks::default(),
        );
        let mut sink = Kept::default();
        let error = scanner
            .next(&job, &mut sink, &endless())
            .expect_err("cut off");
        assert!(
            matches!(error, Error::Truncated),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(sink.bytes.len() < 100_000);
    }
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
        atomos_journal::said(&error),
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
    assert!(simulated.wait_deleted(1, Timeout::Answer));
}

#[test]
fn a_scanner_gone_after_its_job_started_is_unreachable() {
    let (simulated, scanner, job) =
        started(Device::lide_400(), Faults::default(), Quirks::default());
    drop(simulated);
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
        Err(Error::Truncated) => {}
        Err(error) => panic!("{}", atomos_journal::said(&error)),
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
            Error::Oversized,
            "the scanner's document is longer than 1 MiB",
        ),
        (
            Error::Condition(Condition::Down),
            "the scanner is out of service; switch it off and on again, then scan again",
        ),
        (Error::Cancelled, "the scan was cancelled"),
        (Error::Truncated, "the scanner's answer ended early"),
    ] {
        assert_eq!(error.to_string(), said);
    }
    let unreachable = Error::Unreachable(ureq::Error::ConnectionFailed);
    assert!(
        atomos_journal::said(&unreachable).starts_with("the scanner could not be reached: "),
        "{}",
        atomos_journal::said(&unreachable)
    );
}
