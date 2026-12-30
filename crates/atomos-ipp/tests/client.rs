// SPDX-License-Identifier: Apache-2.0

//! The client against the IPP Everywhere simulator
//! (`atomos_testkit::ipp`) over TLS, through the one HTTPS client for a
//! device: a printer described, a job validated, printed with its
//! document streamed, followed and cancelled; a printer whose key nobody
//! confirmed, an impostor and a printer without TLS never sent a job; a
//! job created and its document sent after it, and a person's jobs
//! listed; each fault real printers show said by what it is, and whether a
//! request whose answer was lost may have been taken.

mod common;

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::tls::{self, Fingerprint};
use atomos_http_agent::{Failure, Given, Late, Step, Unread};
use atomos_ipp::Unusable;
use atomos_ipp::client::{Error, LONGEST_ANSWER, Printer, Which};
use atomos_ipp::job::State as JobState;
use atomos_ipp::operation::Operation;
use atomos_ipp::printer::State;
use atomos_ipp::status::Status;
use atomos_ipp::ticket::{Ticket, Unsupported};
use atomos_testkit::http::{self, Answer, Asked, Cut, Greeting, Origin, Settings};
use atomos_testkit::ipp::{self as simulator, Device, Faults, Interruption, Point};

use common::ticket;

/// A page of PDF, as small as one is.
const PAGE: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
    2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
    3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]>>endobj\n\
    trailer<</Root 1 0 R>>\n%%EOF\n";

/// The simulated `device` over TLS, with `faults`.
fn simulated(device: Device, faults: Faults) -> simulator::Printer {
    simulator::Printer::start_tls(device, faults, "localhost")
}

/// A client of `simulated`, taking it by `confirmed`.
fn client(simulated: &simulator::Printer, confirmed: Option<Fingerprint>) -> Printer {
    let client = atomos_https::Client::for_device(atomos_http_agent::policy::PRINTER, confirmed);
    Printer::new(client, &simulated.uri()).expect("an ipps address")
}

/// A client of `simulated`, taking it by the key it presents.
fn confirmed(simulated: &simulator::Printer) -> Printer {
    client(simulated, simulated.fingerprint())
}

/// The status a refusal carries.
fn refused(error: Error) -> Status {
    match error {
        Error::Unusable(Unusable::Refused { status }) => status,
        other => panic!("a refusal: {}", atomos_error::said(&other)),
    }
}

#[test]
fn a_page_is_printed_over_ipps_to_a_printer_whose_key_a_person_confirmed() {
    let simulated = simulated(Device::office(), Faults::default());
    let printer = confirmed(&simulated);
    assert_eq!(printer.uri(), simulated.uri());
    assert!(printer.address().starts_with("https://localhost:"));
    let described = printer.describe("person").expect("described");
    assert_eq!(described.name, "Office");
    assert_eq!(
        described.make_and_model.as_deref(),
        Some("Simulated Laser 1")
    );
    assert_eq!(described.location.as_deref(), Some("Room 2.14"));
    assert_eq!(described.info.as_deref(), Some("The office's printer"));
    // Its own pages, on the port it prints at.
    let port = simulated
        .uri()
        .strip_prefix("ipps://localhost:")
        .and_then(|rest| rest.split_once('/'))
        .map(|(port, _)| port.to_owned())
        .expect("a port");
    assert_eq!(
        described.more_info,
        Some(format!("https://localhost:{port}/"))
    );
    assert_eq!(
        described.uuid.as_deref(),
        Some("urn:uuid:4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81")
    );
    assert_eq!(described.state, State::Idle);
    assert_eq!(described.reasons, [] as [String; 0]);
    assert!(described.accepting);
    assert_eq!(described.endpoints.len(), 1);
    assert_eq!(described.endpoints[0].uri, simulated.uri());
    assert_eq!(described.endpoints[0].security, "tls");
    assert_eq!(described.endpoints[0].authentication, "none");
    assert_eq!(described.versions, ["1.1", "2.0"]);
    assert!(described.supports(Operation::PrintJob));
    assert!(described.takes("APPLICATION/PDF"));
    assert!(!described.takes("image/urf"));
    assert_eq!(described.copies, Some((1, 99)));
    assert_eq!(described.sides.default.as_deref(), Some("one-sided"));
    assert_eq!(
        described.colour_modes.supported,
        ["auto", "color", "monochrome"]
    );
    assert_eq!(described.media.default.as_deref(), Some("iso_a4_210x297mm"));
    assert_eq!(described.features, ["ipp-everywhere"]);
    let ticket = Ticket {
        copies: 2,
        sides: Some("two-sided-long-edge".to_owned()),
        colour_mode: Some("monochrome".to_owned()),
        media: Some("na_letter_8.5x11in".to_owned()),
        ..ticket()
    };
    ticket.held_to(&described).expect("supported");
    assert_eq!(printer.validate(&ticket).expect("valid"), [] as [String; 0]);
    let job = printer.print(&ticket, &mut &PAGE[..]).expect("printed");
    assert_eq!(job.id, 1);
    assert_eq!(job.state, JobState::Processing);
    assert_eq!(job.reasons, ["job-printing"]);
    assert_eq!(job.uri, Some(format!("{}/1", simulated.uri())));
    assert_eq!(job.status, Status::OK);
    assert_eq!(job.ignored, [] as [String; 0]);
    // The printer took it and does not know its impressions yet: it says
    // `unknown`, and the job is the job all the same, never a failure to
    // print it again for.
    assert_eq!(job.impressions, None);
    let taken = &simulated.jobs()[0];
    assert_eq!(taken.document, PAGE);
    assert_eq!(taken.values("job-name"), Some(&["A page".to_owned()][..]));
    assert_eq!(
        taken.values("requesting-user-name"),
        Some(&["person".to_owned()][..])
    );
    assert_eq!(
        taken.values("document-format"),
        Some(&["application/pdf".to_owned()][..])
    );
    assert_eq!(taken.values("copies"), Some(&["2".to_owned()][..]));
    assert_eq!(
        taken.values("sides"),
        Some(&["two-sided-long-edge".to_owned()][..])
    );
    assert_eq!(
        taken.values("print-color-mode"),
        Some(&["monochrome".to_owned()][..])
    );
    assert_eq!(
        taken.values("media"),
        Some(&["na_letter_8.5x11in".to_owned()][..])
    );
    let finished = printer.job(1, "person").expect("its state");
    assert_eq!(finished.state, JobState::Completed);
    assert!(finished.state.is_over());
    assert_eq!(finished.impressions, Some(1));
    assert_eq!(
        refused(printer.cancel(1, "person").expect_err("printed already")),
        Status(0x0404)
    );
    assert_eq!(
        simulated.operations(),
        [0x000B, 0x0004, 0x0002, 0x0009, 0x0008]
    );
}

#[test]
fn a_job_not_over_is_cancelled_and_one_the_printer_does_not_know_is_said_so() {
    let simulated = simulated(Device::office().chunked(), Faults::default());
    let printer = confirmed(&simulated);
    let job = printer.print(&ticket(), &mut &PAGE[..]).expect("printed");
    printer.cancel(job.id, "person").expect("cancelled");
    let cancelled = printer.job(job.id, "person").expect("its state");
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert_eq!(cancelled.reasons, ["job-canceled-by-user"]);
    assert_eq!(
        refused(printer.job(9, "person").expect_err("no such job")),
        Status(0x0406)
    );
    assert!(simulated.wait_jobs(1, atomos_testkit::timeout::Timeout::Answer));
}

#[test]
fn a_printer_whose_key_nobody_confirmed_is_shown_and_never_sent_a_request() {
    let simulated = simulated(Device::office(), Faults::default());
    let error = client(&simulated, None)
        .describe("person")
        .expect_err("unconfirmed");
    let Error::Unsent(error) = &error else {
        panic!("unsent: {}", atomos_error::said(&error));
    };
    let Some(tls::Error::Unconfirmed { presented, .. }) = atomos_https::device_refusal(error)
    else {
        panic!("unconfirmed: {}", atomos_error::said(error));
    };
    assert_eq!(Some(presented.key), simulated.fingerprint());
    assert_eq!(simulated.requests(), [] as [String; 0]);
}

#[test]
fn an_impostor_at_the_printer_s_address_is_refused_before_a_byte_is_sent() {
    let mut simulated = simulated(Device::office(), Faults::default());
    let key = simulated.fingerprint();
    client(&simulated, key)
        .describe("person")
        .expect("the printer itself");
    // Another device at its address: a connection made from now on meets
    // it.
    simulated.presenting_another();
    let error = client(&simulated, key)
        .print(&ticket(), &mut &PAGE[..])
        .expect_err("an impostor");
    let Error::Unsent(error) = &error else {
        panic!("unsent: {}", atomos_error::said(&error));
    };
    assert!(matches!(
        atomos_https::device_refusal(error),
        Some(tls::Error::Changed { .. })
    ));
    assert_eq!(simulated.jobs(), []);
    assert_eq!(simulated.requests().len(), 1);
}

#[test]
fn a_printer_reached_without_tls_or_at_no_ipps_address_is_not_asked() {
    let client = || atomos_https::Client::for_device(atomos_http_agent::policy::PRINTER, None);
    let plain = simulator::Printer::start(Device::office(), Faults::default());
    assert!(plain.uri().starts_with("ipp://"));
    assert_eq!(plain.certificate(), "");
    assert_eq!(plain.fingerprint(), None);
    assert!(matches!(
        Printer::new(client(), &plain.uri()),
        Err(Error::Unencrypted { .. })
    ));
    assert!(matches!(
        Printer::new(client(), "https://localhost/ipp/print"),
        Err(Error::Address { .. })
    ));
    assert_eq!(plain.requests(), [] as [String; 0]);
}

#[test]
fn a_ticket_the_encoding_does_not_hold_is_refused_before_anything_is_sent() {
    let simulated = simulated(Device::office(), Faults::default());
    let printer = confirmed(&simulated);
    let unwritable = Ticket {
        media: Some("iso_a4\n210x297mm".to_owned()),
        ..ticket()
    };
    let error = printer
        .print(&unwritable, &mut &PAGE[..])
        .expect_err("no keyword");
    let said = atomos_error::said(&error);
    assert!(
        said.starts_with("the request could not be written"),
        "{said}"
    );
    assert!(matches!(error, Error::Unwritable(_)), "{said}");
    assert_eq!(simulated.requests(), [] as [String; 0]);
}

#[test]
fn a_busy_printer_is_said_busy_and_takes_the_job_asked_again() {
    let simulated = simulated(
        Device::office(),
        Faults {
            busy_before_job: 1,
            ..Faults::default()
        },
    );
    let printer = confirmed(&simulated);
    let busy = refused(printer.print(&ticket(), &mut &PAGE[..]).expect_err("busy"));
    assert_eq!(busy, Status(0x0507));
    assert!(busy.is_temporary());
    assert_eq!(
        printer
            .print(&ticket(), &mut &PAGE[..])
            .map(|job| job.id)
            .ok(),
        Some(1)
    );
}

#[test]
fn a_stopped_printer_says_why_and_refuses_a_job() {
    let simulated = simulated(
        Device::office().stopped(&["media-empty-error", "toner-low-warning"]),
        Faults::default(),
    );
    let printer = confirmed(&simulated);
    let described = printer.describe("person").expect("described");
    assert_eq!(described.state, State::Stopped);
    assert_eq!(described.state.word(), "stopped");
    assert_eq!(
        described.reasons,
        ["media-empty-error", "toner-low-warning"]
    );
    assert!(!described.accepting);
    assert_eq!(
        refused(
            printer
                .print(&ticket(), &mut &PAGE[..])
                .expect_err("stopped")
        ),
        Status(0x0506)
    );
}

#[test]
fn a_format_the_printer_does_not_take_is_refused_by_the_ticket_and_by_the_printer() {
    let simulated = simulated(
        Device::office().with_formats(&["image/pwg-raster", "image/jpeg"]),
        Faults::default(),
    );
    let printer = confirmed(&simulated);
    let described = printer.describe("person").expect("described");
    assert_eq!(
        ticket().held_to(&described),
        Err(Unsupported::Format {
            format: "application/pdf".to_owned()
        })
    );
    assert_eq!(
        refused(printer.validate(&ticket()).expect_err("no PDF")),
        Status(0x040A)
    );
}

#[test]
fn attributes_the_printer_ignored_are_kept_with_the_job_it_took() {
    let simulated = simulated(
        Device::office(),
        Faults {
            ignore: true,
            ..Faults::default()
        },
    );
    let printer = confirmed(&simulated);
    let ticket = Ticket {
        sides: Some("two-sided-short-edge".to_owned()),
        ..ticket()
    };
    assert_eq!(printer.validate(&ticket).expect("taken"), ["sides"]);
    let job = printer.print(&ticket, &mut &PAGE[..]).expect("printed");
    assert_eq!(job.status, Status(0x0001));
    assert_eq!(job.ignored, ["sides"]);
}

#[test]
fn a_job_the_printer_aborts_is_said_aborted_with_why() {
    let simulated = simulated(
        Device::office(),
        Faults {
            abort: true,
            ..Faults::default()
        },
    );
    let printer = confirmed(&simulated);
    let job = printer.print(&ticket(), &mut &PAGE[..]).expect("taken");
    let aborted = printer.job(job.id, "person").expect("its state");
    assert_eq!(aborted.state, JobState::Aborted);
    assert_eq!(aborted.reasons, ["document-format-error"]);
    // A document said to be PDF that is none is aborted by any printer.
    let printer = confirmed(&simulated);
    let job = printer
        .print(&ticket(), &mut &b"no PDF"[..])
        .expect("taken");
    assert_eq!(job.state, JobState::Aborted);
}

#[test]
fn an_answer_that_is_no_ipp_another_request_s_or_cut_off_is_said_by_what_it_is() {
    let faulty = |faults: Faults| {
        let simulated = simulated(Device::office(), faults);
        confirmed(&simulated)
            .describe("person")
            .expect_err("faulty")
    };
    assert!(matches!(
        faulty(Faults {
            status: Some(401),
            ..Faults::default()
        }),
        Error::Answered { status: 401 }
    ));
    assert!(matches!(
        faulty(Faults {
            not_ipp: true,
            ..Faults::default()
        }),
        Error::Unusable(Unusable::Malformed(_))
    ));
    assert!(matches!(
        faulty(Faults {
            other_request: true,
            ..Faults::default()
        }),
        Error::Mismatched {
            asked: 1,
            answered: 2
        }
    ));
    assert!(matches!(
        faulty(Faults {
            cut: true,
            ..Faults::default()
        }),
        Error::Unread(Unread::CutShort { .. } | Unread::Broken(Failure::Malformed { .. }))
    ));
    assert_eq!(LONGEST_ANSWER, 4 * 1024 * 1024);
}

#[test]
fn an_answer_as_long_as_the_longest_is_read_and_one_byte_longer_is_refused() {
    // Boundary: the client's bound, and a byte past it
    // (`atomos_testkit::bound`). The printer's description, filled after
    // its attributes with the document an answer may carry.
    let described = atomos_testkit::bound::holds(
        LONGEST_ANSWER,
        |length| {
            let simulated = simulated(
                Device::office(),
                Faults {
                    filled_to: Some(usize::try_from(length).expect("a length")),
                    ..Faults::default()
                },
            );
            confirmed(&simulated).describe("person")
        },
        |error| {
            matches!(
                error,
                Error::Unread(Unread::Oversized { most, .. }) if *most == LONGEST_ANSWER
            )
        },
    );
    assert_eq!(described.name, "Office");
    assert_eq!(
        atomos_error::said(&Error::Unread(Unread::Oversized {
            at: "192.0.2.1:631".to_owned(),
            most: LONGEST_ANSWER
        })),
        "the printer's answer could not be read whole within its bound: the answer of \
         192.0.2.1:631 is longer than the 4194304 bytes it may be"
    );
}

/// A printer over TLS that answers every request with ten bytes of an
/// answer of a hundred, its whole length said, and then ends the
/// connection as its cut says.
struct Cutting {
    tls: Arc<tls::Server>,
    cut: Cut,
}

impl Origin for Cutting {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(&self.tls))
    }

    fn answer(&self, _: &Asked<'_>) -> Answer {
        Answer::new(200)
            .with("Content-Type", "application/ipp")
            .with_body(vec![0; 100])
            .cut_after(10, self.cut)
    }
}

/// Verifies: REQ-PRINT-36, M0.516. Technique: fault-injection. Oracle:
/// specification, the one bounded read's word on a body it did not read
/// (`atomos_http_agent::Unread`), which the client's error carries whole,
/// and decision 0261 (amended 2026-12-23): over TLS, a connection that
/// ends without TLS's closure has cut its answer short.
///
/// An answer the printer holds back past the answer's bound is late, said
/// with that bound; one whose connection the printer drops by a reset is
/// cut short, as every end without TLS's closure is -- neither said as a
/// printer out of reach.
#[test]
fn an_answer_held_back_is_late_and_one_whose_connection_is_reset_is_cut_short() {
    let within = Duration::from_secs(2);
    let described = |cut, bound| {
        let tls = Arc::new(tls::Server::self_certified("localhost").expect("a certificate"));
        let confirmed = tls.fingerprint();
        let server = http::Server::start(
            Cutting { tls, cut },
            Settings::closing("a printer that fails its answers"),
        );
        let client =
            atomos_https::Client::for_device(atomos_http_agent::policy::PRINTER, Some(confirmed));
        let uri = format!("ipps://localhost:{}/ipp/print", server.address().port());
        Printer::new(client, &uri)
            .expect("an ipps address")
            .with_bounds(bound, bound)
            .describe("person")
            .expect_err("unread")
    };
    let late = described(Cut::Still, within);
    assert!(
        matches!(
            &late,
            Error::Unread(Unread::Late(Late { step: Step::Body, given: Given::Step(given), .. }))
                if *given == within
        ),
        "{}",
        atomos_error::said(&late)
    );
    let told = atomos_error::said(&late);
    assert!(
        told.starts_with(
            "the printer's answer could not be read whole within its bound: the answer of "
        ) && told.contains(" had not arrived whole within 2 s"),
        "{told}"
    );
    let dropped = described(
        Cut::Reset,
        atomos_testkit::timeout::Timeout::Answer.duration(),
    );
    assert!(
        matches!(dropped, Error::Unread(Unread::CutShort { .. })),
        "{}",
        atomos_error::said(&dropped)
    );
    let told = atomos_error::said(&dropped);
    assert!(
        told.starts_with(
            "the printer's answer could not be read whole within its bound: the answer of "
        ) && told.contains(" was cut short: "),
        "{told}"
    );
}

#[test]
fn a_printer_that_never_answers_is_given_up_within_the_bound() {
    let simulated = simulated(
        Device::office(),
        Faults {
            silent: true,
            ..Faults::default()
        },
    );
    let short = Duration::from_millis(200);
    let printer = confirmed(&simulated).with_bounds(short, short);
    let started = std::time::Instant::now();
    assert!(matches!(printer.describe("person"), Err(Error::Unsent(_))));
    // Half the default bound, 30 seconds, which a bound not set would wait
    // out: ample for a loaded machine, and short of the default.
    assert!(started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration() / 2);
}

/// A document that fails after its first bytes.
struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the disk failed"))
    }
}

#[test]
fn a_document_that_cannot_be_read_is_said_as_the_document_s_failure() {
    let simulated = simulated(Device::office(), Faults::default());
    let printer = confirmed(&simulated);
    let error = printer
        .print(&ticket(), &mut Failing)
        .expect_err("unreadable");
    let Error::Document(cause) = &error else {
        panic!("the document's: {}", atomos_error::said(&error));
    };
    assert_eq!(cause.to_string(), "the disk failed");
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: RFC 8011 sections 4.2.4, 4.3.1 and 4.2.6 (a job created, its
/// one document sent after it as the last, by its number; a person's jobs
/// listed, those not over and the completed apart, each by its name and
/// whether it began). Technique: state transition, created -> processing
/// -> completed. Oracle: the simulator's record and the RFC's states.
#[test]
fn a_job_is_created_then_sent_its_document_and_listed_among_its_owner_s_jobs() {
    let simulated = simulated(Device::office(), Faults::default());
    let printer = confirmed(&simulated);
    let created = printer.create(&ticket()).expect("created");
    assert_eq!(created.state, JobState::Held);
    assert_eq!(created.reasons, ["job-incoming", "job-data-insufficient"]);
    assert_eq!(created.began, Some(false));
    assert_eq!(created.name.as_deref(), Some("A page"));
    let waiting = printer.jobs("person", Which::NotCompleted).expect("listed");
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, created.id);
    assert_eq!(waiting[0].began, Some(false));
    let sent = printer
        .send_document(created.id, &ticket(), &mut &PAGE[..])
        .expect("sent");
    assert_eq!(sent.state, JobState::Processing);
    assert_eq!(sent.began, Some(true));
    let taken = &simulated.jobs()[0];
    assert_eq!(taken.document, PAGE);
    // Create-Job names no document's format; Send-Document does (RFC 8011
    // section 4.2.4).
    assert_eq!(
        taken.values("document-format"),
        Some(&["application/pdf".to_owned()][..])
    );
    assert_eq!(
        printer.job(created.id, "person").expect("its state").state,
        JobState::Completed
    );
    assert_eq!(
        printer.jobs("person", Which::NotCompleted).expect("listed"),
        []
    );
    let completed = printer.jobs("person", Which::Completed).expect("listed");
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].state, JobState::Completed);
    assert_eq!(
        printer.jobs("another", Which::Completed).expect("listed"),
        []
    );
    // Its document is sent once.
    assert_eq!(
        refused(
            printer
                .send_document(created.id, &ticket(), &mut &PAGE[..])
                .expect_err("sent already")
        ),
        Status(0x0404)
    );
    assert_eq!(
        simulated.operations(),
        [
            0x0005, 0x000A, 0x0006, 0x0009, 0x000A, 0x000A, 0x000A, 0x0006
        ]
    );
    assert!(Operation::of(0x0005).is_some_and(|operation| operation.word() == "Create-Job"));
}

/// Verifies: REQ-PRINT-123 (a request whose message was handed to the
/// connection may have been taken, whatever came of its answer: none at
/// all, a head alone, half a body; one never sent took nothing). Technique:
/// fault injection, each point of the answer, and a printer gone. Oracle:
/// [`Error::took_nothing`] against what the simulator took.
#[test]
fn a_request_whose_answer_was_lost_may_have_been_taken_and_one_never_sent_took_nothing() {
    for at in [Point::Answer, Point::Head, Point::Body] {
        let simulated = simulated(
            Device::office(),
            Faults {
                interrupted: vec![Interruption {
                    operation: 0x0002,
                    at,
                }],
                ..Faults::default()
            },
        );
        let error = confirmed(&simulated)
            .print(&ticket(), &mut &PAGE[..])
            .expect_err("its answer lost");
        assert!(
            !error.took_nothing(),
            "{at:?}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(simulated.jobs().len(), 1, "{at:?}: taken all the same");
    }
    let simulated = simulated(Device::office(), Faults::default());
    let printer = confirmed(&simulated);
    let _kept = simulated.gone();
    let error = printer
        .print(&ticket(), &mut &PAGE[..])
        .expect_err("nobody there");
    assert!(
        matches!(error, Error::Unsent(_)) && error.took_nothing(),
        "{}",
        atomos_error::said(&error)
    );
}
