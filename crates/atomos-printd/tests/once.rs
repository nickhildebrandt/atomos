// SPDX-License-Identifier: Apache-2.0

//! A job is printed once (printonce): its printer loses one request of it
//! at each point of the exchange -- before it read the request, as its body
//! still comes (the service still writing a long document), within its
//! document, after its last byte, after the answer's head, within the
//! answer's body, or with its power -- with Create-Job and Send-Document
//! and with Print-Job alone. Each time the job is printed exactly once, or
//! held for its owner with nothing of it printed twice; its owner prints a
//! held job again by Release-Job, or drops it by Cancel-Job.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle; the oracle of what reached the printer is the simulator, which
//! keeps every job it took -- those it forgot with its power among them --
//! and whether it began to print each.

mod common;

use atomos_ipp::message::{Attribute, OutOfBand, Tag, Value};
use atomos_ipp_simulator::{self as simulator, Device, Faults, Interruption, Point};
use atomos_journal::Priority;
use atomos_journal::message::printd::{
    PRINT_JOB_HELD, PRINT_JOB_OVER, PRINT_JOB_SENT_AGAIN, PRINT_JOB_UNANSWERED,
};
use atomos_printd::jobs::{PATIENCE, Patience, State};
use atomos_testkit::timeout::Timeout;

use common::{PAGE, QUICK, Served, alice, caller, job_id, print_job, request};

/// Create-Job's code.
const CREATE_JOB: u16 = 0x0005;

/// Send-Document's code.
const SEND_DOCUMENT: u16 = 0x0006;

/// Print-Job's code.
const PRINT_JOB: u16 = 0x0002;

/// The service's patience in these tests, but a job held for a doubt is
/// held as long as on a machine: it stays held while a test looks at it.
const HELD: Patience = Patience {
    stopped: PATIENCE.stopped,
    ..QUICK
};

/// Every point of an exchange a request is lost at.
const POINTS: [Point; 7] = [
    Point::Request,
    Point::Sending,
    Point::Document,
    Point::Answer,
    Point::Head,
    Point::Body,
    Point::Power,
];

/// How a job came out: printed once, or held for its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Came {
    /// Printed, once.
    Once,
    /// Held: its printer may have printed it, and could not say.
    Held,
}

/// What the printer's jobs `taken` say of one job sent to it: how it came
/// out, where it came out as the oracle allows -- printed by exactly one
/// job, every other ended before it began; or printed by none, at most one
/// begun or taken whole before its printer lost it, where the service held
/// it -- or why not.
fn printed(taken: &[simulator::Job], held: bool) -> Result<Came, String> {
    let completed = taken.iter().filter(|job| job.state == 9).count();
    // Begun to be printed, or taken whole and forgotten with the power:
    // either may have put paper out.
    let begun = taken
        .iter()
        .filter(|job| {
            job.state != 9
                && (job.processing.is_some() || (job.forgotten && !job.document.is_empty()))
        })
        .count();
    match (held, completed, begun) {
        (false, 1, 0) => Ok(Came::Once),
        (true, 0, 0 | 1) => Ok(Came::Held),
        _ => Err(format!(
            "held {held}, {completed} printed, {begun} begun: {taken:?}"
        )),
    }
}

/// The job printed by `alice` to `device`, which loses the first request of
/// `operation` at `at`: how it came out, judged by [`printed`], the
/// service, and the job's number.
fn sent(device: Device, operation: u16, at: Point) -> (Came, Served, simulator::Printer, i32) {
    let simulated = simulator::Printer::start_tls(
        device,
        Faults {
            interrupted: vec![Interruption { operation, at }],
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let served = Served::office(&simulated, HELD);
    // A request lost as its body comes carries a document long enough
    // that the service is still writing it as the printer closes.
    let document = if at == Point::Sending {
        let mut long = PAGE.to_vec();
        long.resize(512 * 1024, b'\n');
        long
    } else {
        PAGE.to_vec()
    };
    let id = job_id(&served.ask(&alice(), &print_job("office", &document)));
    let job = served.when(
        id,
        |job| job.state.is_over() || matches!(job.state, State::Held { .. }),
        Timeout::Answer,
    );
    let held = matches!(job.state, State::Held { .. });
    assert!(
        held || job.state == State::Completed,
        "{operation:#06x} at {at:?}: {job:?}"
    );
    let came = printed(&simulated.jobs(), held)
        .unwrap_or_else(|why| panic!("{operation:#06x} at {at:?}: {why}"));
    (came, served, simulated, id)
}

/// Verifies: REQ-PRINT-123 (by Create-Job and Send-Document, PWG 5100.14
/// section 5.2): each request lost at each point leaves the job printed
/// exactly once -- a Create-Job lost made again, its orphan holding no
/// document; a Send-Document lost asked after by the job's number, followed
/// where the printer has the document, cancelled and sent again where it
/// has none, sent again where it ended the job before it began, the
/// request cut as its body came among them -- or held where the printer
/// forgot the job with its power. Technique: fault
/// injection, every operation of the sending at every point (the full
/// product). Oracle: the simulator's jobs, by [`printed`].
#[test]
fn a_job_sent_by_create_job_is_printed_once_wherever_an_answer_is_lost() {
    for operation in [CREATE_JOB, SEND_DOCUMENT] {
        for at in POINTS {
            let expected = if operation == SEND_DOCUMENT && at == Point::Power {
                Came::Held
            } else {
                Came::Once
            };
            let (came, served, simulated, id) = sent(Device::office(), operation, at);
            assert_eq!(came, expected, "{operation:#06x} at {at:?}");
            let operations = simulated.operations();
            // Nothing but Create-Job and Send-Document sends a job: never
            // Print-Job, where the printer takes the other two.
            assert!(!operations.contains(&PRINT_JOB), "{operations:x?}");
            // The empty job a Create-Job whose answer was lost made is
            // cancelled there, where the printer still lists it.
            if operation == CREATE_JOB && matches!(at, Point::Answer | Point::Head | Point::Body) {
                let jobs = simulated.jobs();
                assert_eq!(
                    jobs.iter()
                        .map(|job| (job.state, job.document.len()))
                        .collect::<Vec<_>>(),
                    [(7, 0), (9, PAGE.len())],
                    "{at:?}: {jobs:?}"
                );
            }
            let said = served.said();
            let unanswered = said.of(&PRINT_JOB_UNANSWERED);
            if operation == CREATE_JOB {
                // A Create-Job lost leaves no document anywhere: it is made
                // again, never asked after.
                assert_eq!(unanswered.len(), 0, "{at:?}: {said:?}");
            } else {
                assert_eq!(unanswered.len(), 1, "{at:?}: {said:?}");
                assert_eq!(unanswered[0].priority, Priority::Info);
                assert!(
                    unanswered[0].text.starts_with(&format!("job {id}: ")),
                    "{unanswered:?}"
                );
            }
        }
    }
}

/// Verifies: REQ-PRINT-123 (by Print-Job alone): each request lost at each point
/// leaves the job printed exactly once -- looked for among its owner's jobs
/// by the name it was sent under, followed where the printer has it,
/// sent again where the printer ended it before it began -- or held where
/// the printer knows no job of it: lost before the printer read it or as
/// its body came, never heard, or forgotten with its power, which a printer of Print-Job alone cannot
/// tell apart from a job printed and forgotten. Technique: fault
/// injection, every point. Oracle: the simulator's jobs, by [`printed`].
#[test]
fn a_job_sent_by_print_job_alone_is_printed_once_or_held_wherever_an_answer_is_lost() {
    for at in POINTS {
        let expected = match at {
            Point::Request | Point::Sending | Point::Power => Came::Held,
            _ => Came::Once,
        };
        let (came, served, simulated, _) = sent(Device::office().printing_only(), PRINT_JOB, at);
        assert_eq!(came, expected, "{at:?}");
        let operations = simulated.operations();
        assert!(
            !operations.contains(&CREATE_JOB) && !operations.contains(&SEND_DOCUMENT),
            "{operations:x?}"
        );
        // Asked by Get-Jobs, the completed among its jobs too, before
        // anything was sent again.
        // A Print-Job lost as its body came was never heard.
        assert_eq!(
            operations.contains(&PRINT_JOB),
            at != Point::Sending,
            "{operations:x?}"
        );
        let first = operations
            .iter()
            .position(|code| *code == PRINT_JOB)
            .map_or_else(
                || operations.iter().position(|code| *code == 0x000A),
                |at| Some(at + 1),
            )
            .expect("a Print-Job, or Get-Jobs");
        let asked = &operations[first..];
        assert!(asked.starts_with(&[0x000A, 0x000A]), "{operations:x?}");
        let sent_again = served.said().of(&PRINT_JOB_SENT_AGAIN).len();
        assert_eq!(sent_again, usize::from(at == Point::Document), "{at:?}");
    }
}

/// Verifies: REQ-PRINT-123 (a printer that prints a document as it comes,
/// which loses it half way, has begun to print the job: it is held, never
/// sent again by guess, with Create-Job and without). Technique: fault
/// injection -- the document lost half way at a streaming printer. Oracle:
/// the simulator's jobs, by [`printed`]: one begun, none printed.
#[test]
fn a_job_a_printer_began_to_print_as_it_came_is_held_not_sent_again() {
    for (device, operation) in [
        (Device::office().streaming(), SEND_DOCUMENT),
        (Device::office().streaming().printing_only(), PRINT_JOB),
    ] {
        let (came, served, simulated, id) = sent(device, operation, Point::Document);
        assert_eq!(came, Came::Held, "{operation:#06x}");
        assert_eq!(
            simulated.jobs().len(),
            1,
            "sent once: {:?}",
            simulated.jobs()
        );
        let said = served.said();
        let held = said.of(&PRINT_JOB_HELD);
        assert_eq!(held.len(), 1, "{said:?}");
        assert_eq!(held[0].priority, Priority::Warning);
        assert_eq!(
            held[0].text,
            format!(
                "job {id} is held: its printer office ended it after it began to print it; \
                 it is not sent again until its owner prints it again or drops it, and is \
                 aborted where they do neither within 86400 s"
            )
        );
    }
}

/// A request of `code` for the job `id` of the office printer.
fn about(code: u16, id: i32) -> atomos_ipp::message::Message {
    request(
        code,
        "office",
        vec![Attribute::new("job-id", vec![Value::Integer(id)])],
        Vec::new(),
        b"",
    )
}

/// Verifies: REQ-PRINT-123, REQ-PRINT-124 (RFC 8011 sections 4.3.3 and 4.3.6: a held job's
/// owner is told, in one sentence naming both acts, that its printer may
/// have printed it; Release-Job prints it again, whole, as a new job, once;
/// Cancel-Job drops it, nothing more sent). Technique: state transition,
/// held -> queued -> completed and held -> cancelled. Oracle: the job's
/// `job-state`, `job-state-reasons` and `job-state-message` as Get-Job-
/// Attributes answers them, and the simulator's jobs.
#[test]
fn a_held_job_is_said_so_and_printed_again_or_dropped_as_its_owner_asks() {
    for release in [true, false] {
        let (_, served, simulated, id) = sent(Device::office(), SEND_DOCUMENT, Point::Power);
        let asked = served.ask(&alice(), &about(0x0009, id));
        let job = |name: &str| common::value_of(&asked, Tag::Job, name).cloned();
        assert_eq!(job("job-state"), Some(Value::Enum(4)));
        assert_eq!(
            job("job-state-reasons"),
            Some(Value::keyword("submission-interrupted"))
        );
        assert_eq!(
            job("job-state-message"),
            Some(Value::text(
                "The printer office may have printed this already, and cannot say: print it \
                 again, or drop it."
            ))
        );
        let before = simulated.jobs().len();
        if release {
            assert_eq!(served.ask(&alice(), &about(0x000D, id)).code, 0x0000);
            assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
            let jobs = simulated.jobs();
            assert_eq!(jobs.len(), before + 1, "{jobs:?}");
            assert_eq!(jobs[before].state, 9);
            assert_eq!(jobs[before].document, PAGE);
        } else {
            assert_eq!(served.ask(&alice(), &about(0x0008, id)).code, 0x0000);
            assert_eq!(served.over(id, Timeout::Answer).state, State::Cancelled);
            assert_eq!(simulated.jobs().len(), before);
        }
    }
}

/// Verifies: REQ-PRINT-123 (a job held for a doubt that its owner neither
/// prints again nor drops within the service's patience with a stopped
/// printer is aborted, its outcome saying it may have been printed and was
/// not sent again; it is never sent a second time). Technique: state
/// transition, held -> aborted, the patience made short. Oracle: the job's
/// end, the outcome said, and the simulator's one job.
#[test]
fn a_job_held_for_a_doubt_its_owner_leaves_is_aborted_never_sent_again() {
    let (simulated, served) = losing(
        Device::office(),
        vec![Interruption {
            operation: SEND_DOCUMENT,
            at: Point::Power,
        }],
        false,
        QUICK.following,
    );
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let why = "its printer may have printed it, and it was not sent again: its owner neither \
               printed it again nor dropped it while it was held";
    assert_eq!(
        served.over(id, Timeout::Answer).state,
        State::Aborted(why.to_owned())
    );
    let said = served.said();
    assert_eq!(said.of(&PRINT_JOB_HELD).len(), 1, "{said:?}");
    let over = said.of(&PRINT_JOB_OVER);
    assert_eq!(over.len(), 1, "{said:?}");
    assert!(over[0].text.contains(why), "{over:?}");
    assert_eq!(simulated.jobs().len(), 1, "sent once");
}

/// Verifies: REQ-PRINT-123 (a job whose printer cannot be asked after its
/// answer was lost is held once the service has asked as long as it waits
/// for a printer, never sent again; nothing else is sent to the printer
/// meanwhile, the next job waiting behind it). Technique: state transition,
/// doubted -> held, the printer's link lost after it took the document.
/// Oracle: the job's state, the order of the service's lines -- the next
/// job's first sending after the first job's hold -- and the simulator's
/// jobs: the one job, taken once.
#[test]
fn a_job_whose_printer_cannot_be_asked_is_held_and_the_next_waits_behind_it() {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            interrupted: vec![Interruption {
                operation: SEND_DOCUMENT,
                at: Point::Link,
            }],
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let patience = Patience {
        busy: QUICK.stopped,
        ..HELD
    };
    let served = Served::office(&simulated, patience);
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let second = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let held = served.when(
        first,
        |job| matches!(job.state, State::Held { .. }) || job.state.is_over(),
        Timeout::Answer,
    );
    assert_eq!(
        held.state,
        State::Held {
            doubt: Some(
                "could not be asked whether it printed it for as long as the service waits for \
                 a printer"
                    .to_owned()
            )
        }
    );
    served.over(second, Timeout::Answer);
    let said = served.said();
    let at = |text: &str| {
        said.entries
            .iter()
            .position(|entry| entry.text.starts_with(text))
            .unwrap_or_else(|| panic!("{text}: {said:?}"))
    };
    assert!(
        at(&format!("job {first} is held: ")) < at(&format!("job {second} waits for its printer")),
        "{said:?}"
    );
    let jobs = simulated.jobs();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].document, PAGE);
}

/// A printer that loses `interrupted`, and the office's service of it,
/// following and asking after a job each `following`.
fn losing(
    device: Device,
    interrupted: Vec<Interruption>,
    printing: bool,
    following: std::time::Duration,
) -> (simulator::Printer, Served) {
    let simulated = simulator::Printer::start_tls(
        device,
        Faults {
            interrupted,
            printing,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let patience = Patience { following, ..QUICK };
    let served = Served::office(&simulated, patience);
    (simulated, served)
}

/// Verifies: REQ-PRINT-123 (a job its owner cancels while its printer's
/// answer is lost ends cancelled, whatever its printer says of it after:
/// cancelled there where the printer has it -- by the number it gave, or
/// found among its owner's jobs by the name it was sent under -- and never
/// sent again, held, or asked after once more). Technique: state
/// transition, doubted -> cancelled, by each verdict the printer's word
/// gives -- taken, with Create-Job and with Print-Job alone; waiting for
/// its document; ended before it began; forgotten; not answering. Oracle:
/// the job's end, and the simulator's jobs -- the one it has cancelled,
/// none printed, nothing sent a second time.
#[test]
fn a_doubted_job_cancelled_by_its_owner_ends_cancelled_whatever_its_printer_says() {
    for (device, operation, at, printing) in [
        (Device::office(), SEND_DOCUMENT, Point::Answer, true),
        (
            Device::office().printing_only(),
            PRINT_JOB,
            Point::Answer,
            true,
        ),
        (Device::office(), SEND_DOCUMENT, Point::Request, false),
        (Device::office(), SEND_DOCUMENT, Point::Document, false),
        (Device::office(), SEND_DOCUMENT, Point::Power, false),
        (Device::office(), SEND_DOCUMENT, Point::Link, false),
    ] {
        // A doubted job is asked after an hour on: its owner cancels it
        // first, and it is asked after at once.
        let (simulated, served) = losing(
            device,
            vec![Interruption { operation, at }],
            printing,
            PATIENCE.busy,
        );
        let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
        served.when(
            id,
            |job| matches!(job.state, State::Doubted { .. }),
            Timeout::Answer,
        );
        assert_eq!(served.ask(&alice(), &about(0x0008, id)).code, 0x0000);
        assert_eq!(
            served.over(id, Timeout::Answer).state,
            State::Cancelled,
            "{at:?}"
        );
        let jobs = simulated.jobs();
        assert_eq!(jobs.len(), 1, "{at:?}: {jobs:?}");
        assert_ne!(jobs[0].state, 9, "{at:?}: {jobs:?}");
        if matches!(at, Point::Answer | Point::Request) {
            assert_eq!(jobs[0].state, 7, "cancelled at its printer: {jobs:?}");
        }
        let said = served.said();
        assert_eq!(said.of(&PRINT_JOB_SENT_AGAIN).len(), 0, "{at:?}: {said:?}");
        assert_eq!(said.of(&PRINT_JOB_HELD).len(), 0, "{at:?}: {said:?}");
    }
}

/// Verifies: REQ-PRINT-123 (a doubted job a person cancelled at its
/// printer ends so, said, never sent again). Technique: state transition,
/// doubted -> aborted, the job cancelled at the printer before its answer
/// was lost. Oracle: the outcome's reason and the simulator's one job.
#[test]
fn a_doubted_job_cancelled_at_its_printer_ends_so() {
    let (simulated, served) = losing(
        Device::office(),
        vec![Interruption {
            operation: SEND_DOCUMENT,
            at: Point::Operator,
        }],
        false,
        QUICK.following,
    );
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert_eq!(
        served.over(id, Timeout::Answer).state,
        State::Aborted("cancelled at its printer".to_owned())
    );
    let jobs = simulated.jobs();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert!(jobs[0].at_device, "{jobs:?}");
}

/// Verifies: REQ-PRINT-123 (a job its printer holds waiting for a document is
/// cancelled there before it is sent again -- asked again where the
/// cancel's answer is lost, and sent again once the printer says it ended
/// before it began). Technique: state transition, doubted -> doubted ->
/// queued -> completed. Oracle: the simulator's jobs -- the first
/// cancelled, never begun, the second printed -- and the line that says
/// the job is sent again, naming the first sending.
#[test]
fn a_job_waiting_for_its_document_is_cancelled_there_before_it_is_sent_again() {
    let (simulated, served) = losing(
        Device::office(),
        vec![
            Interruption {
                operation: SEND_DOCUMENT,
                at: Point::Request,
            },
            Interruption {
                operation: 0x0008,
                at: Point::Answer,
            },
        ],
        false,
        QUICK.following,
    );
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
    let jobs = simulated.jobs();
    assert_eq!(
        jobs.iter()
            .map(|job| (job.state, job.processing.is_some()))
            .collect::<Vec<_>>(),
        [(7, false), (9, true)],
        "{jobs:?}"
    );
    let said = served.said();
    let again = said.of(&PRINT_JOB_SENT_AGAIN);
    assert_eq!(again.len(), 1, "{said:?}");
    assert_eq!(again[0].priority, Priority::Notice);
    assert_eq!(
        again[0].text,
        format!(
            "job {id} is sent again, whole: its printer printed none of the first sending (its \
             job 1)"
        )
    );
}

/// Verifies: REQ-PRINT-123 (a document its printer refuses as busy leaves the
/// job made for it empty: cancelled there, and the job sent again once the
/// printer takes it; a Print-Job refused as busy took nothing, and is sent
/// again, never doubted). Technique: fault injection -- Send-Document, and
/// Print-Job at a printer of Print-Job alone, answered `server-error-busy`.
/// Oracle: the simulator's jobs -- the first cancelled with no document,
/// the second printed; the one printed -- and no line of an answer lost.
#[test]
fn a_document_refused_as_busy_took_nothing_and_is_sent_again() {
    for (device, operation, taken) in [
        (
            Device::office(),
            SEND_DOCUMENT,
            vec![(7, 0), (9, PAGE.len())],
        ),
        (
            Device::office().printing_only(),
            PRINT_JOB,
            vec![(9, PAGE.len())],
        ),
    ] {
        let (simulated, served) = losing(
            device,
            vec![Interruption {
                operation,
                at: Point::Busy,
            }],
            false,
            QUICK.following,
        );
        let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
        assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
        let jobs = simulated.jobs();
        assert_eq!(
            jobs.iter()
                .map(|job| (job.state, job.document.len()))
                .collect::<Vec<_>>(),
            taken,
            "{jobs:?}"
        );
        assert_eq!(served.said().of(&PRINT_JOB_UNANSWERED).len(), 0);
    }
}

/// Verifies: REQ-PRINT-123 (the oracle of these tests: a job printed
/// twice, one printed and another begun, one held that was printed, and
/// one printed by nobody are each refused). Technique: one breaker per way
/// the oracle fails. Oracle: the oracle's own rule.
#[test]
fn the_printed_once_oracle_refuses_a_second_print() {
    let job = |state: i32, processing: Option<i32>| simulator::Job {
        id: 1,
        operation: Vec::new(),
        attributes: Vec::new(),
        document: PAGE.to_vec(),
        state,
        taken: 1,
        processing,
        ended: None,
        interrupted: false,
        at_device: false,
        forgotten: false,
    };
    let printed_once = [job(9, Some(1)), job(8, None)];
    assert_eq!(printed(&printed_once, false), Ok(Came::Once));
    for broken in [
        vec![job(9, Some(1)), job(9, Some(2))],
        vec![job(9, Some(1)), job(8, Some(2))],
        vec![job(8, None)],
    ] {
        assert!(printed(&broken, false).is_err(), "{broken:?}");
    }
    assert!(printed(&[job(9, Some(1))], true).is_err());
    assert_eq!(printed(&[job(8, Some(1))], true), Ok(Came::Held));
}

/// The office's service of a printer that answers every job busy: each
/// job waits its turn, the first waiting for the printer, every later one
/// queued behind it.
fn held_back() -> (simulator::Printer, Served) {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            busy_before_job: u32::MAX,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let served = Served::office(&simulated, QUICK);
    (simulated, served)
}

/// A Hold-Job of the job `id` until `until`.
fn hold_until(id: i32, until: &str) -> atomos_ipp::message::Message {
    request(
        0x000C,
        "office",
        vec![
            Attribute::new("job-id", vec![Value::Integer(id)]),
            Attribute::new("job-hold-until", vec![Value::keyword(until)]),
        ],
        Vec::new(),
        b"",
    )
}

/// Verifies: REQ-PRINT-124 (RFC 8011 sections 4.3.5 and 4.3.6, their
/// tables 5 and 6, and section 5.2.2, and REQ-PRINT-97: an owner holds a
/// job waiting its turn and releases it to be sent, and another caller
/// does neither; `no-hold` makes a job a candidate at
/// once, a period the service does not have is ignored and said, and the
/// job held all the same; holding a held job and releasing a pending one
/// change nothing; a job over or sent is not held, nor a job over
/// released). Technique: state transition, every state class against both
/// operations and each kind of `job-hold-until`. Oracle: the RFC's tables'
/// statuses and new states.
#[test]
fn a_job_is_held_and_released_as_rfc_8011_s_tables_say() {
    let (_simulated, served) = held_back();
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let waiting = || {
        served.when(
            id,
            |job| matches!(job.state, State::Waiting(_)),
            Timeout::Answer,
        )
    };
    waiting();
    let state = || served.when(id, |_| true, Timeout::Answer).state;
    // bob neither holds nor releases alice's job (REQ-PRINT-97): he has
    // none of that number.
    let bob = caller(1001, "bob");
    assert_eq!(served.ask(&bob, &about(0x000C, id)).code, 0x0406);
    assert!(matches!(state(), State::Waiting(_) | State::Sending));
    // A period the service does not have: ignored, said, and held.
    let night = served.ask(&alice(), &hold_until(id, "night"));
    assert_eq!(night.code, 0x0001);
    assert_eq!(
        common::value_of(&night, Tag::Unsupported, "job-hold-until").cloned(),
        Some(Value::OutOfBand(OutOfBand::Unsupported))
    );
    assert_eq!(state(), State::Held { doubt: None });
    assert_eq!(served.ask(&alice(), &about(0x000C, id)).code, 0x0000);
    assert_eq!(state(), State::Held { doubt: None });
    assert_eq!(served.ask(&bob, &about(0x000D, id)).code, 0x0406);
    assert_eq!(state(), State::Held { doubt: None });
    let asked = served.ask(&alice(), &about(0x0009, id));
    assert_eq!(
        common::value_of(&asked, Tag::Job, "job-state-reasons").cloned(),
        Some(Value::keyword("job-hold-until-specified"))
    );
    // No-hold: a candidate at once.
    assert_eq!(
        served.ask(&alice(), &hold_until(id, "no-hold")).code,
        0x0000
    );
    waiting();
    assert_eq!(
        served.ask(&alice(), &hold_until(id, "no-hold")).code,
        0x0000
    );
    assert!(matches!(state(), State::Waiting(_)));
    assert_eq!(
        served.ask(&alice(), &hold_until(id, "indefinite")).code,
        0x0000
    );
    assert_eq!(state(), State::Held { doubt: None });
    assert_eq!(served.ask(&alice(), &about(0x000D, id)).code, 0x0000);
    waiting();
    // Releasing a job not held changes nothing.
    assert_eq!(served.ask(&alice(), &about(0x000D, id)).code, 0x0000);
    assert!(matches!(state(), State::Waiting(_)));
    assert_eq!(served.ask(&alice(), &about(0x0008, id)).code, 0x0000);
    assert_eq!(served.over(id, Timeout::Answer).state, State::Cancelled);
    for code in [0x000C, 0x000D] {
        assert_eq!(
            served.ask(&alice(), &about(code, id)).code,
            0x0404,
            "{code:#06x}"
        );
    }
    // A job its printer prints is not held.
    let (_printing, served) = losing(Device::office(), Vec::new(), true, QUICK.following);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    served.when(
        id,
        |job| matches!(job.state, State::Printing { .. }),
        Timeout::Answer,
    );
    assert_eq!(served.ask(&alice(), &about(0x000C, id)).code, 0x0404);
}

/// Verifies: REQ-PRINT-124 (RFC 8011 sections 4.3.5 and 5.2.2: a job
/// whose document has not come is held once it comes, unless released
/// before; a job created with `job-hold-until` `indefinite` is held once
/// its document is kept; one of a period the service does not have is not
/// held, and the period said ignored). Technique: state transition,
/// incoming -> held and incoming -> pending, by Hold-Job and by the job's
/// creation. Oracle: the RFC's statuses and new states.
#[test]
fn a_job_held_before_its_document_or_created_held_is_held_once_it_comes() {
    let (_simulated, served) = held_back();
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let state = |id: i32| served.when(id, |_| true, Timeout::Answer).state;
    let document = |id: i32| {
        request(
            0x0006,
            "office",
            vec![
                Attribute::new("job-id", vec![Value::Integer(id)]),
                Attribute::new("last-document", vec![Value::Boolean(true)]),
            ],
            Vec::new(),
            PAGE,
        )
    };
    let create = || {
        job_id(&served.ask(
            &alice(),
            &request(0x0005, "office", Vec::new(), Vec::new(), b""),
        ))
    };
    let (held, released) = (create(), create());
    for created in [held, released] {
        assert_eq!(served.ask(&alice(), &about(0x000C, created)).code, 0x0000);
        assert_eq!(state(created), State::Incoming);
    }
    assert_eq!(served.ask(&alice(), &about(0x000D, released)).code, 0x0000);
    for created in [held, released] {
        assert_eq!(served.ask(&alice(), &document(created)).code, 0x0000);
    }
    // Jobs are sent one at a time, the oldest first: the job released
    // waits its turn behind the first.
    let pending = |id: i32| matches!(state(id), State::Queued | State::Waiting(_));
    assert_eq!(state(held), State::Held { doubt: None });
    assert!(pending(released));
    // Held as it waits its turn in the queue, behind the first.
    assert_eq!(served.ask(&alice(), &about(0x000C, released)).code, 0x0000);
    assert_eq!(state(released), State::Held { doubt: None });
    let created_until = |value: &str| {
        let mut asked = print_job("office", PAGE);
        if let Some(group) = asked.groups.iter_mut().find(|group| group.tag == Tag::Job) {
            group.attributes.push(Attribute::new(
                "job-hold-until",
                vec![Value::keyword(value)],
            ));
        }
        served.ask(&alice(), &asked)
    };
    let indefinite = created_until("indefinite");
    assert_eq!(indefinite.code, 0x0000);
    assert_eq!(state(job_id(&indefinite)), State::Held { doubt: None });
    let evening = created_until("evening");
    assert_eq!(evening.code, 0x0001);
    assert!(common::value_of(&evening, Tag::Unsupported, "job-hold-until").is_some());
    assert!(pending(job_id(&evening)));
    // The first goes on being sent, and waiting for its busy printer.
    assert!(matches!(
        state(first),
        State::Queued | State::Waiting(_) | State::Sending
    ));
}
