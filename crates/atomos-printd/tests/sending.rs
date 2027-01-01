// SPDX-License-Identifier: Apache-2.0

//! A printer's worker (decision 0249, roadmap M12.72): a job sent again
//! while its printer cannot take it, and aborted, said, once what it needs
//! is gone -- its printer from the directory, its document, its printer's
//! confirmed key, its printer's address on the local networks, its
//! printer; a job its printer took
//! followed until its printer says it is over, cancelled there, or left
//! to its printer once followed as long as the service follows a job.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle; the oracle of what reaches a printer is the simulator.

mod common;

use std::time::Duration;

use atomos_ipp::message::{Attribute, Value};
use atomos_ipp_simulator::{self as simulator, Device, Faults};
use atomos_printd::jobs::{Patience, State, Wait};
use atomos_testkit::timeout::Timeout;

use common::{PAGE, QUICK, Served, alice, job_id, print_job, request};

/// A printer busy for every job sent: a job waits for it as long as the
/// test needs.
fn busy() -> Faults {
    Faults {
        busy_before_job: u32::MAX,
        ..Faults::default()
    }
}

/// The job `id` of `served` once it waits for its printer.
fn waiting(served: &Served, id: i32) {
    served.when(
        id,
        |job| matches!(job.state, State::Waiting(Wait::Busy)),
        Timeout::Answer,
    );
}

/// The reason the job `id` of `served` was aborted for, once it is.
fn aborted(served: &Served, id: i32) -> String {
    match served.over(id, Timeout::Answer).state {
        State::Aborted(why) => why,
        state => panic!("job {id} is {state:?}"),
    }
}

/// Verifies: M12.72 (a job held while its printer is busy, and aborted,
/// said, once its printer is no longer the directory's; a second job for
/// the printer waiting behind it, a job created beside them untouched).
/// Technique: state transition, waiting -> aborted. Oracle: the outcome's
/// reason.
#[test]
fn a_waiting_job_whose_printer_left_the_directory_is_aborted() {
    let simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    let served = Served::office(&simulated, QUICK);
    let created = job_id(&served.ask(
        &alice(),
        &request(0x0005, "office", Vec::new(), Vec::new(), b""),
    ));
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let second = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, first);
    served.printers("");
    let why = "the printer office is no longer the directory's".to_owned();
    assert_eq!(aborted(&served, first), why);
    assert_eq!(aborted(&served, second), why);
    assert_eq!(
        served.when(created, |_| true, Timeout::Answer).state,
        State::Incoming
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: M12.72 (a job whose document is gone while it waits is
/// aborted, said). Technique: fault injection. Oracle: the outcome's
/// reason.
#[test]
fn a_waiting_job_whose_document_is_gone_is_aborted() {
    let simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, id);
    std::fs::remove_file(served.spooled(id)).expect("the document removed");
    let why = aborted(&served, id);
    assert!(why.starts_with("its document could not be read: "), "{why}");
}

/// Verifies: decision 0249 and Q-487 (a printer that shows another key
/// than the one confirmed while a job waits for it is sent nothing: the
/// job is aborted, saying so). Technique: fault injection -- the printer's
/// key replaced. Oracle: the outcome's reason, and the simulator's jobs.
#[test]
fn a_waiting_job_whose_printer_now_shows_another_key_is_aborted() {
    let mut simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, id);
    simulated.presenting_another().expect("another key");
    let why = aborted(&served, id);
    assert!(
        why.starts_with("the printer office's identity changed: it shows the key SHA256:"),
        "{why}"
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: M12.75 (a printer whose address the directory moves outside
/// the local networks while a job waits for it is sent nothing: the job
/// is aborted, saying which printer and where). Technique: fault
/// injection -- the directory's address changed to the internet's. Oracle:
/// the outcome's reason, and the simulator's jobs.
#[test]
fn a_waiting_job_whose_printer_is_now_outside_the_local_networks_is_aborted() {
    let simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    // How the printer stands is taken anew at each look.
    let patience = Patience {
        fresh: Duration::ZERO,
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, id);
    let key = simulated.fingerprint().expect("a key");
    served.printers(&format!("office ipps://8.8.8.8/ipp/print {key}\n"));
    let why = aborted(&served, id);
    assert!(
        why.starts_with(
            "the printer office is at 8.8.8.8, none of which the print service reaches"
        ),
        "{why}"
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: decision 0249 as amended 2026-12-24 (a printer whose name the
/// directory gives in place of its address, and which resolves to nothing
/// while a job waits for it, keeps the job waiting, saying the name: a
/// name out of reach now is no refusal). Technique: fault injection -- the
/// directory's address changed to a name under `.invalid`, which never
/// resolves (RFC 6761 section 6.4). Oracle: the job's state and its
/// message, and the simulator's jobs.
#[test]
fn a_waiting_job_whose_printer_s_name_resolves_to_nothing_waits_saying_so() {
    let simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    // How the printer stands is taken anew at each look.
    let patience = Patience {
        fresh: Duration::ZERO,
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, id);
    let key = simulated.fingerprint().expect("a key");
    served.printers(&format!("office ipps://printer.invalid/ipp/print {key}\n"));
    let job = served.when(
        id,
        |job| matches!(job.state, State::Waiting(Wait::Unreachable)),
        Timeout::Answer,
    );
    let message = job.message.unwrap_or_default();
    assert!(
        message.contains("its name printer.invalid could not be resolved"),
        "{message}"
    );
    assert_eq!(simulated.jobs().len(), 0);
}

/// Verifies: M12.72 (a printer that stops answering while a job waits for
/// it is waited for as long as the service waits, then the job aborted,
/// said). Technique: state transition, waiting (busy) -> waiting
/// (unreachable) -> aborted. Oracle: the outcome's reason.
#[test]
fn a_waiting_job_whose_printer_stopped_answering_is_aborted_in_time() {
    let simulated =
        simulator::Printer::start_tls(Device::office(), busy(), "localhost").expect("a printer");
    let patience = Patience {
        busy: Duration::from_millis(300),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, id);
    // Its port is kept, so that no other test's printer answers there.
    let _kept = simulated.gone();
    let why = aborted(&served, id);
    assert!(
        why.starts_with("its printer could not take it for as long as the service waits: "),
        "{why}"
    );
}

/// Verifies: M12.72, REQ-PRINT-123 (a printer that answers no IPP to the
/// job sent may have taken it all the same: the job is never sent again by
/// guess, but held once the printer could not be asked for as long as the
/// service waits). Technique: fault injection. Oracle: the job's state,
/// and the simulator's jobs.
#[test]
fn a_job_for_a_printer_that_answers_no_ipp_is_held_never_sent_twice() {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            not_ipp: true,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    // Should the service take it for a printer away, it waits not long.
    let patience = Patience {
        busy: Duration::from_millis(300),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let job = served.when(
        id,
        |job| matches!(job.state, State::Held { .. }) || job.state.is_over(),
        Timeout::Answer,
    );
    assert_eq!(
        job.state,
        State::Held {
            doubt: Some(
                "could not be asked whether it printed it for as long as the service waits for \
                 a printer"
                    .to_owned()
            )
        }
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: M12.72 (a job cancelled at its printer by a person there is
/// over, said as cancelled there; a job its printer never ends is asked
/// after, and left to its printer once followed as long as the service
/// follows a job). Technique: state transition, printing -> aborted and
/// printing -> unfollowed. Oracle: the outcomes.
#[test]
fn a_job_its_printer_keeps_is_followed_until_cancelled_there_or_left_to_it() {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            printing: true,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    served.when(
        id,
        |job| matches!(job.state, State::Printing { .. }),
        Timeout::Answer,
    );
    simulated.cancel(1);
    assert_eq!(aborted(&served, id), "cancelled at its printer");
    let patience = Patience {
        followed: Duration::from_millis(300),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert_eq!(served.over(id, Timeout::Answer).state, State::Unfollowed);
    assert_eq!(simulated.jobs()[1].state, 5, "left printing at its printer");
}

/// Verifies: M12.72 (a job its owner cancels while it prints, its
/// printer no longer the directory's, is cancelled here, as nothing can
/// be asked of its printer). Technique: state transition, printing ->
/// cancelled. Oracle: the outcome.
#[test]
fn a_printing_job_cancelled_once_its_printer_left_the_directory_is_cancelled_here() {
    // A printer that keeps its jobs printing.
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            printing: true,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    // A job its printer took is asked after at once, then an hour on.
    let patience = Patience {
        following: Duration::from_hours(1),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    served.when(
        id,
        |job| matches!(job.state, State::Printing { .. }),
        Timeout::Answer,
    );
    served.printers("");
    let cancelled = served.ask(
        &alice(),
        &request(
            0x0008,
            "office",
            vec![Attribute::new("job-id", vec![Value::Integer(id)])],
            Vec::new(),
            b"",
        ),
    );
    // The printer gone from the directory, the request names no printer
    // of the service's; the job is the caller's all the same.
    assert_eq!(cancelled.code, 0x0000);
    assert_eq!(served.over(id, Timeout::Answer).state, State::Cancelled);
    assert_eq!(simulated.jobs()[0].state, 5, "its printer was not asked");
}

/// Verifies: decision 0249 (one job sent at a time, in the order they
/// came: a job queued behind one waiting for its busy printer is not sent
/// before it). Technique: state transition -- the first waiting, the
/// second queued. Oracle: the order the simulator took them in.
#[test]
fn jobs_are_sent_in_the_order_they_came_however_long_the_first_waits() {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            busy_before_job: 1,
            ..Faults::default()
        },
        "localhost",
    )
    .expect("a printer");
    let patience = Patience {
        first: Duration::from_millis(300),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    waiting(&served, first);
    let mut later = PAGE.to_vec();
    later.extend_from_slice(b"% the second\n");
    let second = job_id(&served.ask(&alice(), &print_job("office", &later)));
    assert_eq!(served.over(first, Timeout::Answer).state, State::Completed);
    assert_eq!(served.over(second, Timeout::Answer).state, State::Completed);
    let taken: Vec<Vec<u8>> = simulated
        .jobs()
        .into_iter()
        .map(|job| job.document)
        .collect();
    assert_eq!(taken, [PAGE.to_vec(), later]);
}
