// SPDX-License-Identifier: Apache-2.0

//! The print service end to end (decision 0249, roadmap M12.72): a caller
//! on the service's socket, speaking IPP over HTTP as libcups and the print
//! dialogs' backend speak it, and the service printing onward over IPPS to
//! the IPP Everywhere simulator (`atomos_testkit::ipp`), which a browse
//! finds as a printer of the local network would be found.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle. The oracle of what reaches a printer is the simulator, whose
//! encoding of IPP is its own, written apart from `atomos-ipp`; the oracle
//! of what the journal says is the outcome's fields as decision 0249 and
//! research `print-service.md` section 5 name them.

mod common;

use std::time::Duration;

use atomos_ipp::message::{Attribute, Tag, Value};
use atomos_journal::Priority;
use atomos_journal::message::printd::{PRINT_JOB_TAKEN, PRINT_JOB_WAITING, PRINTER_KEY_CHANGED};
use atomos_printd::jobs::{Patience, State};
use atomos_printd::service::Caller;
use atomos_testkit::ipp::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;

use common::{
    OFFICE, PAGE, QUICK, Served, alice, caller, ended_as, job_id, outcomes, print_job, request,
    status_message, value_of,
};

/// Verifies: REQ M12.72 (a caller with the print right prints a PDF over
/// IPPS to a printer of the device directory; the job printed for the
/// account the kernel named; its outcome on the journal). Technique: state
/// transition, the whole path queued -> sending -> printing -> completed.
/// Oracle: the simulator's record of the job; the outcome's fields.
#[test]
fn a_page_printed_by_an_account_with_the_right_reaches_its_printer_and_its_outcome_is_said() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0000, "{}", status_message(&answer));
    assert_eq!(answer.request, 7);
    let id = job_id(&answer);
    assert_eq!(
        value_of(&answer, Tag::Job, "job-uri").and_then(Value::string),
        Some(format!("ipp://localhost/jobs/{id}").as_str())
    );
    let job = served.over(id, Timeout::Answer);
    assert_eq!(job.state, State::Completed);
    assert!(simulated.wait_jobs(1, Timeout::Answer));
    let printed = &simulated.jobs()[0];
    assert_eq!(printed.document, PAGE);
    // The job is printed for the account the kernel named, never for the
    // name the request gave.
    assert_eq!(printed.values("copies"), Some(&["2".to_owned()][..]));
    let user = printed
        .operation
        .iter()
        .find(|(name, _)| name == "requesting-user-name")
        .map(|(_, values)| values.clone());
    assert_eq!(user, Some(vec!["alice".to_owned()]));
    assert_eq!(job.account, "alice");
    let said = served.said();
    // Its printer's taking it said first, by the number the printer gave
    // it, then its outcome, every value a field of its own.
    let names = said.said();
    let at = |name: &str| names.iter().position(|said| *said == name);
    assert!(
        at("print-job-taken").is_some() && at("print-job-taken") < at("print-job-over"),
        "{said:?}"
    );
    let taken = &said.of(&PRINT_JOB_TAKEN)[0];
    assert_eq!(taken.priority, Priority::Info);
    assert!(taken.text.starts_with(&format!("job {id} ")), "{taken:?}");
    assert!(
        taken.text.ends_with(&format!(" {}", printed.id)),
        "{taken:?}"
    );
    let over = outcomes(&said, id);
    let fields: Vec<(&str, &str)> = over[0]
        .fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let number = id.to_string();
    assert_eq!(
        fields,
        [
            ("ATOMOS_PRINT_JOB", number.as_str()),
            ("ATOMOS_PRINT_JOB_UUID", job.uuid.as_str()),
            ("ATOMOS_PRINT_USER", "alice"),
            ("ATOMOS_PRINTER", "office"),
            ("ATOMOS_PRINT_FORMAT", "application/pdf"),
            ("ATOMOS_PRINT_IMPRESSIONS", "1"),
            ("ATOMOS_PRINT_STATE", "completed"),
            ("ATOMOS_PRINT_REASON", "job-completed-successfully"),
        ]
    );
    // Its text is the outcome's line (Q-366).
    assert_eq!(over[0].text, atomos_printd::outcome::line(&job));
    assert!(job.uuid.starts_with("urn:uuid:"));
    // The document is kept no longer than the job.
    assert_eq!(
        std::fs::read_dir(served.directory.path().join("jobs"))
            .expect("the spool")
            .count(),
        0
    );
}

/// Verifies: REQ M12.72 (print rights as runtime data, Q-366: no right, no
/// job). Technique: equivalence partitioning (an account without a line,
/// a caller of no account). Oracle: `client-error-forbidden` and the
/// simulator, which no job reaches. A breaker of the security claim.
#[test]
fn a_caller_without_the_print_right_is_refused_and_nothing_reaches_the_printer() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let answer = served.ask(&caller(1001, "bob"), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0401);
    assert_eq!(
        status_message(&answer),
        "bob has no right to print to office"
    );
    let nobody = Caller {
        uid: 61_234,
        account: None,
    };
    let answer = served.ask(&nobody, &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0401);
    assert_eq!(
        status_message(&answer),
        "the caller is no account of this machine, and prints nothing"
    );
    // bob lists no printer, and has no default.
    let listed = served.ask(
        &caller(1001, "bob"),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(listed.code, 0x0000);
    assert_eq!(listed.group(Tag::Printer), None);
    let default = served.ask(
        &caller(1001, "bob"),
        &request(0x4001, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(default.code, 0x0406);
    assert_eq!(served.service.jobs(), []);
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: REQ M12.72 (the queue retries a busy printer). Technique:
/// state transition, queued -> waiting -> sending -> printing. Oracle: the
/// simulator, which answers busy twice and takes the third.
#[test]
fn a_busy_printer_is_waited_out_and_the_job_printed_after() {
    let faults = Faults {
        busy_before_job: 2,
        ..Faults::default()
    };
    let simulated = simulator::Printer::start_tls(Device::office(), faults, "localhost");
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let job = served.over(id, Timeout::Answer);
    assert_eq!(job.state, State::Completed);
    assert_eq!(job.attempts, 2);
    assert_eq!(simulated.jobs().len(), 1);
    let said = served.said();
    let waited = said.of(&PRINT_JOB_WAITING);
    assert!(
        waited
            .iter()
            .any(|entry| entry.text.starts_with(&format!("job {id} "))
                && entry.priority == Priority::Info),
        "{said:?}"
    );
}

/// Verifies: REQ M12.72 (a stopping printer: the job waits for a person
/// as long as the service's patience, then is aborted, said why).
/// Technique: state transition, queued -> waiting -> aborted. Oracle: the
/// job's state and its outcome's reason.
#[test]
fn a_stopped_printer_holds_its_job_until_the_service_s_patience_ends() {
    let device = Device::office().stopped(&["media-empty-error"]);
    let simulated = simulator::Printer::start_tls(device, Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    // A stopped printer is listed as it says it stands.
    let listed = served.ask(
        &alice(),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        value_of(&listed, Tag::Printer, "printer-state").and_then(Value::number),
        Some(5)
    );
    assert_eq!(
        value_of(&listed, Tag::Printer, "printer-state-reasons").and_then(Value::string),
        Some("media-empty-error")
    );
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let job = served.over(id, Timeout::Answer);
    let State::Aborted(why) = &job.state else {
        panic!("not aborted: {job:?}");
    };
    assert!(
        why.starts_with("its printer could not take it for as long as the service waits: "),
        "{why}"
    );
    assert!(job.attempts >= 1);
    assert_eq!(simulated.jobs(), []);
    assert_eq!(ended_as(&served.said(), id), "aborted");
}

/// Verifies: REQ M12.72 and 07-printraster's precondition (a printer that
/// takes no PDF is refused with the reason said, a named state of the
/// service until M12.74). Technique: equivalence partitioning of the
/// printer's formats. Oracle: `client-error-document-format-not-supported`
/// and the printer's listing, which says the same.
#[test]
fn a_printer_that_takes_no_pdf_is_refused_saying_why() {
    let device = Device::office().with_formats(&["image/pwg-raster", "image/jpeg"]);
    let simulated = simulator::Printer::start_tls(device, Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x040A);
    let why = "the printer takes no PDF, only image/pwg-raster, image/jpeg, and the print service \
               does not render pages for it yet";
    assert_eq!(status_message(&answer), why);
    let listed = served.ask(
        &alice(),
        &request(0x000B, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        value_of(&listed, Tag::Printer, "printer-state-message").and_then(Value::string),
        Some(why)
    );
    assert_eq!(
        value_of(&listed, Tag::Printer, "printer-is-accepting-jobs"),
        Some(&Value::Boolean(false))
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: REQ M12.72 (a job cancelled by its owner; another's jobs
/// neither seen nor cancelled). Technique: state transition, printing ->
/// cancelled, and incoming -> cancelled. Oracle: the simulator's record of
/// the job, cancelled at the printer (state 7).
#[test]
fn a_job_its_owner_cancels_is_cancelled_at_its_printer_and_nobody_else_s() {
    // A printer that keeps its jobs printing until they are cancelled.
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            printing: true,
            ..Faults::default()
        },
        "localhost",
    );
    // A job its printer took is asked after at once, then an hour on: it
    // stays printing until it is cancelled.
    let patience = Patience {
        following: Duration::from_hours(1),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert!(simulated.wait_jobs(1, Timeout::Answer));
    let cancel = |who: &Caller| {
        served.ask(
            who,
            &request(
                0x0008,
                "office",
                vec![Attribute::new("job-id", vec![Value::Integer(id)])],
                Vec::new(),
                b"",
            ),
        )
    };
    // bob neither sees alice's job nor cancels it.
    assert_eq!(cancel(&caller(1001, "bob")).code, 0x0406);
    let listed = served.ask(
        &caller(1001, "bob"),
        &request(0x000A, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(listed.group(Tag::Job), None);
    // Its printer took it before it is cancelled.
    served.when(
        id,
        |job| matches!(job.state, State::Printing { .. }),
        Timeout::Answer,
    );
    assert_eq!(cancel(&alice()).code, 0x0000);
    let job = served.over(id, Timeout::Answer);
    assert_eq!(job.state, State::Cancelled);
    assert_eq!(simulated.jobs()[0].state, 7);
    // A job over is cancelled no more.
    assert_eq!(cancel(&alice()).code, 0x0404);
    // A job made by Create-Job, its document not sent, is cancelled here.
    let created = served.ask(
        &alice(),
        &request(0x0005, "office", Vec::new(), Vec::new(), b""),
    );
    let made = job_id(&created);
    assert_eq!(
        value_of(&created, Tag::Job, "job-state").and_then(Value::number),
        Some(4)
    );
    let cancelled = served.ask(
        &alice(),
        &request(
            0x0008,
            "office",
            vec![Attribute::new("job-id", vec![Value::Integer(made)])],
            Vec::new(),
            b"",
        ),
    );
    assert_eq!(cancelled.code, 0x0000);
    assert_eq!(served.over(made, Timeout::Answer).state, State::Cancelled);
}

/// Verifies: REQ M12.72 (libcups's way of printing: Create-Job, then the
/// document by Send-Document, the last). Technique: state transition,
/// incoming -> queued -> completed. Oracle: the simulator's record.
#[test]
fn a_job_created_then_sent_its_document_is_printed_as_lp_prints() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(
        &alice(),
        &request(0x0005, "office", Vec::new(), Vec::new(), b""),
    ));
    let send = |last: Option<bool>, document: &[u8]| {
        let mut more = vec![Attribute::new("job-id", vec![Value::Integer(id)])];
        more.extend(last.map(|last| Attribute::new("last-document", vec![Value::Boolean(last)])));
        served.ask(
            &alice(),
            &request(0x0006, "office", more, Vec::new(), document),
        )
    };
    // A job holds one document, the last, and a request says whether its
    // document is (RFC 8011 section 4.3.1).
    assert_eq!(send(Some(false), PAGE).code, 0x0509);
    assert_eq!(send(None, PAGE).code, 0x0400);
    assert_eq!(send(Some(true), PAGE).code, 0x0000);
    assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
    assert_eq!(simulated.jobs()[0].document, PAGE);
    // Its document is sent once.
    assert_eq!(send(Some(true), PAGE).code, 0x0404);
}

/// Verifies: REQ M12.72 (only PDF is printed, before 07-printraster).
/// Technique: equivalence partitioning of the document: a format named
/// that is none, and bytes that are no PDF under PDF's or no name.
/// Oracle: `client-error-document-format-not-supported`, nothing kept.
#[test]
fn a_document_that_is_no_pdf_is_refused_and_nothing_kept() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let jpeg = request(
        0x0002,
        "office",
        vec![Attribute::new(
            "document-format",
            vec![Value::MimeMediaType("image/jpeg".to_owned())],
        )],
        Vec::new(),
        b"\xff\xd8\xff",
    );
    let answer = served.ask(&alice(), &jpeg);
    assert_eq!(answer.code, 0x040A);
    assert_eq!(
        status_message(&answer),
        "the service prints PDF, and the document is image/jpeg"
    );
    let answer = served.ask(
        &alice(),
        &request(0x0002, "office", Vec::new(), Vec::new(), b"plain text"),
    );
    assert_eq!(answer.code, 0x040A);
    assert_eq!(status_message(&answer), "the document is no PDF");
    assert_eq!(served.service.jobs(), []);
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: REQ M12.72 / decision 0249 (the printer taken by the key
/// confirmed and by nothing else). Technique: error guessing, an impostor
/// at the printer's address. Oracle: `server-error-not-accepting-jobs`,
/// the reason said with the key shown, and no job at the printer. A
/// breaker of the security claim.
#[test]
fn a_printer_showing_another_key_than_the_one_confirmed_is_sent_nothing() {
    let mut simulated =
        simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    simulated.presenting_another();
    let presented = simulated.fingerprint().expect("a key");
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0506);
    assert_eq!(
        status_message(&answer),
        format!(
            "the printer shows the key {presented}, not the one confirmed for it: it is not \
             printed to until its key is confirmed again"
        )
    );
    // Said as a warning naming the printer and the key it showed.
    let said = served.said();
    let changed = said.of(&PRINTER_KEY_CHANGED);
    assert_eq!(changed.len(), 1, "{said:?}");
    assert_eq!(changed[0].priority, Priority::Warning);
    assert!(
        changed[0].text.contains(" office ") && changed[0].text.contains(&presented.to_string()),
        "{said:?}"
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: REQ M12.72 (the CUPS subset libcups's clients list printers
/// by: CUPS-Get-Printers, CUPS-Get-Default, `printer-type`,
/// `auth-info-required`, `localhost` URIs). Technique: specification-based,
/// CUPS's Implementation of IPP. Oracle: the attributes' values that
/// document names.
#[test]
fn libcups_lists_the_printers_it_may_print_to_and_its_default_as_cups_names_them() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let listed = served.ask(
        &alice(),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(listed.code, 0x0000);
    let printer = |name: &str| value_of(&listed, Tag::Printer, name).cloned();
    assert_eq!(printer("printer-name"), Some(Value::name("office")));
    assert_eq!(
        printer("printer-uri-supported"),
        Some(Value::Uri("ipp://localhost/printers/office".to_owned()))
    );
    assert_eq!(printer("auth-info-required"), Some(Value::keyword("none")));
    assert_eq!(
        printer("printer-uuid"),
        Some(Value::Uri(format!("urn:uuid:{OFFICE}")))
    );
    // Black and white, colour, duplex, copies, the default, not shared:
    // cups_ptype_t's bits 0x4, 0x8, 0x10, 0x40, 0x20000 and 0x200000.
    assert_eq!(printer("printer-type"), Some(Value::Enum(0x0022_005C)));
    assert_eq!(
        printer("printer-is-accepting-jobs"),
        Some(Value::Boolean(true))
    );
    assert_eq!(
        printer("printer-make-and-model"),
        Some(Value::text("Simulated Laser 1"))
    );
    assert_eq!(
        printer("media-default"),
        Some(Value::keyword("iso_a4_210x297mm"))
    );
    assert_eq!(printer("copies-supported"), Some(Value::Range(1, 99)));
    let default = served.ask(
        &alice(),
        &request(0x4001, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        value_of(&default, Tag::Printer, "printer-name"),
        Some(&Value::name("office"))
    );
    // What is asked for, alone.
    let asked = served.ask(
        &alice(),
        &request(
            0x000B,
            "office",
            vec![Attribute::new(
                "requested-attributes",
                vec![
                    Value::keyword("printer-name"),
                    Value::keyword("printer-state"),
                ],
            )],
            Vec::new(),
            b"",
        ),
    );
    let names: Vec<&str> = asked
        .group(Tag::Printer)
        .expect("a printer")
        .attributes
        .iter()
        .map(|attribute| attribute.name.as_str())
        .collect();
    assert_eq!(names, ["printer-name", "printer-state"]);
}

/// Verifies: REQ M12.72 (a PPD asked is not found, which makes GTK's and
/// libcups's clients build a job's choices from IPP; HTTP's framing held
/// to RFC 9112). Technique: equivalence partitioning of methods and
/// content. Oracle: the statuses RFC 9110 names.
#[test]
fn a_ppd_is_not_found_and_what_is_no_ipp_request_is_refused_by_http() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let (status, _) = served.http(
        &alice(),
        b"GET /printers/office.ppd HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(status, 404);
    let (status, _) = served.http(&alice(), b"DELETE / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(status, 405);
    let (status, _) = served.http(
        &alice(),
        b"POST / HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi",
    );
    assert_eq!(status, 415);
    let (status, _) = served.http(
        &alice(),
        b"POST / HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: 3\r\n\r\nnot",
    );
    assert_eq!(status, 400);
    let (status, _) = served.http(&alice(), b"POST / HTTP/2.0\r\n\r\n");
    assert_eq!(status, 505);
}

/// Verifies: REQ M12.72 (a printer away is waited for, a job not lost to
/// a printer switched off). Technique: state transition, queued ->
/// waiting (unreachable) -> aborted. Oracle: the job's outcome, said.
#[test]
fn a_job_for_a_printer_that_does_not_answer_waits_then_is_aborted_said() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let key = simulated.fingerprint().expect("a key");
    let patience = Patience {
        busy: Duration::from_millis(300),
        ..QUICK
    };
    // The directory names it, and no browse finds it.
    let served = Served::new(
        &format!("office {OFFICE} {key}\n"),
        "office alice\n",
        Vec::new(),
        patience,
    );
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0000, "{}", status_message(&answer));
    let job = served.over(job_id(&answer), Timeout::Answer);
    let State::Aborted(why) = &job.state else {
        panic!("not aborted: {job:?}");
    };
    assert!(
        why.ends_with(
            "the printer does not answer on the local network: it may be off, or elsewhere"
        ),
        "{why}"
    );
}
