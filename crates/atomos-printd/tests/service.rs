// SPDX-License-Identifier: Apache-2.0

//! The print service end to end (decision 0249, roadmap M12.72): a caller
//! on the service's socket, speaking IPP over HTTP as libcups and the print
//! dialogs' backend speak it, and the service printing onward over IPPS to
//! the IPP Everywhere simulator (`atomos_ipp_simulator`), which the
//! directory names by its own `ipps` URI, as it names a printer of the
//! local network.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle. The oracle of what reaches a printer is the simulator, whose
//! encoding of IPP is its own, written apart from `atomos-ipp`; the oracle
//! of what the journal says is the outcome's fields as decision 0249 and
//! research `print-service.md` section 5 name them.

mod common;

use std::fmt::Write as _;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use atomos_ipp::message::{self, Attribute, Message, Tag, Value};
use atomos_ipp_simulator::{self as simulator, Device, Faults};
use atomos_journal::Priority;
use atomos_journal::message::printd::{PRINT_JOB_TAKEN, PRINT_JOB_WAITING, PRINTER_KEY_CHANGED};
use atomos_printd::jobs::{Patience, State};
use atomos_printd::service::{Caller, Work, started};
use atomos_printd::serving;
use atomos_testkit::timeout::Timeout;

use common::{
    PAGE, QUICK, Served, alice, answered, caller, ended_as, job_id, no_thread, none_at_first,
    nowhere, outcomes, posted, print_job, request, status_message, value_of,
};

/// Verifies: REQ M12.72 (a caller with the print right prints a PDF over
/// IPPS to a printer of the device directory; the job printed for the
/// account the kernel named; its outcome on the journal). Technique: state
/// transition, the whole path queued -> sending -> printing -> completed.
/// Oracle: the simulator's record of the job; the outcome's fields.
#[test]
fn a_page_printed_by_an_account_with_the_right_reaches_its_printer_and_its_outcome_is_said() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
    assert!(simulated.wait_jobs(1, Timeout::Answer.duration()));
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
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
    let simulated =
        simulator::Printer::start_tls(Device::office(), faults, "localhost").expect("a printer");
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
    let simulated =
        simulator::Printer::start_tls(device, Faults::default(), "localhost").expect("a printer");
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
    let simulated =
        simulator::Printer::start_tls(device, Faults::default(), "localhost").expect("a printer");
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
    )
    .expect("a printer");
    // A job its printer took is asked after at once, then an hour on: it
    // stays printing until it is cancelled.
    let patience = Patience {
        following: Duration::from_hours(1),
        ..QUICK
    };
    let served = Served::office(&simulated, patience);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert!(simulated.wait_jobs(1, Timeout::Answer.duration()));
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
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
        simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
            .expect("a printer");
    let served = Served::office(&simulated, QUICK);
    simulated.presenting_another().expect("another key");
    let presented = simulated.fingerprint().expect("a key");
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0506);
    assert_eq!(
        status_message(&answer),
        format!(
            "the printer office's identity changed: it shows the key {presented}, not the one \
             confirmed for it, and nothing is printed to it until an administrator confirms its \
             key again"
        )
    );
    // Said as a warning naming the printer and the key it showed.
    let said = served.said();
    let changed = said.of(&PRINTER_KEY_CHANGED);
    assert_eq!(changed.len(), 1, "{said:?}");
    assert_eq!(changed[0].priority, Priority::Warning);
    assert!(
        changed[0].text.contains("printer office's ")
            && changed[0].text.contains(&presented.to_string()),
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
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
    // The queue's own UUID, the same for its name on every run.
    let uuid = printer("printer-uuid");
    assert!(
        uuid.as_ref()
            .and_then(Value::string)
            .is_some_and(|uuid| uuid.starts_with("urn:uuid:") && uuid.len() == 45),
        "{uuid:?}"
    );
    let again = served.ask(
        &alice(),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        value_of(&again, Tag::Printer, "printer-uuid").cloned(),
        uuid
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

/// Verifies: clarity rounds 26 and 37 (A37-7: the listing carries
/// printerraster's keyword and sentence for each printer) and the review of
/// printdevices of 2026-12-31 (findings 3, 4, 6 and 12; decision 3, a
/// printer whose key changed listed stopped and not accepting, the reason
/// in plain words), through CUPS-Get-Printers against the served
/// simulator: a printer is listed as it states itself, and a device that
/// answers no IPP -- a scanner, say -- is not listed at all. Technique:
/// equivalence partitioning of what a device states -- PDF and PWG Raster,
/// PWG Raster alone, PDF alone, PWG Raster in a type atomos does not
/// write, another key than the one confirmed, no IPP. Oracle:
/// `atomos_printer_raster::choose`'s keywords, RFC 8011's
/// `printer-state-reasons` and `printer-is-accepting-jobs`, the
/// coordinator's words.
#[test]
fn each_device_is_listed_as_it_states_itself_and_one_that_answers_no_ipp_is_not() {
    let started = |device: Device, faults: Faults| {
        simulator::Printer::start_tls(device, faults, "localhost").expect("a printer")
    };
    let office = started(Device::office(), Faults::default());
    let raster = started(
        Device::office().with_formats(&[simulator::PWG_RASTER]),
        Faults::default(),
    );
    let pdf = started(
        Device::office().with_formats(&["application/pdf"]),
        Faults::default(),
    );
    let adobe = started(
        Device::office()
            .with_formats(&[simulator::PWG_RASTER])
            .with_pwg_types(&["adobe-rgb_8"]),
        Faults::default(),
    );
    let mut changed = started(Device::office(), Faults::default());
    let scanner = started(
        Device::office(),
        Faults {
            not_ipp: true,
            ..Faults::default()
        },
    );
    let (printers, rights) = directory_of(&[
        ("office", &office),
        ("raster", &raster),
        ("pdf", &pdf),
        ("adobe", &adobe),
        ("changed", &changed),
        ("scanner", &scanner),
    ]);
    let served = Served::new(&printers, &rights, QUICK);
    changed.presenting_another().expect("another key");
    let presented = changed.fingerprint().expect("a key");
    let answer = served.ask(
        &alice(),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(answer.code, 0x0000);
    let each = listed(&answer);
    let names: Vec<&str> = each.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(names, ["office", "raster", "pdf", "adobe", "changed"]);
    let of = |name: &str| {
        each.iter()
            .find(|one| one.name == name)
            .unwrap_or_else(|| panic!("{name} listed"))
    };
    // PDF and PWG Raster: idle, taking jobs, nothing to say.
    assert_eq!(of("office").state, 3);
    assert_eq!(of("office").reasons, ["none"]);
    assert!(of("office").accepting);
    // PWG Raster alone: a raster atomos writes, so no reason of
    // printerraster's; held only until the service renders pages.
    assert!(
        of("raster")
            .reasons
            .iter()
            .all(|reason| !reason.starts_with("atomos-no-raster")),
        "{:?}",
        of("raster")
    );
    // PDF alone: no raster form, with printerraster's keyword and sentence.
    assert!(
        of("pdf")
            .reasons
            .contains(&"atomos-no-raster-format".to_owned()),
        "{:?}",
        of("pdf")
    );
    let sentence = atomos_printer_raster::choose(
        &atomos_printer_raster::Stated {
            formats: &["application/pdf".to_owned()],
            apple: &[],
            pwg: &[],
        },
        atomos_printer_raster::Mode::Monochrome,
    )
    .expect_err("unprintable")
    .to_string();
    assert_eq!(of("pdf").message.as_deref(), Some(sentence.as_str()));
    // PWG Raster only in a type atomos does not write.
    assert!(
        of("adobe")
            .reasons
            .contains(&"atomos-no-raster-type".to_owned()),
        "{:?}",
        of("adobe")
    );
    // Neither takes a job, nor is sent the PDF the one takes: stopped,
    // not accepting, and a Print-Job refused with the sentence.
    // The one takes PDF and is refused as not accepting; the other takes
    // raster alone and is refused its format, as develop's rule has it
    // until the service renders pages (07-printraster).
    for (name, simulated, code) in [("pdf", &pdf, 0x0506), ("adobe", &adobe, 0x040A)] {
        unprintable_refused_as_listed(&served, of(name), simulated, code);
    }
    // Its key changed: listed, stopped and taking no job, saying why.
    assert_eq!(of("changed").state, 5);
    assert!(!of("changed").accepting);
    assert_eq!(
        of("changed").message,
        Some(format!(
            "the printer changed's identity changed: it shows the key {presented}, not the one \
             confirmed for it, and nothing is printed to it until an administrator confirms its \
             key again"
        ))
    );
}

/// That `one`, a device no page is written for, is listed stopped and not
/// accepting, and that a Print-Job for it is refused as `code`, with its
/// listing's sentence, and sends `simulated` nothing.
fn unprintable_refused_as_listed(
    served: &Served,
    one: &Listed,
    simulated: &simulator::Printer,
    code: u16,
) {
    let name = one.name.as_str();
    assert_eq!(one.state, 5, "{name}");
    assert!(!one.accepting, "{name}");
    let refused = served.ask(&alice(), &print_job(name, PAGE));
    assert_eq!(refused.code, code, "{name}");
    assert_eq!(Some(status_message(&refused)), one.message, "{name}");
    assert_eq!(simulated.jobs(), [], "{name}");
}

/// The directory of printers and the rights of alice to each of
/// `devices`, each by its name at its simulator's address and key.
fn directory_of(devices: &[(&str, &simulator::Printer)]) -> (String, String) {
    let mut printers = String::new();
    let mut rights = String::new();
    for (name, simulated) in devices {
        let key = simulated.fingerprint().expect("a key");
        writeln!(printers, "{name} {} {key}", simulated.uri()).expect("written");
        writeln!(rights, "{name} alice").expect("written");
    }
    (printers, rights)
}

/// A printer as CUPS-Get-Printers lists it.
#[derive(Debug)]
struct Listed {
    /// Its name.
    name: String,
    /// Its state: 3 idle, 5 stopped.
    state: i32,
    /// Its state's reasons.
    reasons: Vec<String>,
    /// Whether it takes jobs.
    accepting: bool,
    /// What it says of its state, where it says something.
    message: Option<String>,
}

/// Each printer `answer` lists, in its order.
fn listed(answer: &Message) -> Vec<Listed> {
    answer
        .groups
        .iter()
        .filter(|group| group.tag == Tag::Printer)
        .map(|group| {
            let first = |name: &str| {
                group
                    .get(name)
                    .and_then(|attribute| attribute.values.first())
            };
            Listed {
                name: first("printer-name")
                    .and_then(Value::string)
                    .unwrap_or_default()
                    .to_owned(),
                state: first("printer-state")
                    .and_then(Value::number)
                    .unwrap_or_default(),
                reasons: group
                    .get("printer-state-reasons")
                    .map_or_else(Vec::new, |attribute| {
                        attribute
                            .values
                            .iter()
                            .filter_map(Value::string)
                            .map(str::to_owned)
                            .collect()
                    }),
                accepting: first("printer-is-accepting-jobs") == Some(&Value::Boolean(true)),
                message: first("printer-state-message")
                    .and_then(Value::string)
                    .map(str::to_owned),
            }
        })
        .collect()
}

/// Verifies: REQ M12.72 (a PPD asked is not found, which makes GTK's and
/// libcups's clients build a job's choices from IPP; HTTP's framing held
/// to RFC 9112). Technique: equivalence partitioning of methods and
/// content. Oracle: the statuses RFC 9110 names.
#[test]
fn a_ppd_is_not_found_and_what_is_no_ipp_request_is_refused_by_http() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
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
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
    let key = simulated.fingerprint().expect("a key");
    let patience = Patience {
        busy: Duration::from_millis(300),
        ..QUICK
    };
    // The directory names it where nothing listens.
    let nowhere = nowhere();
    let served = Served::new(
        &format!("office {} {key}\n", nowhere.uri),
        "office alice\n",
        patience,
    );
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0000, "{}", status_message(&answer));
    let job = served.over(job_id(&answer), Timeout::Answer);
    let State::Aborted(why) = &job.state else {
        panic!("not aborted: {job:?}");
    };
    assert!(
        why.starts_with(
            "its printer could not take it for as long as the service waits: the printer could \
             not be reached"
        ),
        "{why}"
    );
}

/// Verifies: the review of printdevices' rounds of 2027-01-01 (finding 1:
/// a printer's worker the machine starts no thread for frees its place
/// and leaves its job queued, said; it is no end of the service, and no
/// printer left without a worker for good). Technique: error guessing --
/// a machine that starts no thread once -- then the printer's next job.
/// Oracle: the job not over nor sent, the line said, and both jobs
/// completed once a worker runs.
#[test]
fn a_job_whose_worker_the_machine_cannot_start_waits_and_goes_with_the_next() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
    let served = Served::office(&simulated, QUICK).threaded(none_at_first);
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let said = served.said();
    assert!(
        said.of(&PRINT_JOB_WAITING).iter().any(|entry| {
            entry.priority == Priority::Warning
                && entry.text.starts_with(&format!(
                    "job {first} waits for the printer office: no thread could be started to send it: "
                ))
        }),
        "{said:?}"
    );
    assert!(
        served
            .service
            .jobs()
            .iter()
            .any(|job| job.id == first && job.state == State::Queued),
        "{:?}",
        served.service.jobs()
    );
    assert_eq!(simulated.jobs(), []);
    let second = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    for id in [first, second] {
        assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
    }
    assert!(simulated.wait_jobs(2, Timeout::Answer.duration()));
}

/// What the machine of [`another_then_none`] does while it is asked for
/// its first thread: a job asked on a connection of its own.
static MEANWHILE: Mutex<Option<Work>> = Mutex::new(None);

/// A machine that, asked for its first thread, first does what
/// [`MEANWHILE`] holds and then starts none, the work dropped unstarted;
/// every one after it starts.
fn another_then_none(work: Work) -> Result<(), std::io::Error> {
    let meanwhile = MEANWHILE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    match meanwhile {
        Some(meanwhile) => {
            meanwhile();
            drop(work);
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        }
        None => started(work),
    }
}

/// Verifies: the review of printdevices' rounds of 2027-01-01, its
/// second (finding 2: a job queued for a printer while the thread of the
/// printer's worker is asked for -- its place taken, so it starts none of
/// its own -- and that thread then not started, is said to wait as the
/// first is, and neither is left without a worker for good). Technique:
/// error guessing -- the second job asked between the place taken and
/// the thread refused. Oracle: both lines said, neither job sent, and
/// both completed at the service's next wake.
#[test]
fn a_job_queued_while_its_printer_s_worker_fails_to_start_waits_said_and_goes_at_the_wake() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
    let served = Served::office(&simulated, QUICK).threaded(another_then_none);
    let (asked, second) = mpsc::channel();
    let service = Arc::clone(&served.service);
    let sent = posted(&print_job("office", PAGE));
    *MEANWHILE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(move || {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let caller = alice();
        std::thread::spawn(move || serving::connection(&service, &caller, theirs, serving::QUIET));
        let (status, body) = answered(ours, &sent);
        assert_eq!(status, 200, "{body:?}");
        let _sent = asked.send(job_id(&message::read(&body).expect("an IPP answer")));
    }));
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let second = second
        .recv_timeout(Timeout::Answer.duration())
        .expect("the second job, asked meanwhile");
    let said = served.said();
    for id in [first, second] {
        assert!(
            said.of(&PRINT_JOB_WAITING).iter().any(|entry| {
                entry.priority == Priority::Warning
                    && entry.text.starts_with(&format!(
                        "job {id} waits for the printer office: no thread could be started to send it: "
                    ))
            }),
            "job {id}: {said:?}"
        );
    }
    let jobs = served.service.jobs();
    assert!(
        [first, second].iter().all(|id| jobs
            .iter()
            .any(|job| job.id == *id && job.state == State::Queued)),
        "{jobs:?}"
    );
    assert_eq!(simulated.jobs(), []);
    served.service.woken();
    for id in [first, second] {
        assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
    }
    assert!(simulated.wait_jobs(2, Timeout::Answer.duration()));
}

/// How many threads the machine of [`none_four_times`] was asked for.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// A machine that starts no thread the first four times it is asked, as
/// [`no_thread`] starts none, and every one after.
fn none_four_times(work: Work) -> Result<(), std::io::Error> {
    if ASKED.fetch_add(1, Ordering::SeqCst) < 4 {
        no_thread(work)
    } else {
        started(work)
    }
}

/// Verifies: the review of printdevices' rounds of 2027-01-01, its
/// third (finding 1: a job waiting for a worker no thread was started for
/// is said to wait once -- not again at each start that fails after it,
/// each connection's wake under the same pressure, whose repeats would
/// spend journald's bound of the unit's lines -- until a worker starts).
/// Technique: error guessing -- a machine that starts no thread four
/// times: the first job's, the second's, and two wakes in a row. Oracle:
/// each job's waiting line counted, and both completed once a thread is
/// started.
#[test]
fn a_job_waiting_for_a_thread_is_said_once_however_often_no_thread_starts() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
        .expect("a printer");
    let served = Served::office(&simulated, QUICK).threaded(none_four_times);
    let first = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let second = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    served.service.woken();
    served.service.woken();
    let times = |id: i32| {
        let said = served.said();
        let prefix = format!(
            "job {id} waits for the printer office: no thread could be started to send it: "
        );
        said.of(&PRINT_JOB_WAITING)
            .iter()
            .filter(|entry| entry.text.starts_with(&prefix))
            .count()
    };
    assert_eq!((times(first), times(second)), (1, 1), "{:?}", served.said());
    assert_eq!(simulated.jobs(), []);
    served.service.woken();
    for id in [first, second] {
        assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
    }
    assert!(simulated.wait_jobs(2, Timeout::Answer.duration()));
    assert_eq!((times(first), times(second)), (1, 1), "{:?}", served.said());
}
