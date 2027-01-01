// SPDX-License-Identifier: Apache-2.0

//! What the print service answers to each kind of request (RFC 8011,
//! decision 0249, roadmap M12.72): a request it cannot take refused by the
//! status IPP names for it; a job's attributes and the lists of jobs as a
//! client asks for them; the service's bounds -- jobs held, jobs kept,
//! a document's length; and its files -- the directory's two and its spool
//! -- where they cannot be read or written.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle; the oracle of a status is RFC 8011 section 13.1.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_ipp::message::{Attribute, Message, Tag, Value, Version};
use atomos_journal::message::Message as Said;
use atomos_journal::message::printd::{
    PRINT_DIRECTORY_UNREAD, PRINT_DOCUMENT_NOT_REMOVED, PRINT_REQUEST_FAILED, PRINTERS_NOT_BROWSED,
};
use atomos_journal::{Priority, Recording};
use atomos_printd::jobs::State;
use atomos_printd::outcome;
use atomos_printd::printers::Network;
use atomos_printd::service::{KEPT_OVER, MOST_JOBS_AN_ACCOUNT, Places, Service};
use atomos_testkit::ipp::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;

use common::{
    Journal, OFFICE, PAGE, QUICK, Served, alice, ended_as, field, job_id, outcomes, print_job,
    request, status_message, value_of,
};

/// The texts of the entries of `message` that `said` holds, each asserted
/// said at `priority`.
fn texts(said: &Recording, message: &Said, priority: Priority) -> Vec<String> {
    said.of(message)
        .into_iter()
        .map(|entry| {
            assert_eq!(entry.priority, priority, "{entry:?}");
            entry.text.clone()
        })
        .collect()
}

/// A request of `code` for the office printer, its operation attributes
/// `more` after the printer's URI.
fn asked(code: u16, more: Vec<Attribute>) -> Message {
    request(code, "office", more, Vec::new(), b"")
}

/// The attribute `name` holding `value`.
fn attribute(name: &str, value: Value) -> Attribute {
    Attribute::new(name, vec![value])
}

/// The names of the job attributes of each job `answer` lists.
fn job_names(answer: &Message) -> Vec<Vec<String>> {
    answer
        .groups
        .iter()
        .filter(|group| group.tag == Tag::Job)
        .map(|group| {
            group
                .attributes
                .iter()
                .map(|attribute| attribute.name.clone())
                .collect()
        })
        .collect()
}

/// Verifies: RFC 8011 sections 4.1.1, 4.1.4, 4.1.8 and 4.2 (a request
/// numbered 0, one of a version the service does not speak, one without
/// its operation attributes, its charset and language not first, another
/// charset, an operation the service does not answer, no target, another
/// printer's target, no job named). Technique: equivalence partitioning
/// of what a request gets wrong. Oracle: RFC 8011's statuses.
#[test]
fn a_request_the_service_cannot_take_is_refused_by_ipp_s_status() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let code = |request: &Message| served.ask(&alice(), request).code;
    let mut zero = asked(0x000B, Vec::new());
    zero.request = 0;
    assert_eq!(code(&zero), 0x0400);
    let mut version = asked(0x000B, Vec::new());
    version.version = Version { major: 3, minor: 0 };
    assert_eq!(code(&version), 0x0503);
    let mut bare = asked(0x000B, Vec::new());
    bare.groups.clear();
    assert_eq!(code(&bare), 0x0400);
    let mut swapped = asked(0x000B, Vec::new());
    swapped.groups[0].attributes.swap(0, 1);
    assert_eq!(code(&swapped), 0x0400);
    let mut latin = asked(0x000B, Vec::new());
    latin.groups[0].attributes[0] = attribute(
        "attributes-charset",
        Value::Charset("iso-8859-1".to_owned()),
    );
    assert_eq!(code(&latin), 0x040D);
    assert_eq!(code(&asked(0x0010, Vec::new())), 0x0501);
    let mut untargeted = asked(0x000B, Vec::new());
    untargeted.groups[0].attributes.remove(2);
    let answer = served.ask(&alice(), &untargeted);
    assert_eq!(
        (answer.code, status_message(&answer)),
        (0x0400, "the request names no printer-uri".to_owned())
    );
    let mut elsewhere = asked(0x000B, Vec::new());
    elsewhere.groups[0].attributes[2] = attribute(
        "printer-uri",
        Value::Uri("ipp://localhost/ipp/print".to_owned()),
    );
    assert_eq!(code(&elsewhere), 0x0406);
    let answer = served.ask(
        &alice(),
        &request(0x000B, "lab", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        (answer.code, status_message(&answer)),
        (0x0406, "there is no printer lab".to_owned())
    );
    let answer = served.ask(&alice(), &asked(0x0009, Vec::new()));
    assert_eq!(
        (answer.code, status_message(&answer)),
        (0x0400, "the request names no job".to_owned())
    );
    assert_eq!(simulated.jobs(), []);
}

/// Verifies: RFC 8011 sections 4.2.3, 4.3.1 and 3.1.7 (Validate-Job
/// answered as Print-Job would be, nothing queued; an attribute the
/// service does not honour ignored and said; a value the printer does not
/// support refused; Send-Document's format and its last-document held to).
/// Technique: equivalence partitioning. Oracle: RFC 8011's statuses and
/// its unsupported-attributes group.
#[test]
fn a_job_is_validated_its_unhonoured_attributes_said_and_its_document_s_format_held() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let pdf = attribute(
        "document-format",
        Value::MimeMediaType("application/pdf".to_owned()),
    );
    let valid = served.ask(&alice(), &asked(0x0004, vec![pdf.clone()]));
    assert_eq!(valid.code, 0x0000);
    let finishing = vec![
        attribute("finishings", Value::Enum(4)),
        attribute("sides", Value::keyword("two-sided-long-edge")),
    ];
    let ignored = served.ask(
        &alice(),
        &request(0x0004, "office", vec![pdf.clone()], finishing, b""),
    );
    assert_eq!(ignored.code, 0x0001);
    assert_eq!(
        ignored
            .group(Tag::Unsupported)
            .map(|group| group.attributes.len()),
        Some(1)
    );
    let unsupported = served.ask(
        &alice(),
        &request(
            0x0004,
            "office",
            vec![pdf.clone()],
            vec![attribute("media", Value::keyword("iso_a0_841x1189mm"))],
            b"",
        ),
    );
    assert_eq!(unsupported.code, 0x040B);
    assert_eq!(served.service.jobs(), [], "validated, nothing held");
    // Printed, the attribute ignored is said as it was validated; a
    // document shorter than PDF's header is no PDF.
    let printed = served.ask(
        &alice(),
        &request(
            0x0002,
            "office",
            vec![pdf.clone()],
            vec![attribute("finishings", Value::Enum(4))],
            PAGE,
        ),
    );
    assert_eq!(printed.code, 0x0001);
    let short = served.ask(
        &alice(),
        &request(0x0002, "office", vec![pdf.clone()], Vec::new(), b"%PD"),
    );
    assert_eq!(
        (short.code, status_message(&short)),
        (0x040A, "the document is no PDF".to_owned())
    );
    // Created, then sent a document of another format, or one that says
    // not whether it is the last.
    let id = job_id(&served.ask(&alice(), &asked(0x0005, Vec::new())));
    let send = |more: Vec<Attribute>| {
        let mut all = vec![attribute("job-id", Value::Integer(id))];
        all.extend(more);
        served.ask(&alice(), &request(0x0006, "office", all, Vec::new(), PAGE))
    };
    let jpeg = send(vec![
        attribute("last-document", Value::Boolean(true)),
        attribute(
            "document-format",
            Value::MimeMediaType("image/jpeg".to_owned()),
        ),
    ]);
    assert_eq!(
        (jpeg.code, status_message(&jpeg)),
        (
            0x040A,
            "the service prints PDF, and the document is image/jpeg".to_owned()
        )
    );
    assert_eq!(
        send(vec![attribute("last-document", Value::Integer(1))]).code,
        0x0400
    );
    assert_eq!(
        send(vec![attribute("last-document", Value::Boolean(true)), pdf]).code,
        0x0000
    );
    assert_eq!(served.over(id, Timeout::Answer).state, State::Completed);
}

/// Verifies: RFC 8011 sections 4.2.6 and 4.3.4 (Get-Jobs' which-jobs, its
/// printer, the user it narrows to, and the attributes named; a job named
/// by its URI; the job's message, impressions and times; the printer's
/// count of jobs queued). Technique: equivalence partitioning. Oracle:
/// the attributes RFC 8011 names for each.
#[test]
fn jobs_are_listed_and_described_as_a_client_asks_for_them() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let done = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    assert_eq!(served.over(done, Timeout::Answer).state, State::Completed);
    let waiting = job_id(&served.ask(&alice(), &asked(0x0005, Vec::new())));
    let listed = |more: Vec<Attribute>| served.ask(&alice(), &asked(0x000A, more));
    // Not completed, by default: the created job, its number and URI alone.
    assert_eq!(
        job_names(&listed(Vec::new())),
        [vec!["job-id".to_owned(), "job-uri".to_owned()]]
    );
    let which = |which: &str| attribute("which-jobs", Value::keyword(which));
    let state = attribute("requested-attributes", Value::keyword("job-state"));
    assert_eq!(
        job_names(&listed(vec![which("completed"), state.clone()])),
        [vec!["job-state".to_owned()]]
    );
    assert_eq!(job_names(&listed(vec![which("all")])).len(), 2);
    // Narrowed to the user the request names: none of the caller's for
    // another, the caller's own for its account.
    let narrowed = |user: &str| {
        let mut asking = asked(0x000A, vec![attribute("my-jobs", Value::Boolean(true))]);
        for named in &mut asking.groups[0].attributes {
            if named.name == "requesting-user-name" {
                named.values = vec![Value::name(user)];
            }
        }
        job_names(&served.ask(&alice(), &asking)).len()
    };
    assert_eq!(narrowed("bob"), 0);
    assert_eq!(narrowed("alice"), 1);
    // Another printer's jobs: none.
    let lab = served.ask(
        &alice(),
        &request(0x000A, "lab", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(job_names(&lab), Vec::<Vec<String>>::new());
    // A job by its URI, every attribute.
    let described = served.ask(
        &alice(),
        &asked(
            0x0009,
            vec![attribute(
                "job-uri",
                Value::Uri(format!("ipp://localhost/jobs/{done}")),
            )],
        ),
    );
    assert_eq!(
        value_of(&described, Tag::Job, "job-impressions-completed"),
        Some(&Value::Integer(1))
    );
    for name in [
        "time-at-creation",
        "time-at-processing",
        "time-at-completed",
    ] {
        assert!(
            matches!(value_of(&described, Tag::Job, name), Some(Value::Integer(at)) if *at >= 1),
            "{name}"
        );
    }
    let filtered = served.ask(
        &alice(),
        &asked(
            0x0009,
            vec![attribute("job-id", Value::Integer(done)), state],
        ),
    );
    assert_eq!(job_names(&filtered), [vec!["job-state".to_owned()]]);
    // The created job is queued at its printer, and not processed yet.
    let printer = served.ask(&alice(), &asked(0x000B, Vec::new()));
    assert_eq!(
        value_of(&printer, Tag::Printer, "queued-job-count"),
        Some(&Value::Integer(1))
    );
    let created = served.ask(
        &alice(),
        &asked(0x0009, vec![attribute("job-id", Value::Integer(waiting))]),
    );
    assert_eq!(
        value_of(&created, Tag::Job, "time-at-processing"),
        Some(&Value::OutOfBand(atomos_ipp::message::OutOfBand::NoValue))
    );
}

/// Verifies: M12.72.
///
/// A job aborted said with why, to its owner as the
/// job's message and on the journal. Technique: state transition,
/// printing -> aborted at the printer. Oracle: the simulator's abort, and
/// RFC 8011's job-state-message.
#[test]
fn a_job_its_printer_aborts_is_aborted_and_says_why() {
    let simulated = simulator::Printer::start_tls(
        Device::office(),
        Faults {
            abort: true,
            ..Faults::default()
        },
        "localhost",
    );
    let served = Served::office(&simulated, QUICK);
    let id = job_id(&served.ask(&alice(), &print_job("office", PAGE)));
    let why = "its printer aborted it: document-format-error";
    assert_eq!(
        served.over(id, Timeout::Answer).state,
        State::Aborted(why.to_owned())
    );
    let described = served.ask(
        &alice(),
        &asked(0x0009, vec![attribute("job-id", Value::Integer(id))]),
    );
    assert_eq!(
        value_of(&described, Tag::Job, "job-state-message"),
        Some(&Value::text(why))
    );
    // On the journal, aborted, with why.
    let said = served.said();
    let over = outcomes(&said, id);
    assert_eq!(over.len(), 1, "{said:?}");
    assert_eq!(field(over[0], &outcome::STATE), Some("aborted"));
    assert_eq!(field(over[0], &outcome::REASON), Some(why));
}

/// Verifies: M12.72.
///
/// The service's bounds: the jobs one account holds, the
/// jobs over it keeps, the longest document. Technique: boundary value
/// analysis. Oracle: RFC 8011's server-error-too-many-jobs and
/// client-error-request-entity-too-large, and the jobs forgotten.
#[test]
fn the_service_holds_jobs_and_documents_within_its_bounds() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let create = || served.ask(&alice(), &asked(0x0005, Vec::new()));
    let created: Vec<i32> = (0..MOST_JOBS_AN_ACCOUNT)
        .map(|_| job_id(&create()))
        .collect();
    assert_eq!(create().code, 0x050B);
    // Each cancelled, it is over; the oldest over past the bound forgotten.
    let cancel = |id: i32| {
        served.ask(
            &alice(),
            &asked(0x0008, vec![attribute("job-id", Value::Integer(id))]),
        )
    };
    for id in &created {
        assert_eq!(cancel(*id).code, 0x0000);
    }
    assert_eq!(
        cancel(created[0]).code,
        0x0404,
        "a job over is cancelled no more"
    );
    for _ in 0..KEPT_OVER {
        let id = job_id(&create());
        assert_eq!(cancel(id).code, 0x0000);
    }
    // Forgotten as a job is admitted: the last cancelled is kept beside.
    assert_eq!(served.service.jobs().len(), KEPT_OVER + 1);
    assert!(!served.service.jobs().iter().any(|job| job.id == created[0]));
    // A document past the places' longest: refused, nothing kept.
    let mut long = PAGE.to_vec();
    long.resize(1024 * 1024 + 1, b' ');
    let answer = served.ask(&alice(), &print_job("office", &long));
    assert_eq!(
        (answer.code, status_message(&answer)),
        (
            0x0408,
            "the document is longer than the service takes".to_owned()
        )
    );
    assert_eq!(
        std::fs::read_dir(served.directory.path().join("jobs"))
            .expect("the spool")
            .count(),
        0
    );
    // One of the longest exactly is kept, and printed.
    long.truncate(1024 * 1024);
    let kept = served.ask(&alice(), &print_job("office", &long));
    assert_eq!(kept.code, 0x0000);
    assert_eq!(
        served.over(job_id(&kept), Timeout::Answer).state,
        State::Completed
    );
}

/// Verifies: §6 and M12.72 (a directory file that cannot be read, or does
/// not read, serves no printer and is said; a spool that cannot be written
/// to keeps no document and is said; a network that cannot be asked finds
/// no printer and is said). Technique: fault injection. Oracle: RFC 8011's
/// server-error-internal-error, and the lines said.
#[test]
fn files_that_cannot_be_read_or_written_and_a_network_not_asked_are_said() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let directory = served.directory.path();
    let key = simulated.fingerprint().expect("a key");
    // Each said as an error naming the file.
    let refused = |what: &str| {
        let answer = served.ask(&alice(), &asked(0x000B, Vec::new()));
        assert_eq!(answer.code, 0x0500, "{what}");
        let unread = texts(&served.said(), &PRINT_DIRECTORY_UNREAD, Priority::Error);
        let path = directory.join(what).display().to_string();
        assert!(
            unread.last().is_some_and(|text| text.starts_with(&path)),
            "{what}: {unread:?}"
        );
    };
    for (file, broken) in [("printers", "office\n"), ("rights", "office\n")] {
        let path = directory.join(file);
        let kept = std::fs::read(&path).expect("the file");
        std::fs::write(&path, broken).expect("broken");
        refused(file);
        std::fs::remove_file(&path).expect("removed");
        std::fs::create_dir(&path).expect("a directory in its place");
        refused(file);
        std::fs::remove_dir(&path).expect("removed");
        std::fs::write(&path, kept).expect("kept again");
    }
    // The spool gone: the document cannot be kept.
    std::fs::remove_dir(directory.join("jobs")).expect("the spool removed");
    let answer = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(answer.code, 0x0500);
    let failed = texts(&served.said(), &PRINT_REQUEST_FAILED, Priority::Error);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert!(
        failed[0].starts_with(&format!("{}: ", status_message(&answer))),
        "{failed:?}"
    );
    // A network asked where no browse may send: said, and no printer found.
    let unasked = Served::with(
        Box::new(Network::at(
            (Ipv4Addr::BROADCAST, 5353).into(),
            Duration::from_millis(100),
        )),
        &format!("office {OFFICE} {key}\n"),
        "office alice\n",
        QUICK,
    );
    let answer = unasked.ask(&alice(), &asked(0x000B, Vec::new()));
    assert_eq!(answer.code, 0x0000);
    let said = unasked.said();
    assert_eq!(
        said.said().first(),
        Some(&"printers-not-browsed"),
        "{said:?}"
    );
    // At the warning level, with the cause.
    let unbrowsed = texts(&said, &PRINTERS_NOT_BROWSED, Priority::Warning);
    assert!(unbrowsed[0].contains(": "), "{unbrowsed:?}");
    // A network where nothing answers: nothing found, nothing said.
    let quiet = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
    let found = Served::with(
        Box::new(Network::at(
            quiet.local_addr().expect("its address"),
            Duration::from_millis(100),
        )),
        &format!("office {OFFICE} {key}\n"),
        "office alice\n",
        QUICK,
    );
    assert_eq!(found.ask(&alice(), &asked(0x000B, Vec::new())).code, 0x0000);
    assert_eq!(found.said(), Recording::default());
}

/// Verifies: M12.72.
///
/// Documents a run before this one left are removed as
/// the service starts; one that cannot be is said. Technique: fault
/// injection -- a directory where a document would be. Oracle: the spool
/// emptied, and the line said.
#[test]
fn the_service_starts_with_its_spool_emptied() {
    let directory = tempfile::tempdir().expect("a directory");
    let spool = directory.path().join("jobs");
    std::fs::create_dir(&spool).expect("the spool");
    std::fs::write(spool.join("3"), PAGE).expect("a document left");
    std::fs::create_dir(spool.join("4")).expect("a directory left");
    let journal = Journal::default();
    let service = Service::new(
        Box::new(Network::default()),
        Places {
            printers: directory.path().join("printers"),
            rights: directory.path().join("rights"),
            spool: spool.clone(),
            longest: 1024,
            budget: 4096,
        },
        QUICK,
        Box::new(journal.sending()),
    );
    assert!(!spool.join("3").exists());
    // The directory left is said, as a warning naming it.
    let said = journal.said();
    assert_eq!(said.said(), ["print-document-not-removed"], "{said:?}");
    let left = texts(&said, &PRINT_DOCUMENT_NOT_REMOVED, Priority::Warning);
    assert!(
        left[0].starts_with(&spool.join("4").display().to_string()),
        "{left:?}"
    );
    let debug = format!("{service:?}");
    assert!(debug.starts_with("Service { places: Places {"), "{debug}");
    // A spool that is not there is nothing to empty.
    let _ = Service::new(
        Box::new(Network::default()),
        Places {
            printers: directory.path().join("printers"),
            rights: directory.path().join("rights"),
            spool: directory.path().join("absent"),
            longest: 1024,
            budget: 4096,
        },
        QUICK,
        Box::new(journal.sending()),
    );
    let said_after = journal.said();
    assert_eq!(said_after, said);
}

/// Verifies: M12.72.
///
/// The spool's budget: the documents of jobs not over
/// take at most the places' budget, an account's at most a quarter of it;
/// a job over gives its room back. Technique: boundary value analysis
/// over two accounts. Oracle: RFC 8011's client-error-request-entity-too-
/// large and the reason said, and the other account served.
#[test]
fn the_documents_waiting_take_no_more_than_the_spool_s_budget_an_account_a_quarter() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let key = simulated.fingerprint().expect("a key");
    // The printer is named but not found: its jobs wait, and keep their
    // documents.
    let served = Served::new(
        &format!("office {OFFICE} {key} default\n"),
        "office alice\noffice bob\n",
        Vec::new(),
        QUICK,
    );
    // Seven tenths of an account's quarter (a mebibyte of the four).
    let mut document = PAGE.to_vec();
    document.resize(700 * 1024, b' ');
    let first = served.ask(&alice(), &print_job("office", &document));
    assert_eq!(first.code, 0x0000);
    let second = served.ask(&alice(), &print_job("office", &document));
    assert_eq!(
        (second.code, status_message(&second)),
        (
            0x0408,
            "the documents waiting to be printed take the room the service gives them: \
             print it once they are printed"
                .to_owned()
        )
    );
    // A job past its creation is sent no document.
    let id = job_id(&first);
    let again = served.ask(
        &alice(),
        &request(
            0x0006,
            "office",
            vec![
                attribute("job-id", Value::Integer(id)),
                attribute("last-document", Value::Boolean(true)),
            ],
            Vec::new(),
            PAGE,
        ),
    );
    assert_eq!(
        (again.code, status_message(&again)),
        (0x0404, format!("job {id} has its document already"))
    );
    // Another account's quarter is its own.
    let bob = common::caller(1001, "bob");
    assert_eq!(
        served.ask(&bob, &print_job("office", &document)).code,
        0x0000
    );
    // The first over, its room is given back.
    assert_eq!(
        served
            .ask(
                &alice(),
                &asked(0x0008, vec![attribute("job-id", Value::Integer(id))]),
            )
            .code,
        0x0000
    );
    served.over(id, Timeout::Answer);
    assert_eq!(
        served.ask(&alice(), &print_job("office", &document)).code,
        0x0000
    );
}

/// Verifies: RFC 8011 section 4.2.4 and M12.72 (a job created whose
/// document does not come within the service's multiple-operation-time-out
/// aborted, said, and sent no document after; the time and its action
/// said of the printer). Technique: state transition -- `pending` past its
/// time. Oracle: RFC 8011's `aborted` and client-error-not-possible, PWG
/// 5100.13's `multiple-operation-time-out-action` `abort-job`, and the
/// outcome line.
#[test]
fn a_job_whose_document_does_not_come_in_time_is_aborted() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(
        &simulated,
        atomos_printd::jobs::Patience {
            incoming: Duration::ZERO,
            ..QUICK
        },
    );
    let described = served.ask(&alice(), &asked(0x000B, Vec::new()));
    assert_eq!(
        value_of(&described, Tag::Printer, "multiple-operation-time-out"),
        Some(&Value::Integer(0))
    );
    assert_eq!(
        value_of(
            &described,
            Tag::Printer,
            "multiple-operation-time-out-action"
        ),
        Some(&Value::keyword("abort-job"))
    );
    let id = job_id(&served.ask(&alice(), &asked(0x0005, Vec::new())));
    assert!(
        served.service.is_idle(),
        "the job is over, and nothing held"
    );
    assert_eq!(
        served.over(id, Timeout::Answer).state,
        State::Aborted("its document did not come within 0 s of its creation".to_owned())
    );
    assert_eq!(ended_as(&served.said(), id), "aborted");
    let late = served.ask(
        &alice(),
        &request(
            0x0006,
            "office",
            vec![
                attribute("job-id", Value::Integer(id)),
                attribute("last-document", Value::Boolean(true)),
            ],
            Vec::new(),
            PAGE,
        ),
    );
    assert_eq!(
        (late.code, status_message(&late)),
        (0x0404, format!("job {id} is over"))
    );
}

/// Verifies: decision 0216 and M12.72 (Send-Document judged again: a right
/// taken since the job was created refuses it; a document kept already --
/// one another connection sends -- is neither replaced nor removed).
/// Technique: state transition and error guessing. Oracle: RFC 8011's
/// client-error-forbidden and client-error-not-possible, and the kept
/// document's bytes.
#[test]
fn a_document_sent_to_a_job_is_judged_again_and_kept_once() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let served = Served::office(&simulated, QUICK);
    let send = |id: i32| {
        served.ask(
            &alice(),
            &request(
                0x0006,
                "office",
                vec![
                    attribute("job-id", Value::Integer(id)),
                    attribute("last-document", Value::Boolean(true)),
                ],
                Vec::new(),
                PAGE,
            ),
        )
    };
    // Another connection's document, being kept.
    let id = job_id(&served.ask(&alice(), &asked(0x0005, Vec::new())));
    std::fs::write(served.spooled(id), b"%PDF-another").expect("a document");
    let twice = send(id);
    assert_eq!(
        (twice.code, status_message(&twice)),
        (0x0404, format!("job {id} has its document already"))
    );
    assert_eq!(
        std::fs::read(served.spooled(id)).expect("kept"),
        b"%PDF-another"
    );
    // The right taken since the job was created.
    let id = job_id(&served.ask(&alice(), &asked(0x0005, Vec::new())));
    std::fs::write(served.directory.path().join("rights"), "").expect("the rights");
    let taken = send(id);
    assert_eq!(
        (taken.code, status_message(&taken)),
        (0x0401, "alice has no right to print to office".to_owned())
    );
    assert!(!served.spooled(id).exists());
}
