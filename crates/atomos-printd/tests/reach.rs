// SPDX-License-Identifier: Apache-2.0

//! What leaves the machine for a printer (decision 0249, the coordinator's
//! conditions of 2026-12-24 for carrying the service in desktop images):
//! nothing at all while the directory names no printer, whatever a caller
//! asks; and to a printer that does not prove itself by the key confirmed
//! for it, the TLS handshake and nothing more -- no document, no user's
//! name, no attribute -- the person told which printer it was.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle. The service's admission is the one judge of every address a
//! printer is reached at, after its name is resolved: a test's counts what
//! it is asked, so that an address never judged is one never resolved to
//! nor connected to. The oracle of what reaches a printer is the
//! simulator, which hears every request it is sent.

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_ipp::message::{Attribute, Tag, Value};
use atomos_ipp_simulator::{self as simulator, Device, Faults};
use atomos_journal::Priority;
use atomos_journal::message::printd::{
    PRINTER_ADDRESS_REFUSED, PRINTER_KEY_CHANGED, PRINTER_KEY_NOT_CONFIRMED,
};
use atomos_printd::printers::Admission;
use atomos_testkit::timeout::Timeout;

use common::{
    PAGE, QUICK, Served, alice, job_id, office, print_job, request, status_message, value_of,
};

/// An admission that counts each address it is asked of, taking those
/// `takes` takes.
fn counted(takes: fn(IpAddr) -> bool) -> (Admission, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&asked);
    let admission: Admission = Box::new(move |address| {
        counting.fetch_add(1, Ordering::SeqCst);
        takes(address)
    });
    (admission, asked)
}

/// Verifies: the coordinator's condition a of 2026-12-24 for the desktop
/// images (with an empty device directory nothing leaves the machine: no
/// name resolved, no address judged, no connection made), and decision
/// 0249. Technique: equivalence partitioning -- every operation a caller
/// can send, each to the default, to every printer and to a printer by
/// name. Oracle: the admission asked zero times, RFC 8011's statuses for a
/// printer there is not, no printer listed, nothing said on the journal and
/// nothing kept in the spool.
#[test]
fn an_empty_directory_sends_nothing_off_the_machine_whatever_is_asked() {
    let (admission, asked) = counted(|address| address.is_loopback());
    let served = Served::with(admission, "", "office alice\n", QUICK);
    let printers = served.ask(
        &alice(),
        &request(0x4002, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(printers.code, 0x0000);
    assert!(printers.group(Tag::Printer).is_none());
    let default = served.ask(
        &alice(),
        &request(0x4001, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(
        (default.code, status_message(&default)),
        (0x0406, "there is no default printer".to_owned())
    );
    let pdf = || {
        vec![Attribute::new(
            "document-format",
            vec![Value::MimeMediaType("application/pdf".to_owned())],
        )]
    };
    for (code, document) in [(0x000B, &b""[..]), (0x0004, b""), (0x0002, PAGE)] {
        let answer = served.ask(
            &alice(),
            &request(code, "office", pdf(), Vec::new(), document),
        );
        assert_eq!(
            (answer.code, status_message(&answer)),
            (0x0406, "there is no printer office".to_owned()),
            "operation {code:#06x}"
        );
    }
    let jobs = served.ask(
        &alice(),
        &request(0x000A, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(jobs.code, 0x0000);
    assert_eq!(value_of(&jobs, Tag::Job, "job-id"), None);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "no address judged");
    assert!(served.said().entries.is_empty(), "{:?}", served.said());
    assert_eq!(served.service.jobs(), []);
    let spool = std::fs::read_dir(served.directory.path().join("jobs")).expect("the spool");
    assert_eq!(spool.count(), 0);
}

/// Verifies: the coordinator's condition c of 2026-12-24 for the desktop
/// images (a printer at the directory's address that shows another key
/// than the one confirmed gets the TLS handshake and nothing more -- no
/// document, no user's name, no attribute -- and the person reads which
/// printer did not prove itself, in the answer and on the journal), and
/// decision 0249. Technique: error guessing -- an impostor at the
/// printer's address -- beside a positive control, the same printer
/// proving itself. Oracle: the simulator's requests, operations and jobs,
/// `server-error-not-accepting-jobs`, `printer-state-message` and the
/// journal's line, each naming the printer and its key.
#[test]
fn a_printer_that_does_not_prove_itself_hears_nothing_and_is_named_to_the_person() {
    let mut simulated =
        simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost")
            .expect("a printer");
    // The control: the printer that proves itself is asked, and prints.
    let control = Served::office(&simulated, QUICK);
    let printed = control.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(printed.code, 0x0000, "{}", status_message(&printed));
    let id = job_id(&printed);
    control.over(id, Timeout::Answer);
    let heard = simulated.requests().len();
    assert!(heard > 0);
    let (operations, jobs) = (simulated.operations(), simulated.jobs());
    assert_eq!(jobs.len(), 1);

    // The same address, another key: a service that confirmed the first.
    let confirmed = office(&simulated);
    simulated.presenting_another().expect("another key");
    let presented = simulated.fingerprint().expect("a key");
    let (admission, asked) = counted(|address| address.is_loopback());
    let served = Served::with(admission, &confirmed, "office alice\n", QUICK);
    let said = format!(
        "the printer office's identity changed: it shows the key {presented}, not the one \
         confirmed for it, and nothing is printed to it until an administrator confirms its key \
         again"
    );
    let described = served.ask(
        &alice(),
        &request(0x000B, "office", Vec::new(), Vec::new(), b""),
    );
    assert_eq!(described.code, 0x0000);
    assert_eq!(
        value_of(&described, Tag::Printer, "printer-state-message"),
        Some(&Value::text(&said))
    );
    assert_eq!(
        value_of(&described, Tag::Printer, "printer-is-accepting-jobs"),
        Some(&Value::Boolean(false))
    );
    let refused = served.ask(&alice(), &print_job("office", PAGE));
    assert_eq!(
        (refused.code, status_message(&refused)),
        (0x0506, said.clone())
    );
    let journalled = served.said();
    assert!(
        journalled
            .of(&PRINTER_KEY_CHANGED)
            .iter()
            .any(|entry| entry.priority == Priority::Warning && entry.text == said),
        "{journalled:?}"
    );
    // It was reached -- its address judged and taken -- and heard nothing.
    assert!(asked.load(Ordering::SeqCst) > 0);
    assert_eq!(simulated.requests().len(), heard);
    assert_eq!(simulated.operations(), operations);
    assert_eq!(simulated.jobs(), jobs);
    assert_eq!(served.service.jobs(), []);
}

/// Verifies: decision 0249 as the coordinator ruled on 2026-12-31 (review
/// of printdevices, decisions 3 and 9, and the brief's item 1: a device at
/// an address the service does not reach, and one without its key, are
/// listed and said, never asked): asked of either, the person reads why,
/// and the journal says it as a warning of its own kind, naming the
/// printer. Technique: equivalence partitioning of the standings the
/// service refuses before it asks -- an address refused, a key not
/// confirmed. Oracle: the journal's catalogue, one message for each.
#[test]
fn a_printer_refused_before_it_is_asked_is_said_on_the_journal_by_its_kind() {
    for (directory, message) in [
        (
            "office ipps://127.0.0.1:631/ipp/print \
             SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
            &PRINTER_ADDRESS_REFUSED,
        ),
        (
            "office ipps://printer.invalid/ipp/print\n",
            &PRINTER_KEY_NOT_CONFIRMED,
        ),
    ] {
        let (admission, _) = counted(|_| false);
        let served = Served::with(admission, directory, "office alice\n", QUICK);
        let described = served.ask(
            &alice(),
            &request(0x000B, "office", Vec::new(), Vec::new(), b""),
        );
        assert_eq!(described.code, 0x0000, "{directory}");
        let journalled = served.said();
        let warned = journalled.of(message);
        assert!(
            warned
                .iter()
                .any(|entry| entry.priority == Priority::Warning && entry.text.contains("office")),
            "{directory}: {journalled:?}"
        );
    }
}
