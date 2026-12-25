// SPDX-License-Identifier: Apache-2.0

//! The print service in a desktop image (decision 0249, roadmap M12.72):
//! two IPP Everywhere printers behind the machine, each at an address of its
//! own on a network of the test's, the service told them by the directory
//! root hands it, and `ada` printing through it as an app of hers prints.
//!
//! The network is a namespace of the guest's behind a virtual wire whose
//! near end is the machine's own card, as the scanners' is
//! ([`super::scanners`]): `atomos-testd serve-printers` stands the printers
//! up at its far end -- the printer the service's own tests are held to,
//! over TLS, each with a key of its own -- and says every request each
//! hears and each job it takes; `atomos-testd print` is the app, which
//! sends a PDF to the service's socket in one Print-Job and says the
//! answer, and `atomos-testd job` asks after a job once. The end of a job
//! is waited for as the service's journal line of it, and only then is the
//! job asked after: no pause stands for the event.
//!
//! What is held, each step its technique and oracle:
//!
//! - **Started by its socket**: before the first print the socket listens
//!   and the service does not run.
//! - **Printed where the directory says**: `ada`'s PDF reaches the printer
//!   the directory names under the key confirmed for it -- exactly one job,
//!   its document byte for byte hers (its SHA-256) -- the service's journal
//!   records its end with her account, the printer, the format and the
//!   state, and the job she then asks after says completed.
//! - **Not to an impostor**: a printer at the address the directory names
//!   that shows another key than the one confirmed is not printed to -- it
//!   hears no request at all, not even a question of what it is -- and
//!   `ada` and the journal are told why.
//! - **No right, no print**: root, whom the rights do not name, is refused
//!   the office printer (`client-error-forbidden`).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::process::ChildStdin;
use std::sync::{Arc, PoisonError};

use atomos_config::expectations::reading::TESTD;
use atomos_config::printing::{PRINTD_SOCKET, PRINTD_UNIT};
use atomos_testkit::timeout::Timeout;
use serde_json::{Value, json};

use super::alarms::Desktop;
use super::scanners::{Driven, Heard};

/// A page of PDF to print, as small as one is: a catalogue, its page tree
/// and one A4 page (ISO 32000-2 section 7.7).
const PAGE: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
    2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
    3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]>>endobj\n\
    trailer<</Root 1 0 R>>\n%%EOF\n";

/// Where `ada` keeps it, in her home.
const PAGE_FILE: &str = "page.pdf";

/// The printers' namespace.
const NAMESPACE: &str = "printers";

/// The wire's end on the machine, and its end in the namespace.
const NEAR: &str = "print0";
const FAR: &str = "print1";

/// The machine's own address on the printers' network: a private one
/// (RFC 1918), a local network the service may reach.
const OWN: &str = "10.231.0.1/24";

/// The service's directory: its printers, and who may print to each --
/// the machine's configuration, handed to it by root.
const PRINTERS: &str = "/etc/atomos-printd/printers";
const RIGHTS: &str = "/etc/atomos-printd/rights";

/// The journal of the service's unit, as `journalctl` selects it.
fn of_the_service() -> String {
    format!("_SYSTEMD_UNIT={PRINTD_UNIT}")
}

/// The service's journal, said for the test's log: what a failure is read
/// from.
fn journalled_by_the_service(desktop: &Desktop, when: &str) {
    for line in desktop.journal(&of_the_service()).lines() {
        println!("{PRINTD_UNIT} {when}: {line}");
    }
}

/// That the service waits on its socket before the first print: the
/// socket listens at its place, and the service does not run.
pub(crate) fn the_service_waits_on_its_socket(desktop: &Desktop) {
    // Technique: state -- before the first request. Oracle: systemd's own
    // word of each unit, and the socket's file a socket.
    let said = desktop.as_root(&format!(
        "systemctl show --property=ActiveState --property=SubState atomos-printd.socket; \
         systemctl show --property=ActiveState --property=SubState {PRINTD_UNIT}; \
         test -S {PRINTD_SOCKET} && echo socket-there"
    ));
    println!("before the first print:\n{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(
        lines,
        [
            "ActiveState=active",
            "SubState=listening",
            "ActiveState=inactive",
            "SubState=dead",
            "socket-there",
        ],
        "{said}"
    );
}

/// The printers' network, standing: `serve-printers` run by root in the
/// namespace for as long as the value lives.
pub(crate) struct Printers {
    input: Option<ChildStdin>,
    heard: Arc<Heard>,
    program: Driven,
    /// What `serve-printers` said of `office` as it stood it up.
    office: Value,
    /// What it said of `impostor`.
    impostor: Value,
}

impl Drop for Printers {
    fn drop(&mut self) {
        drop(self.input.take());
    }
}

/// The printers' network made behind `desktop` and its two printers
/// standing: the namespace and the wire made by root, the machine's end
/// given its address, and `serve-printers` started at the far end.
pub(crate) fn two_printers_behind(desktop: &Desktop) -> Printers {
    let made = desktop.as_root(&format!(
        "ip netns add {NAMESPACE} && ip link add {NEAR} type veth peer name {FAR} netns \
         {NAMESPACE} && ip address add {OWN} dev {NEAR} && ip link set dev {NEAR} up && ip -o \
         address show dev {NEAR}"
    ));
    println!("the printers' wire: {}", made.trim());
    let mut program = desktop.started(
        "root",
        &format!("exec ip netns exec {NAMESPACE} {TESTD} serve-printers {FAR}"),
    );
    let input = program.stdin.take();
    let (program, heard) = Driven::from(program, "serve-printers", "serve-printers!");
    let standing = |name: &str| {
        heard.awaited(
            0,
            &format!("the printer {name}"),
            |line| line["printer"] == json!(name) && line["uri"].is_string(),
            Timeout::Start.duration(),
        )
    };
    let office = standing("office");
    let impostor = standing("impostor");
    assert_eq!(office["uri"], json!("ipps://10.231.0.20:631/ipp/print"));
    assert_eq!(impostor["uri"], json!("ipps://10.231.0.21:631/ipp/print"));
    assert_ne!(
        office["fingerprint"], impostor["fingerprint"],
        "each printer a key of its own"
    );
    // Ready when it says it listens: every printer standing (rule 44).
    heard.awaited(
        0,
        "the printers listening",
        |line| line["printers"] == json!("listening"),
        Timeout::Start.duration(),
    );
    Printers {
        input,
        heard,
        program,
        office,
        impostor,
    }
}

/// A word of a line of `serve-printers`, as text.
fn word<'a>(line: &'a Value, field: &str) -> &'a str {
    line[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field} in {line}"))
}

/// The directory root hands the service: `office` by its address and its
/// own key, the default; `impostor` by its address and the key confirmed
/// for `office`, which it does not show; and `ada`'s right to each.
pub(crate) fn the_directory_names_them(desktop: &Desktop, printers: &Printers) {
    let office = format!(
        "office {} {} default",
        word(&printers.office, "uri"),
        word(&printers.office, "fingerprint")
    );
    let impostor = format!(
        "impostor {} {}",
        word(&printers.impostor, "uri"),
        word(&printers.office, "fingerprint")
    );
    let written = desktop.as_root(&format!(
        "umask 022 && install -d -o root -g root -m 0755 /etc/atomos-printd && printf '%s\\n' '{office}' '{impostor}' \
         > {PRINTERS} && printf '%s\\n' 'office ada' 'impostor ada' > {RIGHTS} && cat \
         {PRINTERS} {RIGHTS}"
    ));
    println!("the directory:\n{written}");
}

/// What `user` is told by `atomos-testd <asked>`: the one line it says,
/// read as JSON.
fn answer_told(desktop: &Desktop, user: &str, asked: &str) -> Value {
    let command = format!("{TESTD} {asked}");
    let said = if user == "root" {
        desktop.as_root(&command)
    } else {
        desktop.as_ada(&command)
    };
    println!("{user}: {asked}:\n{said}");
    let mut lines = said.lines();
    let outcome = lines
        .next()
        .unwrap_or_else(|| panic!("no outcome:\n{said}"));
    assert_eq!(lines.next(), None, "one line: {said}");
    serde_json::from_str(outcome).unwrap_or_else(|_| panic!("no line of JSON: {outcome}"))
}

/// What `user` is told of a print of `file` to `printer`: the service's
/// answer to the one Print-Job `print` sends.
fn printed_by(desktop: &Desktop, user: &str, printer: &str, file: &str) -> Value {
    answer_told(desktop, user, &format!("print {printer} {file}"))
}

/// What `user` is told of the job `job` at `printer`: the service's answer
/// to the one Get-Job-Attributes `job` sends.
fn job_asked_by(desktop: &Desktop, user: &str, printer: &str, job: i64) -> Value {
    answer_told(desktop, user, &format!("job {printer} {job}"))
}

/// `ada`'s PDF printed to `office`: the job taken; the printer took
/// exactly one job, her document byte for byte, as a PDF; the service's
/// journal records its end for her; and the job she then asks after once
/// says completed.
pub(crate) fn ada_prints_to_the_office(desktop: &Desktop, printers: &Printers) {
    // Technique: scenario -- the job's end waited for as its journal line,
    // the event, and then asked after once. Oracles: the printer's own word
    // of the job it took, the document's SHA-256 against the file's; the
    // journal line of decision 0249's outcome (Q-366); the service's answer
    // to Get-Job-Attributes (RFC 8011 section 4.3.4).
    desktop.write_as_ada(PAGE_FILE, PAGE);
    let mark = printers.heard.count();
    let taken = printed_by(desktop, "ada", "office", PAGE_FILE);
    assert_eq!(taken["status"], json!("successful-ok"), "{taken}");
    let id = taken["job"]
        .as_i64()
        .unwrap_or_else(|| panic!("no job taken: {taken}"));
    let recorded = desktop.line_of(
        &of_the_service(),
        |line| {
            line.contains(&format!("job {id} is over: "))
                && [
                    " user=ada ",
                    " printer=office ",
                    " format=application/pdf ",
                    " state=completed ",
                ]
                .iter()
                .all(|field| line.contains(field))
        },
        Timeout::Answer.duration(),
    );
    println!("the outcome recorded: {recorded}");
    journalled_by_the_service(desktop, "after ada's print to office");
    let outcome = job_asked_by(desktop, "ada", "office", id);
    assert_eq!(outcome["status"], json!("successful-ok"), "{outcome}");
    assert_eq!(outcome["job"], json!(id), "{outcome}");
    assert_eq!(outcome["state"], json!("completed"), "{outcome}");
    assert_eq!(outcome["over"], json!(true), "{outcome}");
    assert_eq!(outcome["impressions"], json!(1), "{outcome}");
    assert_eq!(
        outcome["reasons"],
        json!(["job-completed-successfully"]),
        "{outcome}"
    );
    let job = printers.heard.awaited(
        mark,
        "office's job",
        |line| line["printer"] == json!("office") && line["job"].is_number(),
        Timeout::Answer.duration(),
    );
    assert_eq!(
        job["document"],
        json!({
            "bytes": PAGE.len(),
            "sha256": hex::encode(atomos_cryptography::digest::sha256(PAGE)),
        }),
        "{job}"
    );
    assert_eq!(
        job["operation"]["document-format"],
        json!(["application/pdf"]),
        "{job}"
    );
}

/// `ada`'s PDF to `impostor` refused: she is told the printer and that its
/// key is not the one confirmed, and so is the journal.
pub(crate) fn ada_s_print_to_the_impostor_is_refused(desktop: &Desktop) {
    // Technique: fault injection -- a printer at the address the directory
    // names, under another key. Oracle: decision 0249, a printer taken by
    // its confirmed key alone; the printer's silence is held as the
    // network ends (`Printers::ended`).
    let outcome = printed_by(desktop, "ada", "impostor", PAGE_FILE);
    journalled_by_the_service(desktop, "after ada's print to impostor");
    // Refused in the answer to the Print-Job itself, before any job.
    assert_eq!(
        outcome["status"],
        json!("server-error-not-accepting-jobs"),
        "{outcome}"
    );
    assert_eq!(outcome["job"], json!(null), "{outcome}");
    // What ada reads names the printer that did not prove itself, by the
    // service's own words, not only by the name she asked for.
    let why = outcome["statusMessage"].as_str().unwrap_or_default();
    assert!(
        why.contains("the printer impostor shows the key") && why.contains("not the one confirmed"),
        "{outcome}"
    );
    let journalled = desktop.line_of(
        &of_the_service(),
        |line| {
            line.contains("the printer impostor shows the key")
                && line.contains("not the one confirmed")
        },
        Timeout::Answer.duration(),
    );
    println!("the impostor journalled: {journalled}");
}

/// root, whom the rights do not name, refused the office printer.
pub(crate) fn root_has_no_right_to_the_office(desktop: &Desktop) {
    // Technique: partition -- an account without the right. Oracle: RFC
    // 8011's client-error-forbidden, which the service answers it with.
    let outcome = printed_by(desktop, "root", "office", &format!("~ada/{PAGE_FILE}"));
    assert_eq!(
        outcome["status"],
        json!("client-error-forbidden"),
        "{outcome}"
    );
    assert_eq!(outcome["job"], json!(null), "{outcome}");
}

/// The service and its socket never failed while they served: on a
/// desktop machine with no screen, whose compositor's own unit fails as it
/// finds no card, the claim is the print service's, not the machine's.
pub(crate) fn the_service_and_its_socket_never_failed(desktop: &Desktop) {
    // Technique: state -- after every print. Oracle: systemd's own word of
    // each unit: how it last ended, and how often it was started again.
    let said = desktop.as_root(&format!(
        "systemctl show --property=Result {PRINTD_UNIT}; \
         systemctl show --property=NRestarts {PRINTD_UNIT}; \
         systemctl show --property=Result atomos-printd.socket"
    ));
    println!("after every print:\n{said}");
    assert_eq!(
        said.lines().collect::<Vec<_>>(),
        ["Result=success", "NRestarts=0", "Result=success"],
        "{said}"
    );
    journalled_by_the_service(desktop, "at the end");
}

impl Printers {
    /// The network ended -- its program told so by the end of its input,
    /// and waited for -- and what its printers heard held: `office` took
    /// exactly one job, and `impostor` heard no request at all.
    pub(crate) fn ended(mut self) {
        drop(self.input.take());
        self.program.stopped();
        let lines = self
            .heard
            .lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let of = |name: &str, field: &str| {
            lines
                .iter()
                .filter(|line| line["printer"] == json!(name) && !line[field].is_null())
                .count()
        };
        println!(
            "serve-printers said {} lines: office heard {} requests and took {} jobs, the \
             impostor heard {}",
            lines.len(),
            of("office", "heard"),
            of("office", "job"),
            of("impostor", "heard")
        );
        assert!(
            lines.iter().any(|line| line["ended"].is_string()),
            "serve-printers did not end by its input's end"
        );
        assert_eq!(of("office", "job"), 1, "exactly one job for office");
        assert_eq!(of("impostor", "heard"), 0, "no request to the impostor");
        assert_eq!(of("impostor", "job"), 0, "no job for the impostor");
    }
}
