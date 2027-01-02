// SPDX-License-Identifier: Apache-2.0

//! The journal shipped to a receiver over mutual TLS, end to end on the
//! loopback: the shipper's rounds over journald's files, the certificates
//! a project's internal CA issues, and a receiver of the test's that asks
//! every client for one, goes away and comes back.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_cryptography::tls;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_http::coding::Coding;
use atomos_http_agent::policy::NODE;
use atomos_node::journal::file::{Entry, File};
use atomos_node::otlp::{self, Value};
use atomos_node::program::{CURSOR, Https, LARGEST_REQUEST, Round, Shipper};
use atomos_node::records::{self, Machine, UID};
use atomos_node::selection::Withheld;
use atomos_node::shipping;
use atomos_pki::authority::{Issued, Root};
use atomos_testkit::journal_files::{ARCHIVED, UNSEALED, WIDE};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

/// Nothing judged by revocation: the project of these tests is their own.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// A project's internal CA, its receiver's certificate and a machine's.
struct Project {
    root: String,
    receiver: Issued,
    machine: Issued,
}

impl Project {
    fn made() -> Self {
        let now = SystemTime::now();
        let root = Root::made("lab", "localhost", now).expect("a root");
        Self {
            root: root.certificate().expect("its certificate"),
            receiver: root
                .issuing(now)
                .and_then(|servers| servers.server(&["localhost"], now, i64::MAX))
                .expect("the receiver's"),
            machine: root
                .clients(now)
                .and_then(|clients| clients.client("desk.localhost", now))
                .expect("the machine's"),
        }
    }

    /// A receiver showing its certificate, admitting the clients the
    /// project's root issued.
    fn receiver(&self) -> Received {
        Received::start(
            self.receiver.certificate().as_bytes(),
            self.receiver.key().expose_secret().as_bytes(),
            self.root.as_bytes(),
        )
    }

    /// The machine's certificate and key, as the keyring gives them.
    fn certified(issued: &Issued) -> tls::Certified {
        let pem = format!("{}{}", issued.certificate(), issued.key().expose_secret());
        let pem = atomos_secret::bytes(pem.as_bytes());
        tls::Certified::read(pem.expose_secret(), &pem).expect("certified")
    }

    /// A shipper of `journal` to `received`, trusting the project's root
    /// alone, presenting `presenting` where it is given one.
    fn shipper(
        &self,
        received: &Received,
        presenting: Option<&Issued>,
        journal: &Path,
        state: &Path,
    ) -> Shipper<Https> {
        let url = format!("https://localhost:{}/v1/logs", received.address().port());
        let client = match presenting {
            Some(issued) => atomos_https::Client::trusting_only_presenting(
                NODE,
                &self.root,
                &Self::certified(issued),
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked(),
            ),
            None => atomos_https::Client::trusting_only(
                NODE,
                &self.root,
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked(),
            ),
        }
        .expect("a client")
        .reaching(&url);
        Shipper::new(
            Https {
                client,
                url,
                coding: Coding::Zstd,
            },
            Machine {
                name: "desk".to_owned(),
                id: "0123456789abcdef0123456789abcdef".to_owned(),
            },
            journal,
            atomos_syscall_process::kept::Directory::state(Some(state.as_os_str()))
                .expect("the state directory"),
            &mut Vec::new(),
        )
    }
}

/// Each entry `bytes` holds, by the name the shipper gives it.
fn uids(bytes: &[u8]) -> BTreeSet<String> {
    let mut file = File::open(bytes).expect("a journal");
    (0..file.entries())
        .map(|index| {
            let entry = file.entry(index).expect("an entry");
            format!(
                "{}-{:016x}",
                atomos_hexadecimal::encode(entry.sequence),
                entry.seqnum
            )
        })
        .collect()
}

/// The names of the records `received` took, each as often as it took it.
fn taken(received: &Received) -> Vec<String> {
    received
        .bodies(atomos_node::settings::LOGS)
        .iter()
        .filter(|(status, _)| *status == 200)
        .flat_map(|(_, body)| otlp::request::read(body).expect("a request").records)
        .filter_map(|record| {
            record
                .attributes
                .into_iter()
                .find_map(|(key, value)| match value {
                    Value::String(uid) if key == UID => Some(uid),
                    _ => None,
                })
        })
        .collect()
}

#[test]
fn the_journal_reaches_the_receiver_and_nothing_is_lost_while_it_is_away() {
    let project = Project::made();
    let mut received = project.receiver();
    let journal = tempfile::tempdir().expect("a directory");
    let state = tempfile::tempdir().expect("a directory");
    std::fs::write(journal.path().join("system@a.journal"), ARCHIVED).expect("written");
    let mut shipper = project.shipper(
        &received,
        Some(&project.machine),
        journal.path(),
        state.path(),
    );
    let mut out = Vec::new();
    assert_eq!(shipper.round(&mut out, (0, 0.0), &mut || {}), Round::Idle);
    assert_eq!(taken(&received).len(), 8);

    // Away: what journald writes meanwhile waits on the machine.
    received.away();
    std::fs::write(journal.path().join("system@b.journal"), UNSEALED).expect("written");
    assert!(matches!(
        shipper.round(&mut out, (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    assert!(matches!(
        shipper.round(&mut out, (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    std::fs::write(journal.path().join("user-1000.journal"), WIDE).expect("written");
    // A receiver that answers it is unavailable is waited out too.
    received.back();
    received.answering(&[503]);
    assert!(matches!(
        shipper.round(&mut out, (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    assert_eq!(shipper.round(&mut out, (0, 0.0), &mut || {}), Round::Idle);

    // Every entry of every file, each once.
    let expected: BTreeSet<String> = [ARCHIVED, UNSEALED, WIDE]
        .iter()
        .flat_map(|bytes| uids(bytes))
        .collect();
    let taken = taken(&received);
    assert_eq!(taken.len(), expected.len(), "{taken:?}");
    assert_eq!(taken.into_iter().collect::<BTreeSet<_>>(), expected);
    let said = String::from_utf8_lossy(&out);
    assert!(
        said.contains("the receiver did not take the journal"),
        "{said}"
    );
    assert!(
        said.contains("the receiver takes the journal again"),
        "{said}"
    );
}

/// Verifies: REQ-OBSERVE-394. Technique: scenario. Oracle: specification
/// -- on the wire: a shipper told to withhold a unit sends the receiver no
/// entry of it, and every other entry once, the withheld entries counted
/// shipped, so that the next round sends them neither.
#[test]
fn a_withheld_unit_s_entries_never_reach_the_receiver() {
    let project = Project::made();
    let received = project.receiver();
    let journal = tempfile::tempdir().expect("a directory");
    let state = tempfile::tempdir().expect("a directory");
    std::fs::write(journal.path().join("system@a.journal"), ARCHIVED).expect("written");
    let mut shipper = project.shipper(
        &received,
        Some(&project.machine),
        journal.path(),
        state.path(),
    );
    // The fixture's unit stands for a program that manages networks:
    // PID 1's own, of whose lines only some name it.
    shipper.withheld = Withheld::of(["init.scope".to_owned()], []);
    let mut out = Vec::new();
    assert_eq!(shipper.round(&mut out, (0, 0.0), &mut || {}), Round::Idle);
    let mut file = File::open(ARCHIVED).expect("a journal");
    let (withheld, left): (Vec<Entry>, Vec<Entry>) = (0..file.entries())
        .map(|index| file.entry(index).expect("an entry"))
        .partition(|entry| entry.field("_SYSTEMD_UNIT") == Some(&b"init.scope"[..]));
    assert!(
        !withheld.is_empty() && !left.is_empty(),
        "{withheld:?} {left:?}"
    );
    let name = |entry: &Entry| {
        format!(
            "{}-{:016x}",
            atomos_hexadecimal::encode(entry.sequence),
            entry.seqnum
        )
    };
    assert_eq!(
        taken(&received),
        left.iter().map(name).collect::<Vec<_>>(),
        "withheld: {:?}",
        withheld.iter().map(name).collect::<Vec<_>>()
    );
    // Counted shipped: the next round sends nothing more.
    assert_eq!(shipper.round(&mut out, (0, 0.0), &mut || {}), Round::Idle);
    assert_eq!(taken(&received).len(), left.len());
}

#[test]
fn a_receiver_refuses_a_shipper_without_a_certificate_its_project_issued() {
    let project = Project::made();
    let received = project.receiver();
    let journal = tempfile::tempdir().expect("a directory");
    let state = tempfile::tempdir().expect("a directory");
    std::fs::write(journal.path().join("system.journal"), ARCHIVED).expect("written");
    // None at all.
    let mut shipper = project.shipper(&received, None, journal.path(), state.path());
    assert!(matches!(
        shipper.round(&mut Vec::new(), (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    // One another project's CA issued.
    let stranger = Project::made();
    let mut shipper = project.shipper(
        &received,
        Some(&stranger.machine),
        journal.path(),
        state.path(),
    );
    assert!(matches!(
        shipper.round(&mut Vec::new(), (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    // A server's certificate, which is no client's.
    let mut shipper = project.shipper(
        &received,
        Some(&project.receiver),
        journal.path(),
        state.path(),
    );
    assert!(matches!(
        shipper.round(&mut Vec::new(), (0, 0.0), &mut || {}),
        Round::Wait(_)
    ));
    // Three shippers, each of a new client, so each a connection of its own.
    // Each heard the receiver's alert before the receiver's thread counted
    // the connection it refused: the count is waited for, and once the
    // receiver, which judges one connection after another, has judged all
    // three, it took no request.
    let refused = received.refused_within(3, Timeout::Answer.duration());
    assert!(refused >= 3, "{refused}");
    assert_eq!(
        received.bodies(atomos_node::settings::LOGS),
        Vec::<(u16, Vec<u8>)>::new()
    );
    assert!(!state.path().join(CURSOR).exists());
    // The machine's own: taken.
    let mut shipper = project.shipper(
        &received,
        Some(&project.machine),
        journal.path(),
        state.path(),
    );
    assert_eq!(
        shipper.round(&mut Vec::new(), (0, 0.0), &mut || {}),
        Round::Idle
    );
    assert_eq!(taken(&received).len(), 8);
}

/// The most of a receiver's answer read: 64 KiB, as `shipping::sent` says.
const LONGEST_ANSWER: usize = 64 << 10;

#[test]
fn a_receiver_s_answer_is_read_to_its_bound_and_one_longer_is_judged_by_its_status_alone() {
    // Boundary: the shipper's bound, and a byte past it. Each a 400 in
    // OTLP's encoding: the receiver's own word that the batch is malformed.
    let project = Project::made();
    let received = project.receiver();
    received.answering_with(400, LONGEST_ANSWER);
    received.answering_with(400, LONGEST_ANSWER + 1);
    let url = format!("https://localhost:{}/v1/logs", received.address().port());
    let client = atomos_https::Client::trusting_only_presenting(
        NODE,
        &project.root,
        &Project::certified(&project.machine),
        atomos_cryptography::tls::revocation::Authority::Project,
        unchecked(),
    )
    .expect("a client")
    .reaching(&url);
    // Read whole: what the receiver said of the batch is kept, cut to its
    // first 512 bytes, and said cut short.
    assert_eq!(
        shipping::sent(&client, &url, b"a batch", Coding::Zstd, 0),
        shipping::Outcome::Malformed {
            why: format!(
                "{} [cut short at 512 bytes of the {LONGEST_ANSWER} it said]",
                "x".repeat(shipping::MOST_SAID)
            )
        }
    );
    // Longer: refused as malformed all the same, with nothing said.
    assert_eq!(
        shipping::sent(&client, &url, b"a batch", Coding::Zstd, 0),
        shipping::Outcome::Malformed { why: String::new() }
    );
    // Each sent in the coding it is told: Zstandard, and gzip for a
    // receiver outside the project's domain, taken decoded.
    assert!(matches!(
        shipping::sent(&client, &url, b"a batch", Coding::Gzip, 0),
        shipping::Outcome::Taken { .. }
    ));
    // And as it is, where the settings say `identity`.
    assert!(matches!(
        shipping::sent(&client, &url, b"a batch", Coding::Identity, 0),
        shipping::Outcome::Taken { .. }
    ));
    let codings = received.codings(atomos_node::settings::LOGS);
    assert_eq!(
        (codings.first(), &codings[codings.len().saturating_sub(2)..]),
        (
            Some(&Some(Coding::Zstd)),
            &[Some(Coding::Gzip), Some(Coding::Identity)][..]
        ),
        "{codings:?}"
    );
}

/// How many batches each run of the send path's budget makes and codes,
/// one after another: a hundred, so that their time is some milliseconds,
/// which `ci/budgets.tsv` writes its bound in thousandths of a second of.
const BATCHES: usize = 100;

/// Verifies: REQ-OBSERVE-52. Technique: scenario. Oracle: specification --
/// the send path's processor time on a batch, held to the figure measured
/// where its requests were first coded (measurement 0455's appendix of
/// 2026-12-30) and a clean step above it.
///
/// The send path's own work on one batch, the budget of its processor
/// time: the journal's entries made a request of OpenTelemetry's
/// (`records::request`), its size held to the request's bound, written in
/// protocol buffers, and the body coded as the build has the shipper send
/// it to the project's own receiver, Zstandard at level 3
/// (`shipping::ZSTANDARD`), by the one coder `shipping::sent` sends through
/// (`atomos_http::coding::encoded`) -- what `Shipper::round` and
/// `Https::sent` do with a batch before a byte of it reaches the network.
/// The connection -- its TLS records, the receiver's answer and the wait
/// for it -- is left out: it is the network's time, not the shipper's
/// work. The batch is the entries of the first test's journal, its three
/// files read as the shipper reads them: 16 entries, a request of 15,232
/// bytes, coded to 1,730 -- near a live batch's median, 13,944 bytes
/// (measurement 0455). An absolute budget, judged as every one is
/// (`atomos_testkit::budget`, §5d rule 45): each run the processor time of
/// [`BATCHES`] batches one after another on this thread, each a request
/// made and coded anew as each round makes one, in a process of its own
/// held to one processor, and the least of nine runs alone on their core
/// decides, strictly on a machine reserved for the budgets. Coding the
/// requests made the first test's whole program count 1.8 % more
/// instructions (callgrind, 351.45 M to 357.79 M); this budget sees the
/// send path's next rise. A release build takes a third of a test build's
/// time.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_batch_is_made_a_request_and_coded_within_its_budget() {
    use atomos_testkit::budget::held::{self, Count};
    use atomos_testkit::budget::{Absolute, Statistic};
    /// 18 milliseconds: the least of nine runs alone read 16.7 and 16.9
    /// in a test build where the requests were first coded (2026-12-30,
    /// on a shared build machine), rounded up to the next whole
    /// millisecond but one, so that a machine of another processor does
    /// not fail it and the next rise is seen.
    const SEND_PATH: Absolute = Absolute {
        test: "a_batch_is_made_a_request_and_coded_within_its_budget",
        what: "a hundred batches made a request and coded each",
        limit: Duration::from_millis(18),
        statistic: Statistic::Least,
        count: Count { alone: 9, most: 27 },
    };
    let since = held::counts();
    let runs = SEND_PATH.runs(
        since,
        || {
            let entries: Vec<Entry> = [ARCHIVED, UNSEALED, WIDE]
                .into_iter()
                .flat_map(|bytes| {
                    let mut file = File::open(bytes).expect("a journal");
                    (0..file.entries())
                        .map(|index| file.entry(index).expect("an entry"))
                        .collect::<Vec<_>>()
                })
                .collect();
            let machine = Machine {
                name: "desk".to_owned(),
                id: "0123456789abcdef0123456789abcdef".to_owned(),
            };
            (machine, entries)
        },
        |(machine, entries)| {
            let before = held::thread_time();
            for _ in 0..BATCHES {
                let request = records::request(machine, entries);
                assert!(request.written_len() <= LARGEST_REQUEST);
                let coded = atomos_http::coding::encoded(shipping::ZSTANDARD, &request.written())
                    .expect("coded");
                std::hint::black_box(coded);
            }
            u64::try_from(held::thread_time().saturating_sub(before).as_nanos()).unwrap_or(u64::MAX)
        },
    );
    let judged = SEND_PATH
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
}
