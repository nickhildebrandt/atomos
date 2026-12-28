// SPDX-License-Identifier: Apache-2.0

//! The journal shipped to a receiver over mutual TLS, end to end on the
//! loopback: the shipper's rounds over journald's files, the certificates
//! a project's internal CA issues, and a receiver of the test's that asks
//! every client for one, goes away and comes back.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::SystemTime;

use atomos_cryptography::tls;
use atomos_http::coding::Coding;
use atomos_http_agent::policy::NODE;
use atomos_node::journal::file::File;
use atomos_node::otlp::{self, Value};
use atomos_node::program::{CURSOR, Https, Round, Shipper};
use atomos_node::records::{Machine, UID};
use atomos_node::shipping;
use atomos_testkit::journal_files::{ARCHIVED, UNSEALED, WIDE};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;
use atomos_vault::authority::{Issued, Root};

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
                .servers(now)
                .and_then(|servers| servers.server(&["localhost"], now))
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
            ),
            None => atomos_https::Client::trusting_only(NODE, &self.root),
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
            state.join(CURSOR),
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
            format!("{}-{:016x}", hex::encode(entry.sequence), entry.seqnum)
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
    )
    .expect("a client")
    .reaching(&url);
    // Read whole: what the receiver said of the batch is kept, cut to its
    // first 512 bytes.
    assert_eq!(
        shipping::sent(&client, &url, b"a batch", Coding::Zstd, 0),
        shipping::Outcome::Malformed {
            why: "x".repeat(512)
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
