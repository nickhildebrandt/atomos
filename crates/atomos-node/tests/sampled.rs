// SPDX-License-Identifier: Apache-2.0

//! The machine's metrics shipped to a receiver over mutual TLS, end to end
//! (roadmap M7.2): a provider answering `io.systemd.Metrics` at its socket
//! by the one writer of its replies, read by the shipper by the one reader,
//! the certificates a project's internal CA issues, and a receiver of the
//! test's that asks every client for one, goes away and comes back -- every
//! reading arrives, oldest first, and a shipper without the project's
//! certificate is refused.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_http_agent::policy::NODE;
use atomos_metrics::{Family, LabelSet, Number as Value, Subject, label_name, metric_name};
use atomos_node::otlp::metrics::{self, Data, Number};
use atomos_node::program::{Context, Https};
use atomos_node::sampling::{self, Sampler};
use atomos_node::settings::METRICS;
use atomos_pki::authority::{Issued, Root};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

/// The provider the test reads.
const PROVIDER: &str = "de.ts13.atomos.Brake";

/// A project's internal CA, its receiver's certificate and a machine's.
struct Issuer {
    root: String,
    receiver: Issued,
    machine: Issued,
}

impl Issuer {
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

    /// A sampler of the provider under `root`, started as its unit starts
    /// it -- from the settings, the root and the credential its unit gives
    /// it, written under `root` -- sending to `received`, trusting the
    /// project's root alone, presenting `presenting` where it is given one,
    /// keeping what is not taken in `state`; and what it said as it
    /// started.
    fn sampler(
        &self,
        received: &Received,
        presenting: Option<&Issued>,
        root: &Path,
        state: &Path,
    ) -> (Sampler<Https>, String) {
        let given = root.join("given");
        std::fs::create_dir_all(given.join("credentials")).expect("made");
        std::fs::write(given.join("root.pem"), &self.root).expect("written");
        std::fs::write(
            given.join("telemetry"),
            format!(
                "to https://localhost:{}\nroot {}\ncoding zstd\njournal /var/log/journal\nsources \
                 {PROVIDER}\n",
                received.address().port(),
                given.join("root.pem").display()
            ),
        )
        .expect("written");
        let shown = presenting.unwrap_or(&self.machine);
        std::fs::write(
            given.join("credentials/telemetry-client"),
            format!("{}{}", shown.certificate(), shown.key().expose_secret()),
        )
        .expect("written");
        std::fs::write(
            given.join("machine-id"),
            "0123456789abcdef0123456789abcdef\n",
        )
        .expect("written");
        let context = Context {
            selection: atomos_node::selection::Selection::Journal,
            settings: given.join("telemetry"),
            credentials: Some(given.join("credentials")),
            state: Some(state.to_path_buf()),
            machine_id: given.join("machine-id"),
        };
        let mut out = Vec::new();
        let sampler = sampling::sampler(&context, root, &mut out, |(authority, _), certified| {
            let authority = String::from_utf8_lossy(authority);
            // Nothing judged by revocation: the receiver is the test's own.
            let unchecked = Checked::Not(Unchecked::TestAuthority);
            match presenting {
                Some(_) => atomos_https::Client::trusting_only_presenting(
                    NODE,
                    &authority,
                    certified,
                    atomos_cryptography::tls::revocation::Authority::Project,
                    unchecked,
                ),
                None => atomos_https::Client::trusting_only(
                    NODE,
                    &authority,
                    atomos_cryptography::tls::revocation::Authority::Project,
                    unchecked,
                ),
            }
        })
        .expect("a sampler");
        (sampler, String::from_utf8(out).expect("text"))
    }
}

/// The provider under `root`, answering every connection by the one writer
/// of the interface's replies with the count it is set to.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn provider(root: &Path) -> Arc<AtomicI64> {
    let socket = root.join("run/systemd/report").join(PROVIDER);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    let listener = UnixListener::bind(&socket).expect("bound");
    let value = Arc::new(AtomicI64::new(0));
    let set = Arc::clone(&value);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut output = stream.try_clone().expect("cloned");
            let count = set.load(Ordering::SeqCst);
            let _ = atomos_metrics::serving::serve(
                &mut BufReader::new(stream),
                &mut output,
                "atomos-test",
                &mut || {
                    Ok(vec![Family::gauge(
                        metric_name!("Brake", "LedgerEntries"),
                        "How many entries the executor's ledger has had",
                        BTreeMap::from([(
                            Subject::from(LabelSet::new().with(label_name!("ledger"), "test")),
                            Value::from(count),
                        )]),
                    )])
                },
            );
        }
    });
    value
}

/// The value of every reading `received` took, in the order it took them.
fn values_taken(received: &Received) -> Vec<i64> {
    received
        .bodies(METRICS)
        .iter()
        .filter(|(status, _)| *status == 200)
        .map(|(_, body)| {
            let request = metrics::read(body).expect("a request");
            match &request.resources[0].metrics[0].data {
                Data::Gauge(points) => match points[0].value {
                    Number::Int(value) => value,
                    Number::Double(other) => panic!("an integer: {other}"),
                },
                other @ (Data::Sum { .. } | Data::Histogram(_)) => panic!("a gauge: {other:?}"),
            }
        })
        .collect()
}

#[test]
fn every_reading_reaches_the_receiver_in_order_while_it_goes_away_and_comes_back() {
    let project = Issuer::made();
    let mut received = project.receiver();
    let root =
        atomos_testkit::shallow::directory("node-sampled").expect("a directory of the test's own");
    let state = tempfile::tempdir().expect("a directory");
    let (mut sampler, said) =
        project.sampler(&received, Some(&project.machine), root.path(), state.path());
    let port = received.address().port();
    assert_eq!(
        said,
        format!(
            "<6>atomos-node: shipping the metrics of {PROVIDER} to https://localhost:{port}, 0 \
             readings kept\n"
        )
    );
    let mut out = Vec::new();
    let nanos = |seconds: u64| seconds * 1_000_000_000;
    let count = provider(root.path());
    count.store(1, Ordering::SeqCst);
    assert_eq!(sampler.sampled(&mut out, nanos(1), 0.0), None);
    assert_eq!(values_taken(&received), [1]);

    // Away: each reading kept, on disk.
    received.away();
    count.store(2, Ordering::SeqCst);
    assert!(sampler.sampled(&mut out, nanos(2), 0.0).is_some());
    count.store(3, Ordering::SeqCst);
    assert_eq!(sampler.sampled(&mut out, nanos(3), 0.0), None);
    assert_eq!(sampler.buffer.len(), 2);
    // Kept across a start of the shipper: the buffer read again.
    drop(sampler);
    let (mut sampler, said) =
        project.sampler(&received, Some(&project.machine), root.path(), state.path());
    assert_eq!(sampler.buffer.len(), 2);
    assert!(said.ends_with(", 2 readings kept\n"), "{said}");
    // Back, answering it is unavailable first: waited out.
    received.back();
    received.answering(&[503]);
    assert!(
        sampler
            .drained(
                &mut out,
                (4, 0.0),
                Instant::now() + Duration::from_secs(3600)
            )
            .is_some()
    );
    assert_eq!(
        sampler.drained(
            &mut out,
            (5, 0.0),
            Instant::now() + Duration::from_secs(3600)
        ),
        None
    );
    count.store(4, Ordering::SeqCst);
    assert_eq!(sampler.sampled(&mut out, nanos(6), 0.0), None);

    // Every reading once, in order -- each sent coded as the journal's
    // logs are, and taken decoded.
    assert_eq!(values_taken(&received), [1, 2, 3, 4]);
    let codings = received.codings(METRICS);
    assert_ne!(codings.len(), 0);
    assert!(
        codings
            .iter()
            .all(|coding| *coding == Some(atomos_http::coding::Coding::Zstd)),
        "{codings:?}"
    );
    assert!(sampler.buffer.is_empty());
    let said = String::from_utf8_lossy(&out);
    assert!(
        said.contains("the receiver does not take the machine's metrics"),
        "{said}"
    );
    // The resource names the provider, and nothing of the machine's.
    let (_, body) = &received.bodies(METRICS)[0];
    let request = metrics::read(body).expect("a request");
    assert_eq!(
        request.resources[0].attributes,
        [(
            "service.name".to_owned(),
            atomos_node::otlp::Value::String(PROVIDER.to_owned())
        )]
    );
}

#[test]
fn a_receiver_refuses_a_sampler_without_a_certificate_its_project_issued() {
    let project = Issuer::made();
    let received = project.receiver();
    let root =
        atomos_testkit::shallow::directory("node-sampled").expect("a directory of the test's own");
    let state = tempfile::tempdir().expect("a directory");
    provider(root.path()).store(1, Ordering::SeqCst);
    let stranger = Issuer::made();
    for presenting in [None, Some(&stranger.machine), Some(&project.receiver)] {
        let (mut sampler, _) = project.sampler(&received, presenting, root.path(), state.path());
        assert!(sampler.sampled(&mut Vec::new(), 1, 0.0).is_some());
    }
    // Three samplers, each of a new agent, so each a connection of its own.
    // Each heard the receiver's alert before the receiver's thread counted
    // the connection it refused: the count is waited for, and once the
    // receiver, which judges one connection after another, has judged all
    // three, it took no request.
    let refused = received.refused_within(3, Timeout::Answer.duration());
    assert!(refused >= 3, "{refused}");
    assert_eq!(received.bodies(METRICS), Vec::<(u16, Vec<u8>)>::new());
    // The machine's own: taken, the three readings kept before it first.
    let (mut sampler, _) =
        project.sampler(&received, Some(&project.machine), root.path(), state.path());
    assert_eq!(sampler.buffer.len(), 3);
    assert_eq!(sampler.sampled(&mut Vec::new(), 2, 0.0), None);
    assert_eq!(values_taken(&received), [1, 1, 1, 1]);
}
