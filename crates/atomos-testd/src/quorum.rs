// SPDX-License-Identifier: Apache-2.0

//! A voter taken only while the others keep the quorum (decision 0148,
//! amended 2026-12-26): a claim or a breaker that takes this server's voter
//! of its cluster's etcd -- k3s frozen, starved, stopped or killed, as an
//! attack does on a member and as the running cluster's breakers do -- is
//! asked or broken only once the other voters keep the cluster's quorum
//! without it. Taken while they do not, it would end the quorum, every
//! other server's k3s with it, and whatever was asked of them next would be
//! red by chance (the cluster's QEMU run of 2026-12-26: a member killed its
//! k3s while one other voter stood beside it, and the founder's k3s exited
//! as its leader election was lost).
//!
//! Asked of etcd itself, never of Kubernetes, whose node that is `Ready`
//! says nothing of its etcd member: of the member on this server, at k3s's
//! HTTP listener for it, its members as etcd lists them -- each a voter or
//! a learner, which counts for no quorum -- and from its metrics the other
//! voters its raft streams reach now. etcd marks a peer inactive once a
//! read or a write on its streams fails, a stopped member's within the
//! streams' five seconds; another member's own client port, which k3s
//! serves gRPC alone on, is asked nothing. Of `V` voters, this one among
//! them, the others keep the quorum without it where more than half of `V`
//! of them are reached. A server that is no voter takes
//! none, and one with no other member beside it has no quorum but its own
//! to keep. Where the others do not keep it yet, it is asked again until
//! they do, for as long as a k3s start takes -- what brings a voter that
//! was stopped or killed back, and what makes a member that joins a voter
//! -- and where that ends, the claim or the breaker fails, saying how many
//! of how many voters answered, and why each it did not count was not. It
//! never passes by being left out. A wait that ended so makes the next
//! look once only, until a look finds the quorum kept again: the start
//! waited for did not come, and every attack and breaker after it waiting
//! as long again would outlast what the harness waits for the round. And
//! where this server's own etcd takes no connection, its voter is down
//! already: what takes it takes nothing more.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_etcd::Etcd;
use atomos_etcd::client::{Client, K3S, Place};
use atomos_etcd::quorum::kept_without_this;
use atomos_monotonic::Clock;

/// How long the other voters are waited for to keep the quorum without
/// this one: a start of k3s, which brings a voter stopped or killed back
/// and makes a member that joins a voter -- the time the attack round gives
/// a machine to be back ([`crate::attacks::BACK_WITHIN`]), and the bound the
/// updater's admission of a restart waits ([`atomos_etcd::turn::WITHIN`]).
pub(crate) const KEPT_WITHIN: Duration = crate::attacks::BACK_WITHIN;

/// When the last wait on this machine ended short, where none found the
/// quorum kept since.
static ENDED_SHORT: Mutex<Option<Instant>> = Mutex::new(None);

/// What says whether this server's voter may be taken now: [`kept`] on the
/// machine, a stand-in in a test.
pub(crate) type Kept = fn() -> Result<(), String>;

/// Whether this server's voter may be taken now, asked of its etcd on the
/// machine ([`K3S`]) for as long as [`KEPT_WITHIN`] -- once only where the
/// last wait ended short ([`ENDED_SHORT`]).
///
/// # Errors
///
/// As [`kept_without_this`]; and where no client of etcd could be made of
/// its files, at once.
pub(crate) fn kept() -> Result<(), String> {
    kept_at(K3S)
}

/// [`kept`], of the etcd at `place`.
///
/// # Errors
///
/// As [`kept`].
fn kept_at(place: Place<'_>) -> Result<(), String> {
    let etcd = Client::at(place, unchecked()).map_err(said_whole)?;
    remembered(&etcd, &atomos_monotonic::Monotonic, &ENDED_SHORT)
}

/// Whether the other voters keep the quorum without this one, asked as
/// [`kept`] asks it but waited for whole, whatever a wait before it came
/// to: the line's question once another member that was stopped goes on
/// (`quorum`), whose streams take seconds to come back. Kept, what was
/// remembered of a wait that ended short is forgotten.
///
/// # Errors
///
/// As [`kept_without_this`]; and where no client of etcd could be made of
/// its files, at once.
pub(crate) fn whole() -> Result<(), String> {
    whole_at(K3S)
}

/// How the test image's member of etcd is judged: by nothing. Its chain is
/// k3s's own authority's on the machine under test -- a world the test
/// stands up itself, which no revocation list or register names.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// `error` as text, said whole, the causes under it with it.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the mapper `map_err` hands every error of etcd's to, by value"
)]
fn said_whole(error: atomos_etcd::Error) -> String {
    atomos_error::said(&error)
}

/// [`whole`], of the etcd at `place`.
///
/// # Errors
///
/// As [`whole`].
fn whole_at(place: Place<'_>) -> Result<(), String> {
    let etcd = Client::at(place, unchecked()).map_err(said_whole)?;
    let whole =
        kept_without_this(&etcd, &atomos_monotonic::Monotonic, KEPT_WITHIN).map_err(said_whole);
    let mut ended = ENDED_SHORT.lock().unwrap_or_else(PoisonError::into_inner);
    *ended = ended.filter(|_| whole.is_err());
    whole
}

/// [`kept_without_this`] for as long as [`KEPT_WITHIN`], or once only where
/// `ended` says a wait ended short since the quorum was last found kept --
/// and `ended` kept for the next: when the wait that ended short did, or
/// none once the quorum is kept.
///
/// # Errors
///
/// As [`kept_without_this`], said as this server's voter not taken, and
/// when the wait before ended where this one looked once.
fn remembered(
    etcd: &dyn Etcd,
    clock: &impl Clock,
    ended: &Mutex<Option<Instant>>,
) -> Result<(), String> {
    let mut ended = ended.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = match *ended {
        None => kept_without_this(etcd, clock, KEPT_WITHIN).map_err(said_whole),
        Some(at) => kept_without_this(etcd, clock, Duration::ZERO).map_err(|why| {
            format!(
                "{why} (looked at once: a wait of {} s for it ended short {} s before)",
                KEPT_WITHIN.as_secs(),
                clock.now().saturating_duration_since(at).as_secs()
            )
        }),
    };
    let since = ended.unwrap_or_else(|| clock.now());
    *ended = kept.as_ref().err().map(|_| since);
    kept.map_err(|why| format!("this server's voter was not taken: {why}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use atomos_etcd::answers::{Member, Members};
    use atomos_etcd::client::K3S;
    use atomos_etcd::quorum::{ANSWERED_WITHIN, LOOKED_AGAIN};
    use atomos_etcd::{Error, Etcd};
    use atomos_monotonic::{Clock as _, Moved, Now as _};

    use super::{KEPT_WITHIN, remembered};

    /// Three voters, this server the first.
    fn three() -> Members {
        Members {
            answering: 1,
            members: (1..=3).map(|id| Member { id, learner: false }).collect(),
        }
    }

    /// A stand-in for etcd's member here: `listed`, its streams reaching
    /// `reached`.
    struct StoodIn {
        listed: Members,
        reached: BTreeSet<u64>,
    }

    impl Etcd for StoodIn {
        fn members(&self) -> Result<Option<Members>, Error> {
            Ok(Some(self.listed.clone()))
        }

        fn reached(&self) -> Result<BTreeSet<u64>, Error> {
            Ok(self.reached.clone())
        }
    }

    fn stood_in(listed: Members, reached: &[u64]) -> StoodIn {
        StoodIn {
            listed,
            reached: reached.iter().copied().collect(),
        }
    }

    #[test]
    fn the_bound_is_the_attack_round_s_and_the_updater_s() {
        // Oracle: decision 0148, amended 2026-12-26 -- a start of k3s, the
        // one bound the attack round, the daemon and the updater's
        // admission of a restart each wait.
        assert_eq!(KEPT_WITHIN, crate::attacks::BACK_WITHIN);
        assert_eq!(KEPT_WITHIN, atomos_etcd::turn::WITHIN);
    }

    #[test]
    fn a_wait_that_ended_short_makes_the_next_look_once_until_the_quorum_is_kept() {
        // Requirement: a quorum that does not come back costs the round
        // one wait, not one an attack or a breaker -- each up to minutes,
        // which would outlast what the harness waits for the round.
        // Technique: state transitions over what was remembered: none,
        // ended short, kept again. Oracle: the clock, which moves only by
        // the waits, and the remembered instant.
        let ended = Mutex::new(None);
        let clock = Moved::new();
        let gone = stood_in(three(), &[3]);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.starts_with(
                "this server's voter was not taken: the other voters did not keep the cluster's \
                 quorum without this one within 240 s -- "
            ),
            "{why}"
        );
        let after = clock.now();
        assert_eq!(*ended.lock().expect("ended"), Some(after));
        // The next looks once, and says when the wait before it ended:
        // three pauses between looks later.
        clock.pause(LOOKED_AGAIN * 3, atomos_monotonic::Pausing::RemoteBackoff);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.ends_with("(looked at once: a wait of 240 s for it ended short 6 s before)"),
            "{why}"
        );
        assert_eq!(clock.now() - after, LOOKED_AGAIN * 3);
        // And the next again: counted from the wait that ended short, not
        // from the look before.
        clock.pause(LOOKED_AGAIN, atomos_monotonic::Pausing::RemoteBackoff);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.ends_with("(looked at once: a wait of 240 s for it ended short 8 s before)"),
            "{why}"
        );
        assert_eq!(*ended.lock().expect("ended"), Some(after));
        // Kept again: forgotten, and the next waits whole again.
        let back = stood_in(three(), &[2, 3]);
        assert_eq!(remembered(&back, &clock, &ended), Ok(()));
        assert_eq!(*ended.lock().expect("ended"), None);
        let later = clock.now();
        assert!(remembered(&gone, &clock, &ended).is_err());
        assert_eq!(clock.now() - later, KEPT_WITHIN);
    }

    #[test]
    fn the_document_s_example_of_a_voter_not_taken_is_what_the_daemon_says() {
        // Requirement: docs/boot/testd.md shows the line of an attack not
        // made for the quorum as the daemon writes it, word for word (the
        // review of block quorumfirst, finding 6). Technique: the line made
        // by the code for the document's case -- three voters, this one 1,
        // the one at 144591e4d196a778 unreached -- and found in the document.
        // Oracle: the document.
        let gone = stood_in(
            Members {
                answering: 1,
                members: [1, 0x1445_91e4_d196_a778, 3]
                    .into_iter()
                    .map(|id| Member { id, learner: false })
                    .collect(),
            },
            &[3],
        );
        let why =
            remembered(&gone, &Moved::new(), &Mutex::new(None)).expect_err("the quorum is short");
        let line = format!(
            "TESTD failed k3s:below_the_base [atomos.project.yaml: sites.cluster:14:7]\tnot made: \
             {why}\n"
        );
        assert!(
            include_str!("../../../docs/boot/testd.md").contains(&line),
            "{line}"
        );
    }

    #[test]
    fn a_look_takes_two_questions_time_at_most() {
        // The members, and the member's metrics: the bound
        // the harness adds to its own for a breaker that takes a voter
        // (atomos_test_world::answer::VOTER_WAITED): the members, and
        // then the metrics.
        assert_eq!(
            atomos_test_world::answer::VOTER_WAITED,
            KEPT_WITHIN + LOOKED_AGAIN + ANSWERED_WITHIN * 2
        );
    }

    #[test]
    fn the_files_are_the_k3s_module_s_and_the_address_k3s_s_http_listener() {
        // The directory k3s's certificates are in: the one definition,
        // atomos-config's. And the listener k3s gives etcd's HTTP clients
        // on the loopback, which no configuration of atomos's moves: beside
        // etcd's client port, which serves gRPC alone (etcd's own line at
        // its start in the cluster's QEMU run of 2026-12-26).
        let tls = atomos_config::project::K3S_TLS;
        assert_eq!(atomos_etcd::client::K3S_ETCD_TLS, format!("{tls}/etcd"));
        assert_eq!(K3S.files.authority, format!("{tls}/etcd/server-ca.crt"));
        assert_eq!(K3S.files.certificate, format!("{tls}/etcd/client.crt"));
        assert_eq!(K3S.files.key, format!("{tls}/etcd/client.key"));
        // The files systemd hands the updater's admission and rejoin are
        // the ones this daemon reads (roadmap M5.244).
        assert_eq!(
            atomos_config::schema::update::ETCD_CREDENTIALS.map(|(_, file)| file),
            [K3S.files.authority, K3S.files.certificate, K3S.files.key]
        );
        assert_eq!(K3S.client, "https://127.0.0.1:2382");
        assert_ne!(atomos_config::project::ETCD_CLIENT_PORT, 2382);
        // And the client port asked whether etcd runs at all is the one
        // atomos-config gives etcd: moved there, a probe of the old one would
        // read a running etcd as down and take its voter.
        assert_eq!(
            K3S.port,
            format!(
                "https://127.0.0.1:{}",
                atomos_config::project::ETCD_CLIENT_PORT
            )
        );
    }

    #[test]
    fn a_machine_without_etcd_s_files_takes_no_voter_and_says_which_is_missing() {
        // Technique: error guessing -- a machine whose k3s never laid down
        // its client: refused at once, never passed. Oracle: the files'
        // own absence on the host the tests run on, which runs no k3s:
        // where it does, this test is the wrong one for it.
        assert!(
            !std::path::Path::new(K3S.files.authority).exists(),
            "{} is on this host",
            K3S.files.authority
        );
        for why in [
            super::kept().expect_err("no etcd on the host"),
            super::whole().expect_err("no etcd on the host"),
        ] {
            assert!(
                why.starts_with(&format!("{} could not be read: ", K3S.files.authority)),
                "{why}"
            );
        }
    }

    /// The member of a cluster's etcd on the machine, alone in its cluster,
    /// over mutual TLS on the loopback as k3s's HTTP listener for it
    /// answers: the daemon's two questions asked of it as the machine asks
    /// them, by the files.
    mod over_tls {
        use std::sync::Arc;
        use std::time::SystemTime;

        use atomos_cryptography::tls::Server;
        use atomos_cryptography::tls::revocation::{Checked, Unchecked};
        use atomos_etcd::client::{Files, Place};
        use atomos_pki::authority::Root;
        use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};

        use super::super::{kept_at, whole_at};

        /// An address nothing on the loopback listens at.
        const REFUSING: &str = "https://127.0.0.1:1";

        /// The member's server, alone in its cluster.
        struct Alone {
            tls: Arc<Server>,
        }

        impl Origin for Alone {
            fn greeting(&self) -> Greeting {
                Greeting::Tls(Arc::clone(&self.tls))
            }

            fn answer(&self, asked: &Asked<'_>) -> Answer {
                match (asked.request().method(), asked.request().target()) {
                    ("POST", "/v3/cluster/member/list") => Answer::new(200).with_body(
                        br#"{"header":{"member_id":"1"},"members":[{"ID":"1"}]}"#.to_vec(),
                    ),
                    _ => Answer::new(404).with_body(b"404 page not found\n".to_vec()),
                }
            }
        }

        #[test]
        fn a_member_alone_takes_nobody_s_quorum_asked_by_the_files() {
            // Technique: an integration over the loopback, as the machine
            // asks: the client made of the files k3s keeps. Oracle: etcd's
            // quorum -- a member alone has none but its own to keep; and a
            // file missing refuses before etcd is asked.
            let now = SystemTime::now();
            let signed =
                atomos_engine::world::signed(now, &["127.0.0.1".to_owned()]).expect("the world");
            let cluster = atomos_engine::world::authority().expect("its authority");
            let at_key = signed
                .clock
                .find("-----BEGIN PRIVATE KEY-----")
                .expect("its key");
            let (certificate, key) = signed.clock.split_at(at_key);
            let clients = Root::made("lab", "lab.example", now).expect("etcd's own authority");
            let client = clients
                .clients(now)
                .and_then(|issuing| issuing.client("node2.lab.example", now))
                .expect("the client's certificate");
            let alone = http::Server::start(
                Alone {
                    tls: Arc::new(
                        Server::presenting_and_asking(
                            certificate.as_bytes(),
                            key.as_bytes(),
                            clients.certificate().expect("its certificate").as_bytes(),
                            Checked::Not(Unchecked::TestAuthority),
                        )
                        .expect("a member's TLS"),
                    ),
                },
                Settings::closing("a member of etcd's"),
            );
            let directory = tempfile::tempdir().expect("a directory");
            let written = |name: &str, content: &[u8]| {
                let path = directory.path().join(name);
                std::fs::write(&path, content).expect("written");
                path.to_string_lossy().into_owned()
            };
            let (authority, certificate, key) = (
                written("server-ca.crt", cluster.as_bytes()),
                written("client.crt", client.certificate().as_bytes()),
                written("client.key", client.key().expose_secret().as_bytes()),
            );
            let at = format!("https://{}", alone.address());
            let place = Place {
                client: &at,
                port: REFUSING,
                files: Files {
                    authority: &authority,
                    certificate: &certificate,
                    key: &key,
                },
            };
            assert_eq!(kept_at(place), Ok(()));
            assert_eq!(whole_at(place), Ok(()));
            let none = Place {
                files: Files {
                    key: "/nonexistent/client.key",
                    ..place.files
                },
                ..place
            };
            assert!(kept_at(none).is_err_and(|said| said.starts_with("/nonexistent")));
            assert!(whole_at(none).is_err_and(|said| said.starts_with("/nonexistent")));
        }
    }
}
