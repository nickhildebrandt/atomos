// SPDX-License-Identifier: Apache-2.0

//! The member of a cluster's etcd on the machine, over mutual TLS on the
//! loopback as k3s's HTTP listener for it answers: a server showing a
//! certificate the cluster's authority issued for 127.0.0.1 and asking
//! every client for one the clients' authority issued -- answering its
//! members, its metrics, a lease and a transaction as etcd's gateway does.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use atomos_cryptography::tls::Server;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_etcd::answers::Transacted;
use atomos_etcd::client::{Client, Files, Place};
use atomos_etcd::quorum::{Standing, looked};
use atomos_etcd::{Error, Etcd, Expected, Keys, Then};
use atomos_pki::authority::Root;
use atomos_secret::credential::NOT_GIVEN;
use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};

/// An address nothing on the loopback listens at.
const REFUSING: &str = "https://127.0.0.1:1";

/// One byte past the most of an answer of the gateway's read.
const LONGER_THAN_AN_ANSWER: usize = (64 << 10) + 1;

/// The member's server: the members it lists, and every body posted to it.
struct Member {
    tls: Arc<Server>,
    posted: Arc<Mutex<Vec<(String, String)>>>,
}

/// The members it lists: itself and two others, the third listed at two
/// addresses.
const LISTED: &str = r#"{"header":{"member_id":"1"},"members":[{"ID":"1","clientURLs":["https://10.9.1.11:2379"]},{"ID":"2","clientURLs":["https://10.9.1.12:2379"]},{"ID":"3","isLearner":false,"clientURLs":["https://10.9.1.13:2379","https://10.9.2.13:2379"]}]}"#;

impl Origin for Member {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(&self.tls))
    }

    fn answer(&self, asked: &Asked<'_>) -> Answer {
        let target = asked.request().target();
        if asked.request().method() == "POST" {
            self.posted.lock().expect("kept").push((
                target.to_owned(),
                String::from_utf8_lossy(asked.body()).into_owned(),
            ));
        }
        let corpus = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/read_etcd_answers/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the corpus")
        };
        match (asked.request().method(), target) {
            ("POST", "/v3/cluster/member/list") if asked.body() == b"{}" => {
                Answer::new(200).with_body(LISTED.as_bytes().to_vec())
            }
            ("GET", "/metrics") => Answer::new(200).with_body(corpus("metrics.txt")),
            // The sites' agreement member: its members, its status, and a
            // change of its voters, each as the gateway answers them.
            (
                "POST",
                "/sites/v3/cluster/member/list"
                | "/sites/v3/cluster/member/promote"
                | "/sites/v3/cluster/member/remove"
                | "/sites/v3/cluster/member/add",
            ) => Answer::new(200).with_body(corpus("added.json")),
            ("POST", "/sites/v3/maintenance/status") => {
                Answer::new(200).with_body(corpus("status.json"))
            }
            ("POST", "/v3/lease/grant" | "/sites/v3/lease/grant") => {
                Answer::new(200).with_body(corpus("granted.json"))
            }
            ("POST", "/v3/kv/txn" | "/sites/v3/kv/txn") => {
                Answer::new(200).with_body(corpus("held.json"))
            }
            // A member list longer than any etcd answers, past its bound.
            ("POST", "/long/v3/cluster/member/list") => {
                Answer::new(200).with_body(vec![b' '; LONGER_THAN_AN_ANSWER])
            }
            // An answer of no text, which no reading takes.
            ("GET", "/garbled/metrics") => Answer::new(200).with_body(vec![0xff, 0xfe]),
            // etcd refusing a request: its gateway's error, as JSON.
            ("POST", "/refusing/v3/lease/grant" | "/refusing/v3/kv/txn") => Answer::new(503)
                .with_body(br#"{"error":"etcdserver: no leader","code":14}"#.to_vec()),
            ("POST", "/garbled/v3/lease/grant" | "/garbled/v3/kv/txn") => {
                Answer::new(200).with_body(b"{}".to_vec())
            }
            _ => Answer::new(404).with_body(b"404 page not found\n".to_vec()),
        }
    }
}

/// The member on the loopback, and the files k3s keeps for etcd's client,
/// written.
struct Lab {
    own: http::Server<Member>,
    posted: Arc<Mutex<Vec<(String, String)>>>,
    /// Where the files are, kept for as long as the lab is.
    _directory: tempfile::TempDir,
    authority: String,
    certificate: String,
    key: String,
    /// A file of no text.
    binary: String,
}

impl Lab {
    fn files(&self) -> Files<'_> {
        Files {
            authority: &self.authority,
            certificate: &self.certificate,
            key: &self.key,
        }
    }

    fn at(&self) -> String {
        format!("https://{}", self.own.address())
    }

    /// A client of the member at `client`, its port `port`.
    fn client(&self, client: &str, port: &str) -> Client {
        Client::at(
            Place {
                client,
                port,
                files: self.files(),
            },
            unchecked(),
        )
        .expect("a client of etcd")
    }
}

/// Nothing judged by revocation: every authority of the lab is the test's
/// own.
fn unchecked() -> Checked {
    Checked::Not(Unchecked::TestAuthority)
}

/// The lab: the member's certificate for the loopback, as the test world
/// signs one for an address, and its authority, the cluster's; the
/// client's, of an authority of its own that the member asks clients'
/// certificates of.
fn lab() -> Lab {
    let now = SystemTime::now();
    let signed = atomos_engine::world::signed(now, &["127.0.0.1".to_owned()]).expect("the world");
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
    let tls = Arc::new(
        Server::presenting_and_asking(
            certificate.as_bytes(),
            key.as_bytes(),
            clients.certificate().expect("its certificate").as_bytes(),
            unchecked(),
        )
        .expect("a member's TLS"),
    );
    let posted = Arc::new(Mutex::new(Vec::new()));
    let own = http::Server::start(
        Member {
            tls,
            posted: Arc::clone(&posted),
        },
        Settings::closing("a member of etcd's"),
    );
    let directory = tempfile::tempdir().expect("a directory");
    let written = |name: &str, content: &[u8]| {
        let path = directory.path().join(name);
        std::fs::write(&path, content).expect("written");
        path.to_string_lossy().into_owned()
    };
    Lab {
        authority: written("server-ca.crt", cluster.as_bytes()),
        certificate: written("client.crt", client.certificate().as_bytes()),
        key: written("client.key", client.key().expose_secret().as_bytes()),
        binary: written("binary", &[0xff, 0xfe, 0x00]),
        _directory: directory,
        posted,
        own,
    }
}

/// `asked`, its error said as its message.
fn said<T>(asked: Result<T, atomos_etcd::Error>) -> Result<T, String> {
    asked.map_err(|error| atomos_error::said(&error))
}

#[test]
fn etcd_is_asked_its_members_and_the_members_it_reaches_showing_a_certificate() {
    // Technique: an integration over the loopback: the client made of the
    // files k3s keeps, the member list and the metrics asked of the member
    // on the machine, a refusal of the question, an answer past its bound,
    // and the member taking no connection. Oracle: etcd's gateway and its
    // metrics, and the server's demand for a client certificate (a client
    // without one completes no handshake).
    let lab = lab();
    let etcd = lab.client(&lab.at(), REFUSING);
    let members = etcd.members().expect("its members").expect("answered");
    assert_eq!(members.answering, 1);
    assert_eq!(
        members
            .members
            .iter()
            .map(|member| member.id)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(
        etcd.reached().expect("its metrics"),
        BTreeSet::from([0x1445_91e4_d196_a778])
    );
    // Shown, the client says where it asks, and nothing of the TLS it
    // holds, its key among it.
    assert_eq!(
        format!("{etcd:?}"),
        format!(
            "Client {{ listener: {:?}, port: {REFUSING:?}, .. }}",
            lab.at()
        )
    );
    // A question etcd does not answer: its status and its words.
    let elsewhere = lab.client(&format!("{}/elsewhere", lab.at()), REFUSING);
    assert_eq!(
        said(elsewhere.members()),
        Err("HTTP 404: 404 page not found".to_owned())
    );
    assert_eq!(
        said(elsewhere.reached()),
        Err("HTTP 404: 404 page not found".to_owned())
    );
    // Metrics it does not answer: no other voter counted, each said why.
    let why = "this member's metrics were not read: HTTP 404: 404 page not found";
    assert_eq!(
        looked(&elsewhere, &members),
        Standing::Short {
            voters: 3,
            answered: 0,
            learners: 0,
            uncounted: vec![(2, why.to_owned()), (3, why.to_owned())],
        }
    );
    // An answer that is no text: refused, never read as metrics.
    let garbled = lab.client(&format!("{}/garbled", lab.at()), REFUSING);
    assert_eq!(
        said(garbled.reached()),
        Err("the answer is no UTF-8 text".to_owned())
    );
    // An answer longer than its bound: refused unread, never taken whole.
    let long = lab.client(&format!("{}/long", lab.at()), REFUSING);
    assert_eq!(
        said(long.members()),
        Err(format!(
            "the answer of {} is longer than the {} bytes it may be",
            &lab.at()["https://".len()..],
            atomos_etcd::answers::LONGEST
        ))
    );
    // This server's etcd taking no connection at either port: none, its
    // voter down.
    let down = lab.client(REFUSING, REFUSING);
    assert_eq!(down.members(), Ok(None));
    // Its HTTP listener refusing while its client port takes a connection:
    // the listener is not where k3s has it, and nothing is known of the
    // voter.
    let moved = lab.client(REFUSING, &lab.at());
    assert_eq!(
        said(moved.members()),
        Err(format!(
            "{REFUSING} refuses while etcd's client port {} takes a connection",
            lab.at()
        ))
    );
}

#[test]
fn a_lease_is_granted_and_a_transaction_run_as_the_gateway_takes_them() {
    // Technique: an integration over the loopback: the turn's two
    // questions posted to the member, and their answers read; etcd refusing
    // each, and answering what is no such answer. Oracle: etcd's gateway --
    // the paths and the bodies it reads, and the answers in the corpus,
    // which are its answers' shape.
    let lab = lab();
    let etcd = lab.client(&lab.at(), REFUSING);
    assert_eq!(etcd.granted(600), Ok(7_587_869_473_925_548_037));
    assert_eq!(
        etcd.compared(
            "/atomos/voters/turn",
            &Expected::Absent,
            &Then::Put {
                value: b"1".to_vec(),
                lease: 7_587_869_473_925_548_037,
            }
        ),
        Ok(Transacted {
            succeeded: false,
            value: Some(b"144591e4d196a778".to_vec()),
        })
    );
    assert_eq!(
        *lab.posted.lock().expect("kept"),
        [
            ("/v3/lease/grant".to_owned(), r#"{"TTL":"600"}"#.to_owned()),
            (
                "/v3/kv/txn".to_owned(),
                r#"{"compare":[{"key":"L2F0b21vcy92b3RlcnMvdHVybg==","target":"CREATE","result":"EQUAL","create_revision":"0"}],"success":[{"request_put":{"key":"L2F0b21vcy92b3RlcnMvdHVybg==","value":"MQ==","lease":"7587869473925548037"}}],"failure":[{"request_range":{"key":"L2F0b21vcy92b3RlcnMvdHVybg=="}}]}"#
                    .to_owned()
            ),
        ]
    );
    let refusing = lab.client(&format!("{}/refusing", lab.at()), REFUSING);
    let refused = r#"HTTP 503: {"error":"etcdserver: no leader","code":14}"#.to_owned();
    assert_eq!(said(refusing.granted(600)), Err(refused.clone()));
    assert_eq!(
        said(refusing.compared("/k", &Expected::Absent, &Then::Delete)),
        Err(refused)
    );
    let garbled = lab.client(&format!("{}/garbled", lab.at()), REFUSING);
    assert_eq!(said(garbled.granted(600)), Err("no header".to_owned()));
    assert_eq!(
        said(garbled.compared("/k", &Expected::Absent, &Then::Delete)),
        Err("no header".to_owned())
    );
}

#[test]
fn the_sites_group_s_voters_are_listed_asked_their_status_and_changed_by_the_gateway() {
    // Technique: an integration over the loopback: the members, the status
    // of the member asked and of a member at its client addresses -- the
    // first refusing, the second answering, and a member with none --, and
    // a change posted. Oracle: etcd's gateway -- its paths, the bodies it
    // reads, and the answers in the corpus, its answers' shape.
    use atomos_etcd::Expected;
    use atomos_etcd::answers::Listed;
    use atomos_etcd::voters::{Change, Voters};

    let lab = lab();
    let sites = format!("{}/sites", lab.at());
    let etcd = lab.client(&sites, REFUSING);
    let listed = etcd.listed().expect("its members");
    assert_eq!(listed.len(), 2);
    assert!(listed[1].learner && listed[1].name.is_empty());
    assert_eq!(said(etcd.status().map(|status| status.committed)), Ok(52));
    let at = |clients: Vec<String>| Listed {
        id: 10_276_657_743_932_975_437,
        name: "gw-berlin".to_owned(),
        peers: Vec::new(),
        clients,
        learner: false,
    };
    assert_eq!(
        said(
            etcd.status_of(&at(vec![REFUSING.to_owned(), sites.clone()]))
                .map(|status| status.applied)
        ),
        Ok(51)
    );
    assert_eq!(
        said(etcd.status_of(&at(Vec::new()))),
        Err("the member 8e9e05c52164694d has no client address".to_owned())
    );
    assert!(said(etcd.status_of(&at(vec![REFUSING.to_owned()]))).is_err());
    let promoted = etcd
        .changed(&Change::Promoted(6_777_240_398_787_632_436))
        .expect("changed");
    assert_eq!(promoted.len(), 2);
    let posted = lab.posted.lock().expect("kept").clone();
    assert!(posted.contains(&(
        "/sites/v3/cluster/member/promote".to_owned(),
        r#"{"ID":"6777240398787632436"}"#.to_owned()
    )));
    assert!(posted.contains(&("/sites/v3/maintenance/status".to_owned(), "{}".to_owned())));
    // The members asked of the group as it committed them.
    assert!(posted.contains(&(
        "/sites/v3/cluster/member/list".to_owned(),
        r#"{"linearizable":true}"#.to_owned()
    )));
    // The group's claim: a lease of a minute, and the claim put under it
    // where none is there -- the one there read where one is.
    assert_eq!(
        etcd.claimed(&Expected::Absent, b"1:voter"),
        Ok(atomos_etcd::answers::Transacted {
            succeeded: false,
            value: Some(b"144591e4d196a778".to_vec()),
        })
    );
    let posted = lab.posted.lock().expect("kept").clone();
    assert_eq!(
        posted[posted.len() - 2..],
        [
            ("/sites/v3/lease/grant".to_owned(), r#"{"TTL":"60"}"#.to_owned()),
            (
                "/sites/v3/kv/txn".to_owned(),
                r#"{"compare":[{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0=","target":"CREATE","result":"EQUAL","create_revision":"0"}],"success":[{"request_put":{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0=","value":"MTp2b3Rlcg==","lease":"7587869473925548037"}}],"failure":[{"request_range":{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0="}}]}"#
                    .to_owned()
            ),
        ]
    );
    // Given back: deleted where it still holds this proposer's claim.
    assert!(etcd.released(b"1:voter").is_ok());
    let posted = lab.posted.lock().expect("kept").clone();
    assert_eq!(
        posted.last(),
        Some(&(
            "/sites/v3/kv/txn".to_owned(),
            r#"{"compare":[{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0=","target":"VALUE","result":"EQUAL","value":"MTp2b3Rlcg=="}],"success":[{"request_delete_range":{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0="}}],"failure":[{"request_range":{"key":"L2F0b21vcy9zaXRlcy92b3RlcnMvY2xhaW0="}}]}"#
                .to_owned()
        ))
    );
    let refusing = lab.client(&format!("{}/refusing", lab.at()), REFUSING);
    assert!(refusing.claimed(&Expected::Absent, b"1:voter").is_err());
}

#[test]
fn files_that_make_no_client_of_etcd_are_each_named() {
    // Technique: error guessing over the three files, each missing and each
    // of the wrong kind. Oracle: the path or the part named first in the
    // refusal.
    let lab = lab();
    let files = lab.files();
    for (broken, why) in [
        (
            Files {
                authority: "/nonexistent/server-ca.crt",
                ..files
            },
            "/nonexistent/server-ca.crt could not be read".to_owned(),
        ),
        (
            Files {
                certificate: "/nonexistent/client.crt",
                ..files
            },
            "/nonexistent/client.crt could not be read".to_owned(),
        ),
        (
            Files {
                key: "/nonexistent/client.key",
                ..files
            },
            "/nonexistent/client.key could not be read".to_owned(),
        ),
        (
            Files {
                key: &lab.authority,
                ..files
            },
            "etcd's client certificate: ".to_owned(),
        ),
        (
            Files {
                authority: &lab.key,
                ..files
            },
            format!("{}: ", lab.key),
        ),
        (
            Files {
                authority: &lab.binary,
                ..files
            },
            format!("{}: the roots given hold no certificate", lab.binary),
        ),
    ] {
        let at = lab.at();
        assert!(
            Client::at(
                Place {
                    client: &at,
                    port: REFUSING,
                    files: broken,
                },
                unchecked(),
            )
            .is_err_and(|said| said.to_string().starts_with(&why)),
            "{why}"
        );
    }
}

#[test]
fn files_k3s_has_not_made_yet_are_named_together_before_any_is_parsed() {
    // Technique: partition -- one file handed as not made yet, two, and a
    // file that holds the sentence and more. Oracle: the refusal names
    // each file not made yet by its path, in the client's order, and no
    // parser's word; a file that is more than the sentence is parsed.
    let lab = lab();
    let files = lab.files();
    let directory = tempfile::tempdir().expect("a directory");
    let written = |name: &str, content: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, content).expect("written");
        path.to_string_lossy().into_owned()
    };
    let unmade_key = written("client.key", NOT_GIVEN);
    let unmade_authority = written("server-ca.crt", NOT_GIVEN);
    let more = written("client.crt", &format!("{NOT_GIVEN}\n"));
    let at = lab.at();
    let made = |files: Files<'_>| {
        Client::at(
            Place {
                client: &at,
                port: REFUSING,
                files,
            },
            unchecked(),
        )
        .map(|_| ())
    };
    assert_eq!(
        made(Files {
            key: &unmade_key,
            ..files
        }),
        Err(Error::NotMadeYet(vec![unmade_key.clone()]))
    );
    assert_eq!(
        made(Files {
            authority: &unmade_authority,
            key: &unmade_key,
            ..files
        })
        .map_err(|error| error.to_string()),
        Err(format!(
            "k3s has not made {unmade_authority} and {unmade_key} yet"
        ))
    );
    assert!(
        made(Files {
            certificate: &more,
            ..files
        })
        .is_err_and(|said| said.to_string().starts_with("etcd's client certificate: ")),
    );
}
