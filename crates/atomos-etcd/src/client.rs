// SPDX-License-Identifier: Apache-2.0

//! The member of a cluster's etcd on this server, asked over mutual TLS at
//! the listener k3s gives etcd's HTTP clients on the loopback (decision
//! 0148, amended 2026-12-26): its JSON gateway and its metrics. etcd's
//! client port, 2379, serves gRPC alone beside it (etcd's own line at its
//! start, `"traffic":"grpc"`, in the cluster's QEMU run of 2026-12-26), and
//! is asked only whether it takes a connection; another member's own
//! listener is its loopback's, and is asked nothing.
//!
//! The sites' agreement member (decision 0081 as amended 2026-12-31) is
//! asked the same way at its own place ([`SITES`]): etcd alone serves its
//! gateway and gRPC on one client address, so both of its addresses are
//! that one; and for a change of its voter set ([`crate::voters`]) every
//! other member is asked its status at the client addresses the member
//! list names, under the sites' authorities alone.
//!
//! It is asked by the one HTTPS client, under the policy the register
//! holds for it ([`atomos_http_agent::policy::QUORUM`]): a connection taken
//! within its step's time -- a member stopped where it is answers nothing
//! -- and a question answered whole within the policy's deadline, over
//! HTTPS alone, no redirect followed, reaching the two addresses of its
//! [`Place`] and no other host.

use std::collections::BTreeSet;

use atomos_cryptography::base64;
use atomos_cryptography::tls;
use atomos_cryptography::tls::revocation::Checked;
use atomos_error::said;
use atomos_http_agent::policy::QUORUM;
use atomos_http_agent::{Answer, Bound, Failure, Step, Unsucceeded, succeeded};
use atomos_secret::credential::is_given;

use crate::answers::{self, Listed, Members, Status, Transacted};
use crate::quorum::ANSWERED_WITHIN;
use crate::voters::{CLAIM, CLAIMED_FOR, Change, Voters};
use crate::{Error, Etcd, Expected, Keys, Then};

/// Where k3s has its member of etcd answer this server, and the files a
/// client of it is taken by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The listener k3s gives etcd's HTTP clients on the loopback
    /// (`listen-client-http-urls`): its JSON gateway and its metrics.
    pub client: &'a str,
    /// etcd's client port on the loopback, which k3s serves gRPC alone
    /// on: asked only whether it takes a connection, where
    /// [`Place::client`] refuses one -- both refusing, k3s is down and its
    /// voter with it; this one taking it, the HTTP listener is not where
    /// k3s has it, and nothing is known of the voter.
    pub port: &'a str,
    /// The files a client is taken by.
    pub files: Files<'a>,
}

/// Where a client of etcd finds what it is taken by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Files<'a> {
    /// The authority every member's server certificate is taken by: the
    /// cluster's own, which the vault laid down.
    pub authority: &'a str,
    /// The client's certificate, which etcd's own authority issued and
    /// etcd asks for.
    pub certificate: &'a str,
    /// Its key.
    pub key: &'a str,
}

/// The directory k3s keeps etcd's certificates in, under its data
/// (`atomos_config::project::K3S_TLS`, `etcd/`).
pub const K3S_ETCD_TLS: &str = "/var/lib/rancher/k3s/server/tls/etcd";

/// Where k3s has its member answer, and its client's files as k3s keeps
/// them: the place a server's etcd is asked at.
pub const K3S: Place<'static> = Place {
    client: "https://127.0.0.1:2382",
    port: "https://127.0.0.1:2379",
    files: Files {
        authority: "/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt",
        certificate: "/var/lib/rancher/k3s/server/tls/etcd/client.crt",
        key: "/var/lib/rancher/k3s/server/tls/etcd/client.key",
    },
};

/// The sites' agreement member's client port: beside k3s's etcd (2379 to
/// 2382) on a server that holds both, and no port of k3s's.
pub const SITES_CLIENT_PORT: u16 = 2385;

/// The sites' agreement member's peer port: the one the router's firewall
/// opens to the other members alone.
pub const SITES_PEER_PORT: u16 = 2386;

/// The directory the sites' agreement member's certificates are laid in
/// at every start, in memory.
pub const SITES_TLS: &str = "/run/atomos-sites-member/tls";

/// Where the sites' agreement member answers its own machine, and its
/// client's files: its client address on the loopback, which serves its
/// gateway and gRPC both.
pub const SITES: Place<'static> = Place {
    client: "https://127.0.0.1:2385",
    port: "https://127.0.0.1:2385",
    files: Files {
        authority: "/run/atomos-sites-member/tls/authorities.pem",
        certificate: "/run/atomos-sites-member/tls/client.crt",
        key: "/run/atomos-sites-member/tls/client.key",
    },
};

/// The most of a client's key read.
const LONGEST_KEY: usize = 64 << 10;

/// This server's etcd, reached at its client address over TLS, taken by
/// the cluster's own authority and showing the client's certificate.
pub struct Client {
    https: atomos_https::Client,
    /// Where etcd's HTTP clients are answered.
    listener: String,
    port: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("listener", &self.listener)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// What k3s handed a client of etcd, read and judged
/// ([`Client::handed`]): the client is made of it by [`Handed::client`].
pub struct Handed<'a> {
    /// Where the client asks, and the files it was read from.
    place: Place<'a>,
    /// The cluster's authority, as the file holds it.
    authority: Vec<u8>,
    /// The client's certificate and key.
    certified: tls::Certified,
}

impl std::fmt::Debug for Handed<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Handed")
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

impl Handed<'_> {
    /// The client of what was handed, its member's chain taken by the
    /// cluster's own authority alone, judged as `checked` says
    /// ([`Client::at`]).
    ///
    /// # Errors
    ///
    /// [`Error::Authority`] where the authority's file holds nothing a
    /// client trusts.
    pub fn client(self, checked: Checked) -> Result<Client, Error> {
        let Self {
            place,
            authority,
            certified,
        } = self;
        // PEM is ASCII text (RFC 7468): a byte that is no UTF-8 is no part
        // of a certificate, so the authority is read as OpenSSL reads its
        // bytes, and one that holds no certificate is said once, by TLS.
        let https = atomos_https::Client::trusting_only_presenting(
            QUORUM,
            &String::from_utf8_lossy(&authority),
            &certified,
            atomos_cryptography::tls::revocation::Authority::Cluster,
            checked,
        )
        .map_err(|error| Error::Authority {
            file: place.files.authority.to_owned(),
            why: said(&error),
        })?
        .reaching(place.client)
        .reaching(place.port);
        Ok(Client {
            https,
            listener: place.client.to_owned(),
            port: place.port.to_owned(),
        })
    }
}

impl Client {
    /// The etcd at `place`, reached by the files it names, its member's
    /// chain taken by the cluster's own authority alone
    /// ([`Authority::Cluster`](atomos_cryptography::tls::revocation::Authority::Cluster)):
    /// the chain, the name and the term are judged, and no list names it;
    /// the register is not asked of it yet (03-clientstanding brings that),
    /// and the connection's verdict says so. [`Client::handed`] and
    /// [`Handed::client`] in one.
    ///
    /// # Errors
    ///
    /// Where a file cannot be read, k3s has not made one yet -- each named
    /// -- or they hold nothing a client is made of.
    pub fn at(place: Place<'_>, checked: Checked) -> Result<Self, Error> {
        Self::handed(place)?.client(checked)
    }

    /// What the files `place` names hold, judged before anything else is
    /// made for a client: a caller that makes its revocation source only
    /// for a client that can be made says first what k3s has not handed.
    ///
    /// # Errors
    ///
    /// Where a file cannot be read or k3s has not made one yet -- each
    /// named -- or the certificate and key make no credential.
    pub fn handed(place: Place<'_>) -> Result<Handed<'_>, Error> {
        let files = place.files;
        let unread = |path: &str| {
            let file = path.to_owned();
            move |error: std::io::Error| Error::Unread {
                file,
                why: said(&error),
            }
        };
        let read = |path: &str| std::fs::read(path).map_err(unread(path));
        let authority = read(files.authority)?;
        let certificate = read(files.certificate)?;
        let key = std::fs::File::open(files.key)
            .and_then(|mut file| atomos_secret::whole(&mut file, LONGEST_KEY))
            .map_err(unread(files.key))?;
        let not_made: Vec<String> = [
            (is_given(&authority), files.authority),
            (is_given(&certificate), files.certificate),
            (is_given(key.expose_secret()), files.key),
        ]
        .into_iter()
        .filter(|(given, _)| !given)
        .map(|(_, file)| file.to_owned())
        .collect();
        if !not_made.is_empty() {
            return Err(Error::NotMadeYet(not_made));
        }
        let certified = tls::Certified::read(&certificate, &key)
            .map_err(|error| Error::Certificate(said(&error)))?;
        Ok(Handed {
            place,
            authority,
            certified,
        })
    }

    /// `body` posted to the gateway's `path`: etcd's answer, where it is
    /// its `200`.
    fn posted(&self, path: &str, body: &str) -> Result<String, Error> {
        answered(
            self.https
                .post(&format!("{}{path}", self.listener))
                .header("Content-Type", "application/json")
                .send(body.as_bytes(), within(answers::LONGEST)),
        )
    }
}

/// The bound of an answer's body of at most `longest` bytes: arrived
/// within the time the whole question is given.
const fn within(longest: u64) -> Bound {
    Bound::new(longest, ANSWERED_WITHIN)
}

/// What `answer` holds, judged by the one client's [`succeeded`]: the body
/// of a success, read within the bound it was asked with, as text; the
/// text etcd said with any other status.
fn answered(answer: Result<Answer, Failure>) -> Result<String, Error> {
    let text = |body: Vec<u8>| {
        String::from_utf8(body)
            .map_err(|_| Error::Unreached("the answer is no UTF-8 text".to_owned()))
    };
    match succeeded(answer) {
        Ok(body) => text(body),
        Err(Unsucceeded::Unsuccessful { status, body }) => Err(Error::Status {
            status,
            said: text(body)?.trim().to_owned(),
        }),
        Err(Unsucceeded::Unanswered(failure)) if silent(&failure) => {
            Err(Error::Silent(said(&failure)))
        }
        Err(unanswered) => Err(Error::Unreached(said(&unanswered))),
    }
}

/// Whether `failure` heard nothing at all of the address: no connection
/// was taken -- refused, no route to the host or its network -- or none
/// within its time, the TLS handshake's included: a handshake that runs
/// past the connect step's time, whatever came of it after, is silence,
/// as the founding's rule says ("none within its time"). A TLS refusal, or
/// a connection that broke once made, within that time heard something
/// there.
fn silent(failure: &Failure) -> bool {
    use std::io::ErrorKind;
    match failure {
        Failure::Unconnected { .. } => true,
        Failure::Late(late) => matches!(late.step, Step::Resolve | Step::Connect),
        Failure::Connection { cause, .. } => matches!(
            cause.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::TimedOut
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
        ),
        _ => false,
    }
}

/// Whether `answer` is a connection refused: nothing listens there.
fn refused<T>(answer: &Result<T, Failure>) -> bool {
    matches!(
        answer,
        Err(Failure::Unconnected { cause, .. }) if cause.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

/// A key or a value as the gateway's JSON writes bytes: base64, quoted.
fn bytes(of: &[u8]) -> String {
    format!("\"{}\"", base64::encode(of))
}

/// A transaction's body, as the gateway reads `TxnRequest`: one
/// comparison of `key`, one request where it holds, and the key read where
/// it does not.
fn transaction(key: &str, expected: &Expected, then: &Then) -> String {
    let key = bytes(key.as_bytes());
    let compare = match expected {
        Expected::Absent => {
            format!(r#"{{"key":{key},"target":"CREATE","result":"EQUAL","create_revision":"0"}}"#)
        }
        Expected::Holding(value) => format!(
            r#"{{"key":{key},"target":"VALUE","result":"EQUAL","value":{}}}"#,
            bytes(value)
        ),
    };
    let success = match then {
        Then::Put { value, lease } => format!(
            r#"{{"request_put":{{"key":{key},"value":{},"lease":"{lease}"}}}}"#,
            bytes(value)
        ),
        Then::Delete => format!(r#"{{"request_delete_range":{{"key":{key}}}}}"#),
    };
    format!(
        r#"{{"compare":[{compare}],"success":[{success}],"failure":[{{"request_range":{{"key":{key}}}}}]}}"#
    )
}

impl Etcd for Client {
    /// Its member list, by etcd's JSON gateway (`etcdctl member list`'s
    /// question): `POST /v3/cluster/member/list`.
    fn members(&self) -> Result<Option<Members>, Error> {
        let answer = self
            .https
            .post(&format!("{}/v3/cluster/member/list", self.listener))
            .header("Content-Type", "application/json")
            .send(b"{}", within(answers::LONGEST));
        if refused(&answer) {
            // Down only where its client port refuses too: asked whether it
            // takes a connection, its answer -- gRPC's -- never read.
            return if refused(&self.https.get(&self.port).call(within(0))) {
                Ok(None)
            } else {
                Err(Error::Listener {
                    listener: self.listener.clone(),
                    port: self.port.clone(),
                })
            };
        }
        answered(answer).and_then(|body| Ok(answers::members(&body).map(Some)?))
    }

    /// The other members its raft streams reach, from its metrics:
    /// `GET /metrics`, `etcd_network_active_peers`.
    fn reached(&self) -> Result<BTreeSet<u64>, Error> {
        answered(
            self.https
                .get(&format!("{}/metrics", self.listener))
                .call(within(answers::LONGEST_METRICS)),
        )
        .map(|metrics| answers::active(&metrics))
    }
}

/// A change's body, as the gateway reads `MemberAddRequest`,
/// `MemberPromoteRequest` and `MemberRemoveRequest`, and the path it is
/// posted to.
fn change(change: &Change) -> (&'static str, String) {
    match change {
        Change::Learner { peers } => (
            "/v3/cluster/member/add",
            format!(
                r#"{{"peerURLs":{},"isLearner":true}}"#,
                atomos_json::Value::from(
                    peers
                        .iter()
                        .map(|peer| atomos_json::Value::from(peer.as_str()))
                        .collect::<Vec<_>>()
                )
            ),
        ),
        Change::Promoted(id) => ("/v3/cluster/member/promote", format!(r#"{{"ID":"{id}"}}"#)),
        Change::Removed(id) => ("/v3/cluster/member/remove", format!(r#"{{"ID":"{id}"}}"#)),
    }
}

impl Voters for Client {
    /// Its members with their addresses, as the group has committed them
    /// -- linearized, never a lagging member's own view:
    /// `POST /v3/cluster/member/list`.
    fn listed(&self) -> Result<Vec<Listed>, Error> {
        self.posted("/v3/cluster/member/list", r#"{"linearizable":true}"#)
            .and_then(|body| Ok(answers::listed(&body)?))
    }

    /// Its status: `POST /v3/maintenance/status`.
    fn status(&self) -> Result<Status, Error> {
        self.posted("/v3/maintenance/status", "{}")
            .and_then(|body| Ok(answers::status(&body)?))
    }

    /// `member`'s status, at the first of its client addresses that
    /// answers: a learner not started has none, and says nothing.
    fn status_of(&self, member: &Listed) -> Result<Status, Error> {
        let mut last =
            Error::Unreached(format!("the member {:x} has no client address", member.id));
        for address in &member.clients {
            let asked = self.https.clone().reaching(address);
            match answered(
                asked
                    .post(&format!("{address}/v3/maintenance/status"))
                    .header("Content-Type", "application/json")
                    .send(b"{}", within(answers::LONGEST)),
            ) {
                Ok(body) => return Ok(answers::status(&body)?),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// The group's claim, by the gateway: a lease of [`CLAIMED_FOR`]
    /// seconds granted, and the claim put under it where it is as
    /// `expected` -- `POST /v3/lease/grant`, `POST /v3/kv/txn`.
    fn claimed(&self, expected: &Expected, claim: &[u8]) -> Result<Transacted, Error> {
        let lease = Keys::granted(self, CLAIMED_FOR)?;
        Keys::compared(
            self,
            CLAIM,
            expected,
            &Then::Put {
                value: claim.to_vec(),
                lease,
            },
        )
    }

    /// The group's claim given back, by the gateway: the key deleted where
    /// it still holds `claim` -- `POST /v3/kv/txn`.
    fn released(&self, claim: &[u8]) -> Result<Transacted, Error> {
        Keys::compared(
            self,
            CLAIM,
            &Expected::Holding(claim.to_vec()),
            &Then::Delete,
        )
    }

    /// `change`, by the gateway: its request posted to its path.
    fn changed(&self, asked: &Change) -> Result<Vec<Listed>, Error> {
        let (path, body) = change(asked);
        self.posted(path, &body)
            .and_then(|body| Ok(answers::listed(&body)?))
    }
}

impl Keys for Client {
    /// A lease, by the gateway: `POST /v3/lease/grant`.
    fn granted(&self, seconds: u64) -> Result<i64, Error> {
        self.posted("/v3/lease/grant", &format!(r#"{{"TTL":"{seconds}"}}"#))
            .and_then(|body| Ok(answers::lease(&body)?))
    }

    /// A transaction, by the gateway: `POST /v3/kv/txn`.
    fn compared(&self, key: &str, expected: &Expected, then: &Then) -> Result<Transacted, Error> {
        self.posted("/v3/kv/txn", &transaction(key, expected, then))
            .and_then(|body| Ok(answers::transacted(&body)?))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error as Io, ErrorKind};

    use atomos_http_agent::{Failure, Given, Late, Step};

    use super::{Change, Expected, Then, answered, change, silent, transaction};
    use crate::Error;

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning over
    /// the agent's failures -- nothing taken (refused, no route, no
    /// connection, late in connecting), something heard (TLS refused the
    /// server, a connection reset once made, late for the answer). Oracle:
    /// the review's second founding -- a seat whose TLS handshake fails may
    /// lead a living group, and is never taken for one out of reach.
    #[test]
    fn only_an_address_where_nothing_was_heard_is_silent() {
        const AT: &str = "10.0.3.1:2385";
        let connection = |kind: ErrorKind| Failure::Connection {
            at: AT.to_owned(),
            cause: Io::from(kind),
        };
        let late = |step| {
            Failure::Late(Late {
                at: AT.to_owned(),
                step,
                given: Given::Step(std::time::Duration::ZERO),
                came: None,
            })
        };
        let unconnected = || Failure::Unconnected {
            at: AT.to_owned(),
            cause: Io::from(ErrorKind::ConnectionRefused),
        };
        for quiet in [
            connection(ErrorKind::ConnectionRefused),
            connection(ErrorKind::TimedOut),
            connection(ErrorKind::HostUnreachable),
            connection(ErrorKind::NetworkUnreachable),
            unconnected(),
            late(Step::Resolve),
            late(Step::Connect),
        ] {
            assert!(silent(&quiet), "{quiet:?}");
        }
        for heard in [
            Failure::Refused {
                at: AT.to_owned(),
                cause: Io::from(ErrorKind::InvalidData),
            },
            connection(ErrorKind::ConnectionReset),
            late(Step::Answer),
            Failure::Unfound {
                host: "10.0.3.1".to_owned(),
                cause: None,
            },
        ] {
            assert!(!silent(&heard), "{heard:?}");
        }
        // Breaker: TLS refused the server -- unreached, never silent.
        assert!(matches!(
            answered(Err(Failure::Refused {
                at: AT.to_owned(),
                cause: Io::other("bad certificate"),
            })),
            Err(Error::Unreached(_))
        ));
        assert!(matches!(
            answered(Err(unconnected())),
            Err(Error::Silent(why))
                if why.starts_with("no connection to 10.0.3.1:2385 could be made")
        ));
    }

    #[test]
    fn a_change_of_the_voters_is_written_as_the_gateway_reads_it() {
        // Technique: specification-based, MemberAddRequest,
        // MemberPromoteRequest and MemberRemoveRequest in the protobuf
        // JSON mapping (field names as the proto writes them, 64-bit
        // numbers as strings). Oracle: etcd's rpc.proto and its gateway's
        // paths (`/v3/cluster/member/add`, `promote`, `remove`).
        assert_eq!(
            change(&Change::Learner {
                peers: vec![
                    "https://10.0.3.1:2386".to_owned(),
                    "https://[2001:db8::3]:2386".to_owned()
                ]
            }),
            (
                "/v3/cluster/member/add",
                r#"{"peerURLs":["https://10.0.3.1:2386","https://[2001:db8::3]:2386"],"isLearner":true}"#
                    .to_owned()
            )
        );
        assert_eq!(
            change(&Change::Promoted(42)),
            ("/v3/cluster/member/promote", r#"{"ID":"42"}"#.to_owned())
        );
        assert_eq!(
            change(&Change::Removed(18_446_744_073_709_551_615)),
            (
                "/v3/cluster/member/remove",
                r#"{"ID":"18446744073709551615"}"#.to_owned()
            )
        );
    }

    #[test]
    fn a_transaction_is_written_as_the_gateway_reads_txn_request() {
        // Technique: specification-based, TxnRequest in the protobuf JSON
        // mapping etcd's gateway reads (field names as the proto writes
        // them, bytes in base64, 64-bit numbers as strings, enums by name).
        // Oracle: etcd's rpc.proto -- Compare's `target` CREATE with
        // `create_revision` 0 is "the key is absent", VALUE with `value`
        // "the key holds it".
        assert_eq!(
            transaction(
                "/a",
                &Expected::Absent,
                &Then::Put {
                    value: b"2a".to_vec(),
                    lease: 7
                }
            ),
            r#"{"compare":[{"key":"L2E=","target":"CREATE","result":"EQUAL","create_revision":"0"}],"success":[{"request_put":{"key":"L2E=","value":"MmE=","lease":"7"}}],"failure":[{"request_range":{"key":"L2E="}}]}"#
        );
        assert_eq!(
            transaction("/a", &Expected::Holding(b"2a".to_vec()), &Then::Delete),
            r#"{"compare":[{"key":"L2E=","target":"VALUE","result":"EQUAL","value":"MmE="}],"success":[{"request_delete_range":{"key":"L2E="}}],"failure":[{"request_range":{"key":"L2E="}}]}"#
        );
    }
}
