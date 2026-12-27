// SPDX-License-Identifier: Apache-2.0

//! The member of a cluster's etcd on this server, asked over mutual TLS at
//! the listener k3s gives etcd's HTTP clients on the loopback (decision
//! 0148, amended 2026-12-26): its JSON gateway and its metrics. etcd's
//! client port, 2379, serves gRPC alone beside it (etcd's own line at its
//! start, `"traffic":"grpc"`, in the cluster's QEMU run of 2026-12-26), and
//! is asked only whether it takes a connection; another member's own
//! listener is its loopback's, and is asked nothing.
//!
//! It is asked by the one HTTPS client, under the policy the register
//! holds for it ([`atomos_https::policy::QUORUM`]): a connection taken
//! within its step's time -- a member stopped where it is answers nothing
//! -- and a question answered whole within the policy's deadline, over
//! HTTPS alone, no redirect followed, reaching the two addresses of its
//! [`Place`] and no other host.

use std::collections::BTreeSet;

use atomos_cryptography::base64;
use atomos_cryptography::tls;
use atomos_error::said;
use atomos_https::policy::QUORUM;
use atomos_https::{Answer, Bound, Failure};
use atomos_secret::credential::Handed;

use crate::answers::{self, Members, Transacted};
use crate::quorum::ANSWERED_WITHIN;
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

impl Client {
    /// The etcd at `place`, reached by the files it names.
    ///
    /// # Errors
    ///
    /// Where a file cannot be read, k3s has not made one yet -- each named
    /// -- or they hold nothing a client is made of.
    pub fn at(place: Place<'_>) -> Result<Self, Error> {
        let files = place.files;
        let unread = |path: &str| {
            let file = path.to_owned();
            move |error: std::io::Error| Error::Unread {
                file,
                why: said(&error),
            }
        };
        let read = |path: &str| {
            std::fs::read(path)
                .map(|read| Handed::judged(read, Vec::as_slice))
                .map_err(unread(path))
        };
        let authority = read(files.authority)?;
        let certificate = read(files.certificate)?;
        let key = std::fs::File::open(files.key)
            .and_then(|mut file| atomos_secret::whole(&mut file, LONGEST_KEY))
            .map(|key| Handed::judged(key, |key| key.expose_secret()))
            .map_err(unread(files.key))?;
        let not_made: Vec<String> = [
            (authority.is_made(), files.authority),
            (certificate.is_made(), files.certificate),
            (key.is_made(), files.key),
        ]
        .into_iter()
        .filter(|(made, _)| !made)
        .map(|(_, file)| file.to_owned())
        .collect();
        let (Handed::Made(authority), Handed::Made(certificate), Handed::Made(key)) =
            (authority, certificate, key)
        else {
            return Err(Error::NotMadeYet(not_made));
        };
        let certified = tls::Certified::read(&certificate, &key)
            .map_err(|error| Error::Certificate(said(&error)))?;
        let https = atomos_https::Client::trusting_only_presenting(
            QUORUM,
            std::str::from_utf8(&authority)
                .map_err(|_| Error::NoPem(files.authority.to_owned()))?,
            &certified,
        )
        .map_err(|error| Error::Authority {
            file: files.authority.to_owned(),
            why: said(&error),
        })?
        .reaching(place.client)
        .reaching(place.port);
        Ok(Self {
            https,
            listener: place.client.to_owned(),
            port: place.port.to_owned(),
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

/// What `answer` holds, where it is etcd's `200`: its body, read within
/// the bound it was asked with, as text.
fn answered(answer: Result<Answer, Failure>) -> Result<String, Error> {
    let answer = answer.map_err(|error| Error::Unreached(said(&error)))?;
    let status = answer.status();
    let body = answer
        .read()
        .map_err(|unread| Error::Unreached(said(&unread)))?;
    let body = String::from_utf8(body)
        .map_err(|_| Error::Unreached("the answer is no UTF-8 text".to_owned()))?;
    if status == 200 {
        Ok(body)
    } else {
        Err(Error::Status {
            status,
            said: body.trim().to_owned(),
        })
    }
}

/// Whether `answer` is a connection refused: nothing listens there.
fn refused<T>(answer: &Result<T, Failure>) -> bool {
    matches!(
        answer,
        Err(Failure::Connection(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused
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
    use super::{Expected, Then, transaction};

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
