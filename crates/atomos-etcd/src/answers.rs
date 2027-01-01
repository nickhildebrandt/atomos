// SPDX-License-Identifier: Apache-2.0

//! What a server reads of its cluster's etcd (decision 0148, amended
//! 2026-12-26): its member list, as its JSON gateway answers `etcdctl
//! member list`'s question -- each member's id and whether it is a
//! learner, and the id of the member that answered -- from its metrics
//! the other members its raft streams reach now
//! (`etcd_network_active_peers`), the lease it granted, and what a
//! transaction it ran came to; and, for a change of the voter set
//! ([`crate::voters`]), each member with its addresses ([`listed`]) and
//! what a member says of itself, its committed and applied index
//! ([`status`]). The answers come from the member on the
//! machine, over TLS taken by the cluster's authority; they are read
//! all the same as anything that arrives is read: whatever they hold is
//! read or refused, never a panic (§7, the fuzz target
//! `read_etcd_answers`).

use std::collections::BTreeSet;

/// The most of an answer read: a member list of seven voters and their
/// learners is a few kilobytes.
pub const LONGEST: u64 = 64 << 10;

/// The most of a member's metrics read: etcd's and Go's together are a few
/// hundred kilobytes, their histograms the most of it.
pub const LONGEST_METRICS: u64 = 8 << 20;

/// The gauge etcd keeps of each other member its raft streams reach: one
/// while a stream to it is active, none once a read or a write on it
/// failed -- a member stopped, or gone past the streams' five seconds.
const ACTIVE_PEERS: &str = "etcd_network_active_peers";

/// One member of the cluster's etcd, as etcd lists it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Member {
    /// Its id.
    pub id: u64,
    /// Whether it is a learner: a member that joins, which counts for no
    /// quorum until it is made a voter.
    pub learner: bool,
}

/// The cluster's members, as the member that answered lists them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Members {
    /// The id of the member that answered.
    pub answering: u64,
    /// Every member.
    pub members: Vec<Member>,
}

/// A number of etcd's in its JSON: a string of digits, as the protocol's
/// mapping writes a 64-bit one, or a number.
fn number(value: Option<&atomos_json::Value>) -> Option<u64> {
    match value? {
        atomos_json::Value::String(text) => text.parse().ok(),
        other => other.as_u64(),
    }
}

atomos_error::error! {
    /// Why an answer is none etcd's gateway writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is no JSON: where it stops being JSON, and never what it holds,
        /// which serde's message may quote.
        #[error("not JSON at line {line}, column {column}")]
        NotJson {
            /// The line.
            line: usize,
            /// The column.
            column: usize,
        },
        /// Its header names no member that answered.
        #[error("no member said it answered")]
        NoneAnswered,
        /// It lists no members.
        #[error("no members")]
        NoMembers,
        /// A member it lists has no ID.
        #[error("a member without its ID")]
        WithoutId,
        /// An answer without etcd's header: none of a member's.
        #[error("no header")]
        Unheaded,
        /// A lease granted without its ID.
        #[error("a lease without its ID")]
        LeaseWithoutId,
        /// A key's value that is no base64, as the gateway writes bytes.
        #[error("a value that is no base64")]
        Value,
        /// A member's addresses that are no list of strings.
        #[error("the member {0:x} with addresses that are no list of strings")]
        Addresses(u64),
        /// An index or an ID of a status that is no number.
        #[error("a status whose {0} is no number")]
        Index(&'static str),
    }
}

/// The JSON `body` holds.
fn json(body: &str) -> Result<atomos_json::Value, Error> {
    atomos_json::from_str(body).map_err(|error| Error::NotJson {
        line: error.line(),
        column: error.column(),
    })
}

/// The members `body` -- etcd's answer to `member list` -- holds, and which
/// of them answered (its header's `member_id`).
///
/// # Errors
///
/// Where it is no such answer, saying what it lacks.
pub fn members(body: &str) -> Result<Members, Error> {
    let answer = json(body)?;
    let answering = number(answer.pointer("/header/member_id")).ok_or(Error::NoneAnswered)?;
    answer
        .get("members")
        .and_then(atomos_json::Value::as_array)
        .ok_or(Error::NoMembers)?
        .iter()
        .map(|member| {
            Some(Member {
                id: number(member.get("ID"))?,
                // Left out where it is false, as the mapping leaves out a
                // field at its default.
                learner: member
                    .get("isLearner")
                    .and_then(atomos_json::Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect::<Option<Vec<Member>>>()
        .map(|members| Members { answering, members })
        .ok_or(Error::WithoutId)
}

/// The other members `metrics` -- a member's `GET /metrics`, in
/// Prometheus's text format -- says its raft streams reach now: each whose
/// `etcd_network_active_peers` gauge is above none, by its id (the
/// `Remote` label, hexadecimal, as etcd writes an id).
#[must_use]
pub fn active(metrics: &str) -> BTreeSet<u64> {
    metrics
        .lines()
        .filter_map(|line| {
            let (labels, value) = line
                .strip_prefix(ACTIVE_PEERS)?
                .strip_prefix('{')?
                .split_once('}')?;
            let remote = labels
                .split(',')
                .find_map(|label| label.trim().strip_prefix("Remote=\"")?.strip_suffix('"'))?;
            let id = u64::from_str_radix(remote, 16).ok()?;
            (value.trim().parse::<f64>().ok()? > 0.0).then_some(id)
        })
        .collect()
}

/// The ID of the lease `body` -- etcd's answer to a grant
/// (`LeaseGrantResponse`) -- says it granted.
///
/// # Errors
///
/// Where it is no such answer.
pub fn lease(body: &str) -> Result<i64, Error> {
    let answer = json(body)?;
    answer.get("header").ok_or(Error::Unheaded)?;
    number(answer.get("ID"))
        .and_then(|id| i64::try_from(id).ok())
        .ok_or(Error::LeaseWithoutId)
}

/// One member as etcd lists it, with its name and addresses: what a
/// change of the voter set is proposed over ([`crate::voters`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Listed {
    /// Its ID.
    pub id: u64,
    /// Its name: none until a learner added has started.
    pub name: String,
    /// Its peer addresses.
    pub peers: Vec<String>,
    /// Its client addresses: none until a learner added has started.
    pub clients: Vec<String>,
    /// Whether it is a learner.
    pub learner: bool,
}

/// The strings of `value`, an array of them; none where it is absent, as
/// the mapping leaves out an empty field.
fn strings(value: Option<&atomos_json::Value>) -> Option<Vec<String>> {
    value.map_or_else(
        || Some(Vec::new()),
        |value| {
            value
                .as_array()?
                .iter()
                .map(|text| text.as_str().map(str::to_owned))
                .collect()
        },
    )
}

/// Every member `body` -- etcd's answer to `member list`, or to a change of
/// its members, which lists them after it (`MemberAddResponse`,
/// `MemberPromoteResponse`, `MemberRemoveResponse`) -- holds, with its
/// name and addresses.
///
/// # Errors
///
/// Where it is no such answer: no header, no members, a member without
/// its ID, or addresses that are no strings.
pub fn listed(body: &str) -> Result<Vec<Listed>, Error> {
    let answer = json(body)?;
    answer.get("header").ok_or(Error::Unheaded)?;
    answer
        .get("members")
        .and_then(atomos_json::Value::as_array)
        .ok_or(Error::NoMembers)?
        .iter()
        .map(|member| {
            let id = number(member.get("ID")).ok_or(Error::WithoutId)?;
            let addresses = |field| strings(member.get(field)).ok_or(Error::Addresses(id));
            Ok(Listed {
                id,
                name: member
                    .get("name")
                    .and_then(atomos_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                peers: addresses("peerURLs")?,
                clients: addresses("clientURLs")?,
                learner: member
                    .get("isLearner")
                    .and_then(atomos_json::Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

/// What a member says of itself (`StatusResponse`): what a change of the
/// voter set waits for ([`crate::voters`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status {
    /// Its ID, as its header says.
    pub member: u64,
    /// The ID of the leader it knows: none (`0`) while it knows none.
    pub leader: u64,
    /// The index of the last entry it knows committed (`raftIndex`).
    pub committed: u64,
    /// The index of the last entry it applied (`raftAppliedIndex`).
    pub applied: u64,
    /// Whether it is a learner.
    pub learner: bool,
}

/// What `body` -- etcd's answer to `endpoint status`
/// (`POST /v3/maintenance/status`) -- says of the member that answered. An
/// index left out is nought, as the mapping leaves out a field at its
/// default.
///
/// # Errors
///
/// Where it is no such answer: no header naming the member, or an index
/// that is no number.
pub fn status(body: &str) -> Result<Status, Error> {
    let answer = json(body)?;
    let member = number(answer.pointer("/header/member_id")).ok_or(Error::NoneAnswered)?;
    let index = |field: &'static str| match answer.get(field) {
        None => Ok(0),
        found => number(found).ok_or(Error::Index(field)),
    };
    Ok(Status {
        member,
        leader: index("leader")?,
        committed: index("raftIndex")?,
        applied: index("raftAppliedIndex")?,
        learner: answer
            .get("isLearner")
            .and_then(atomos_json::Value::as_bool)
            .unwrap_or(false),
    })
}

/// What a transaction etcd ran came to (`TxnResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transacted {
    /// Whether its comparisons held, and its success's requests ran.
    pub succeeded: bool,
    /// The value of the key its failure's range read, where the key was
    /// there: the comparisons' reason not to hold.
    pub value: Option<Vec<u8>>,
}

/// What `body` -- etcd's answer to a transaction -- says it came to: its
/// `succeeded`, left out where it is false, as the mapping leaves out a
/// field at its default, and the value of the first key a range among its
/// responses read.
///
/// # Errors
///
/// Where it is no such answer, or a value it holds is no base64.
pub fn transacted(body: &str) -> Result<Transacted, Error> {
    let answer = json(body)?;
    answer.get("header").ok_or(Error::Unheaded)?;
    let value = answer
        .get("responses")
        .and_then(atomos_json::Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|response| response.pointer("/response_range/kvs/0"))
        .map(|kv| {
            let text = kv.get("value").and_then(atomos_json::Value::as_str);
            // A value of nothing is left out, as a field at its default.
            text.map_or_else(
                || Ok(Vec::new()),
                |text| atomos_cryptography::base64::decode(text).map_err(|_| Error::Value),
            )
        })
        .transpose()?;
    Ok(Transacted {
        succeeded: answer
            .get("succeeded")
            .and_then(atomos_json::Value::as_bool)
            .unwrap_or(false),
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Error, Listed, Member, Members, Status, Transacted, active, lease, listed, members, status,
        transacted,
    };

    /// etcd's answer to `member list` in the shape its JSON gateway writes
    /// it (the protobuf JSON mapping of `MemberListResponse`, which
    /// dev-guide/api_grpc_gateway describes): IDs, names and addresses of
    /// our own, a second member a learner, and one ID written as a number.
    const LISTED: &str = include_str!("../../../fuzz/corpus/read_etcd_answers/listed.json");

    #[test]
    fn etcd_s_member_list_is_read_as_its_gateway_writes_it() {
        // Technique: specification-based, the gateway's JSON mapping of
        // etcd's MemberListResponse (64-bit numbers as strings, a false
        // field left out); and error guessing over what is not such an
        // answer. Oracle: the protobuf JSON mapping etcd's gateway writes
        // by.
        assert_eq!(
            members(LISTED).expect("read"),
            Members {
                answering: 10_276_657_743_932_975_437,
                members: vec![
                    Member {
                        id: 10_276_657_743_932_975_437,
                        learner: false,
                    },
                    Member {
                        id: 42,
                        learner: true,
                    },
                ],
            }
        );
        // A learner not started yet, which has no client address, and a
        // field etcd may add, read past.
        assert_eq!(
            members(
                r#"{"header":{"member_id":"1"},"members":[{"ID":"1","x":[]},{"ID":"2","isLearner":true}]}"#
            )
            .expect("read")
            .members,
            [
                Member {
                    id: 1,
                    learner: false
                },
                Member {
                    id: 2,
                    learner: true
                }
            ]
        );
        assert!(matches!(
            members("{"),
            Err(Error::NotJson { line: 1, column: 1 })
        ));
        for (body, why) in [
            (r#"{"members":[]}"#, "no member said it answered"),
            (
                r#"{"header":{"member_id":"x"}}"#,
                "no member said it answered",
            ),
            (r#"{"header":{"member_id":"1"}}"#, "no members"),
            (
                r#"{"header":{"member_id":"1"},"members":[{"name":"a"}]}"#,
                "a member without its ID",
            ),
        ] {
            assert_eq!(
                members(body)
                    .map_err(|error| atomos_error::said(&error))
                    .expect_err(body),
                why
            );
        }
        // Not JSON, said by where, never by what it holds.
        assert_eq!(
            atomos_error::said(&members("{\"secret").expect_err("no JSON")),
            "not JSON at line 1, column 8"
        );
    }

    #[test]
    fn the_members_a_member_s_streams_reach_are_read_from_its_metrics() {
        // Technique: specification-based, Prometheus's text format as etcd
        // writes its gauge (a line each, the labels in braces), and error
        // guessing over what is no such line. Oracle: etcd's rafthttp,
        // which sets the gauge to one at a stream's activation and takes
        // it back at its failure -- and writes an id in hexadecimal.
        let metrics = include_str!("../../../fuzz/corpus/read_etcd_answers/metrics.txt");
        assert_eq!(
            active(metrics),
            [0x1445_91e4_d196_a778].into_iter().collect()
        );
        for line in [
            "etcd_network_active_peers{Local=\"1\",Remote=\"zz\"} 1",
            "etcd_network_active_peers{Local=\"1\"} 1",
            "etcd_network_active_peers{Local=\"1\",Remote=\"2\"} one",
            "etcd_network_active_peers{Local=\"1\",Remote=\"2\"",
            "etcd_network_active_peers_total{Remote=\"2\"} 1",
            "",
        ] {
            assert!(active(line).is_empty(), "{line}");
        }
        assert_eq!(
            active("etcd_network_active_peers{Remote=\"2a\", Local=\"1\"} 2"),
            [42].into_iter().collect()
        );
    }

    #[test]
    fn a_lease_granted_is_read_by_its_id() {
        // Technique: specification-based, the gateway's JSON mapping of
        // LeaseGrantResponse (64-bit numbers as strings); error guessing
        // over what lacks the header or the ID, or holds one past i64,
        // which etcd's lease IDs are. Oracle: etcd's rpc.proto.
        assert_eq!(
            lease(include_str!(
                "../../../fuzz/corpus/read_etcd_answers/granted.json"
            )),
            Ok(7_587_869_473_925_548_037)
        );
        for (body, why) in [
            (r#"{"ID":"1"}"#, "no header"),
            (r#"{"header":{}}"#, "a lease without its ID"),
            (
                r#"{"header":{},"ID":"18446744073709551615"}"#,
                "a lease without its ID",
            ),
            ("[", "not JSON at line 1, column 1"),
        ] {
            assert_eq!(
                atomos_error::said(&lease(body).expect_err(body)),
                why,
                "{body}"
            );
        }
    }

    #[test]
    fn a_transaction_is_read_as_held_or_not_and_the_value_that_kept_it_from_holding() {
        // Technique: specification-based, TxnResponse in the gateway's
        // mapping -- `succeeded` left out where false, bytes in base64, a
        // range's key-values under `response_range` -- and error guessing.
        // Oracle: etcd's rpc.proto and the protobuf JSON mapping.
        assert_eq!(
            transacted(include_str!(
                "../../../fuzz/corpus/read_etcd_answers/taken.json"
            )),
            Ok(Transacted {
                succeeded: true,
                value: None,
            })
        );
        assert_eq!(
            transacted(include_str!(
                "../../../fuzz/corpus/read_etcd_answers/held.json"
            )),
            Ok(Transacted {
                succeeded: false,
                value: Some(b"144591e4d196a778".to_vec()),
            })
        );
        // A key whose value is empty, its field left out; a range that
        // found no key.
        assert_eq!(
            transacted(
                r#"{"header":{},"responses":[{"response_range":{"kvs":[{"key":"YQ=="}]}}]}"#
            ),
            Ok(Transacted {
                succeeded: false,
                value: Some(Vec::new()),
            })
        );
        assert_eq!(
            transacted(r#"{"header":{},"responses":[{"response_range":{}}]}"#),
            Ok(Transacted {
                succeeded: false,
                value: None,
            })
        );
        for (body, why) in [
            (r#"{"succeeded":true}"#, "no header"),
            (
                r#"{"header":{},"responses":[{"response_range":{"kvs":[{"value":"*"}]}}]}"#,
                "a value that is no base64",
            ),
        ] {
            assert_eq!(atomos_error::said(&transacted(body).expect_err(body)), why);
        }
    }

    #[test]
    fn every_member_is_listed_with_its_name_and_addresses() {
        // Technique: specification-based, MemberListResponse and the
        // answers to a change, which list the members after it, in the
        // gateway's mapping (a field at its default left out); error
        // guessing over what is no such answer. Oracle: etcd's rpc.proto
        // and the protobuf JSON mapping.
        assert_eq!(
            listed(LISTED).expect("read"),
            [
                Listed {
                    id: 10_276_657_743_932_975_437,
                    name: "node1-0a1b2c3d".to_owned(),
                    peers: vec!["https://10.9.1.11:2380".to_owned()],
                    clients: vec!["https://10.9.1.11:2379".to_owned()],
                    learner: false,
                },
                Listed {
                    id: 42,
                    name: "node3-4e5f6a7b".to_owned(),
                    peers: vec!["https://10.9.1.13:2380".to_owned()],
                    clients: vec!["https://10.9.1.13:2379".to_owned()],
                    learner: true,
                },
            ]
        );
        // A learner added and not started: no name, no client address.
        assert_eq!(
            listed(include_str!(
                "../../../fuzz/corpus/read_etcd_answers/added.json"
            ))
            .expect("read")
            .last(),
            Some(&Listed {
                id: 0x5e0d_983c_3f29_dd34,
                name: String::new(),
                peers: vec![
                    "https://10.0.3.1:2380".to_owned(),
                    "https://192.0.2.3:2380".to_owned()
                ],
                clients: Vec::new(),
                learner: true,
            })
        );
        for (body, why) in [
            (r#"{"members":[]}"#, "no header"),
            (r#"{"header":{}}"#, "no members"),
            (
                r#"{"header":{},"members":[{"name":"a"}]}"#,
                "a member without its ID",
            ),
            (
                r#"{"header":{},"members":[{"ID":"26","peerURLs":"x"}]}"#,
                "the member 1a with addresses that are no list of strings",
            ),
            (
                r#"{"header":{},"members":[{"ID":"26","clientURLs":[1]}]}"#,
                "the member 1a with addresses that are no list of strings",
            ),
            ("{", "not JSON at line 1, column 1"),
        ] {
            assert_eq!(
                atomos_error::said(&listed(body).expect_err(body)),
                why,
                "{body}"
            );
        }
    }

    #[test]
    fn a_member_s_status_is_read_by_its_committed_and_applied_index() {
        // Technique: specification-based, StatusResponse in the gateway's
        // mapping (64-bit numbers as strings, a field at its default left
        // out); error guessing. Oracle: etcd's rpc.proto, `raftIndex` the
        // committed index, `raftAppliedIndex` the applied one.
        assert_eq!(
            status(include_str!(
                "../../../fuzz/corpus/read_etcd_answers/status.json"
            )),
            Ok(Status {
                member: 0x8e9e_05c5_2164_694d,
                leader: 0x8e9e_05c5_2164_694d,
                committed: 52,
                applied: 51,
                learner: false,
            })
        );
        // A learner that knows no leader yet; fields at their defaults.
        assert_eq!(
            status(r#"{"header":{"member_id":"7"},"isLearner":true}"#),
            Ok(Status {
                member: 7,
                leader: 0,
                committed: 0,
                applied: 0,
                learner: true,
            })
        );
        for (body, why) in [
            (r#"{"raftIndex":"1"}"#, "no member said it answered"),
            (
                r#"{"header":{"member_id":"7"},"raftAppliedIndex":"x"}"#,
                "a status whose raftAppliedIndex is no number",
            ),
            (
                r#"{"header":{"member_id":"7"},"raftIndex":[]}"#,
                "a status whose raftIndex is no number",
            ),
            (
                r#"{"header":{"member_id":"7"},"leader":-1}"#,
                "a status whose leader is no number",
            ),
        ] {
            assert_eq!(
                atomos_error::said(&status(body).expect_err(body)),
                why,
                "{body}"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_answer_is_read_or_refused_and_an_id_written_is_read_back(
            text in "\\PC{0,200}",
            ids in proptest::collection::vec(proptest::num::u64::ANY, 1..8),
            learner in proptest::bool::ANY,
        ) {
            // Technique: property-based -- any text is read or refused by
            // each reader, never a panic (§7); and a member list written
            // in the gateway's mapping is read back whole. Oracle: the
            // list written.
            let _ = members(&text);
            let _ = active(&text);
            let _ = lease(&text);
            let _ = transacted(&text);
            let _ = super::listed(&text);
            let _ = status(&text);
            let listed: Vec<String> = ids
                .iter()
                .map(|id| format!(r#"{{"ID":"{id}","isLearner":{learner}}}"#))
                .collect();
            let body = format!(
                r#"{{"header":{{"member_id":"{}"}},"members":[{}]}}"#,
                ids[0],
                listed.join(",")
            );
            proptest::prop_assert_eq!(
                members(&body),
                Ok(Members {
                    answering: ids[0],
                    members: ids.iter().map(|id| Member { id: *id, learner }).collect(),
                })
            );
        }
    }
}
