// SPDX-License-Identifier: Apache-2.0

//! What the test daemon reads of a cluster's etcd (decision 0148, amended
//! 2026-12-26): its member list, as its JSON gateway answers `etcdctl
//! member list`'s question -- each member's id and whether it is a
//! learner, and the id of the member that answered -- and from its metrics
//! the other members its raft streams reach now
//! (`etcd_network_active_peers`). The answers come from the member on the
//! machine, over TLS taken by the cluster's authority; they are read
//! all the same as anything that arrives is read: whatever they hold is
//! read or refused, never a panic (§7, the fuzz target
//! `read_etcd_members`).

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its id.
    pub id: u64,
    /// Whether it is a learner: a member that joins, which counts for no
    /// quorum until it is made a voter.
    pub learner: bool,
}

/// The cluster's members, as the member that answered lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Why an answer is no member list etcd's gateway writes.
#[derive(Debug, thiserror::Error)]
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
}

/// The members `body` -- etcd's answer to `member list` -- holds, and which
/// of them answered (its header's `member_id`).
///
/// # Errors
///
/// Where it is no such answer, saying what it lacks.
pub fn read(body: &str) -> Result<Members, Error> {
    let answer: atomos_json::Value =
        atomos_json::from_str(body).map_err(|error| Error::NotJson {
            line: error.line(),
            column: error.column(),
        })?;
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

#[cfg(test)]
mod tests {
    use super::{Error, Member, Members, active, read};

    /// etcd's answer to `member list` in the shape its JSON gateway writes
    /// it (the protobuf JSON mapping of `MemberListResponse`, which
    /// dev-guide/api_grpc_gateway describes): IDs, names and addresses of
    /// our own, a second member a learner, and one ID written as a number.
    const LISTED: &str = include_str!("../../../fuzz/corpus/read_etcd_members/listed.json");

    #[test]
    fn etcd_s_member_list_is_read_as_its_gateway_writes_it() {
        // Technique: specification-based, the gateway's JSON mapping of
        // etcd's MemberListResponse (64-bit numbers as strings, a false
        // field left out); and error guessing over what is not such an
        // answer. Oracle: the protobuf JSON mapping etcd's gateway writes
        // by.
        assert_eq!(
            read(LISTED).expect("read"),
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
            read(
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
            read("{"),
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
                read(body)
                    .map_err(|error| atomos_error::said(&error))
                    .expect_err(body),
                why
            );
        }
        // Not JSON, said by where, never by what it holds.
        assert_eq!(
            atomos_error::said(&read("{\"secret").expect_err("no JSON")),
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
        let metrics = include_str!("../../../fuzz/corpus/read_etcd_members/metrics.txt");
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
}
