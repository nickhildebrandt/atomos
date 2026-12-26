// SPDX-License-Identifier: Apache-2.0

//! A node's verdict, as Kubernetes keeps it: its `Ready` condition, and the
//! taints the node lifecycle controller puts on a node it no longer hears
//! (`node.kubernetes.io/unreachable`) or that says it is not ready
//! (`node.kubernetes.io/not-ready`), with the effect `NoExecute` that evicts
//! a pod once its toleration of them is past. Kubernetes declares a node
//! lost ([`Node::lost`]) when it is not ready and such a taint has stood the
//! workload's toleration (replication-review §2.4.2, takeover's first
//! condition; F4 and the toleration of 30 s, the owner's, 2026-12-20).

use std::time::Duration;

use serde_json::Value;

use crate::object::Object;

/// The taints that say a node is lost, and evict what does not tolerate
/// them.
pub const LOST: [&str; 2] = [
    "node.kubernetes.io/unreachable",
    "node.kubernetes.io/not-ready",
];

/// The path of the node `name`.
#[must_use]
pub fn path(name: &str) -> String {
    format!("/api/v1/nodes/{name}")
}

/// Why an object is no node this client takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is an object of another kind.
    #[error("the object {name} is a {kind}, no Node")]
    OtherKind {
        /// Its name.
        name: String,
        /// Its kind.
        kind: String,
    },
    /// A member is of another type than the API writes.
    #[error("the node {name}'s {member} is no {expected}")]
    Malformed {
        /// Its name.
        name: String,
        /// The member.
        member: &'static str,
        /// What it would be.
        expected: &'static str,
    },
}

/// A node's `Ready` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// `True`: its kubelet says it is ready.
    Ready,
    /// `False`: its kubelet says it is not.
    NotReady,
    /// `Unknown`, or no condition at all: its kubelet has not been heard.
    Unknown,
}

/// A taint that says a node is lost, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    /// Its key.
    pub key: String,
    /// When it was put on the node; none where the API did not say.
    pub added: Option<jiff::Timestamp>,
}

/// A node, as its verdict needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its name.
    pub name: String,
    /// Its `Ready` condition.
    pub readiness: Readiness,
    /// Its taints of [`LOST`] with the effect `NoExecute`.
    pub lost_taints: Vec<Taint>,
}

impl Node {
    /// The node `object` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is of another kind, or its conditions or taints
    /// are not of the API's form.
    pub fn of(object: &Object) -> Result<Self, Error> {
        if object.kind != "Node" {
            return Err(Error::OtherKind {
                name: object.name.clone(),
                kind: object.kind.clone(),
            });
        }
        let malformed = |member, expected| Error::Malformed {
            name: object.name.clone(),
            member,
            expected,
        };
        let conditions = array(object.member("status"), "conditions")
            .ok_or_else(|| malformed("status.conditions", "array"))?;
        let mut readiness = Readiness::Unknown;
        for condition in conditions {
            if text(condition, "type") == Some("Ready") {
                readiness = match text(condition, "status") {
                    Some("True") => Readiness::Ready,
                    Some("False") => Readiness::NotReady,
                    _ => Readiness::Unknown,
                };
            }
        }
        let taints = array(object.member("spec"), "taints")
            .ok_or_else(|| malformed("spec.taints", "array"))?;
        let mut lost_taints = Vec::new();
        for taint in taints {
            let Some(key) = text(taint, "key").filter(|key| LOST.contains(key)) else {
                continue;
            };
            if text(taint, "effect") != Some("NoExecute") {
                continue;
            }
            let added = match taint.get("timeAdded") {
                None | Some(Value::Null) => None,
                Some(Value::String(added)) => Some(
                    added
                        .parse::<jiff::Timestamp>()
                        .map_err(|_| malformed("spec.taints[].timeAdded", "RFC 3339 time"))?,
                ),
                Some(_) => return Err(malformed("spec.taints[].timeAdded", "RFC 3339 time")),
            };
            lost_taints.push(Taint {
                key: key.to_owned(),
                added,
            });
        }
        Ok(Self {
            name: object.name.clone(),
            readiness,
            lost_taints,
        })
    }

    /// Whether Kubernetes has declared the node lost at `now`, by the wall
    /// clock, for a workload that tolerates it for `toleration`: it is not
    /// ready, and a taint that evicts what does not tolerate it has stood
    /// that long. A taint whose time the API did not say has not stood at
    /// all.
    #[must_use]
    pub fn lost(&self, toleration: Duration, now: jiff::Timestamp) -> bool {
        let toleration =
            jiff::SignedDuration::try_from(toleration).unwrap_or(jiff::SignedDuration::MAX);
        self.readiness != Readiness::Ready
            && self.lost_taints.iter().any(|taint| {
                taint.added.is_some_and(|added| {
                    added
                        .checked_add(toleration)
                        .is_ok_and(|stood| stood <= now)
                })
            })
    }
}

/// The member `name` of `parent`, an array: empty where either is absent or
/// null, none where either is of another type.
fn array<'a>(parent: Option<&'a Value>, name: &str) -> Option<&'a [Value]> {
    match parent {
        None | Some(Value::Null) => Some(&[]),
        Some(Value::Object(parent)) => match parent.get(name) {
            None | Some(Value::Null) => Some(&[]),
            Some(Value::Array(items)) => Some(items),
            Some(_) => None,
        },
        Some(_) => None,
    }
}

/// The string member `name` of `value`, where it is one.
fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Node, Readiness, path};
    use crate::object;

    fn node(status: &str, spec: &str) -> Result<Node, super::Error> {
        let text = format!(
            r#"{{"kind":"Node","metadata":{{"name":"node1","resourceVersion":"1"}},
                "status":{status},"spec":{spec}}}"#
        );
        Node::of(&object::read(text.as_bytes()).expect("an object")[0])
    }

    const NOT_READY: &str = r#"{"conditions":[{"type":"MemoryPressure","status":"False"},
        {"type":"Ready","status":"Unknown","reason":"NodeStatusUnknown"}]}"#;

    const TAINTED: &str = r#"{"taints":[
        {"key":"node.kubernetes.io/unreachable","effect":"NoSchedule","timeAdded":"2026-12-25T12:00:00Z"},
        {"key":"node.kubernetes.io/unreachable","effect":"NoExecute","timeAdded":"2026-12-25T12:00:05Z"},
        {"key":"example.com/other","effect":"NoExecute","timeAdded":"2026-12-25T11:00:00Z"}]}"#;

    fn at(text: &str) -> jiff::Timestamp {
        text.parse().expect("a moment")
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_node_is_lost_once_not_ready_and_its_taint_stood_the_toleration() {
        let node = node(NOT_READY, TAINTED).expect("a node");
        assert_eq!(node.readiness, Readiness::Unknown);
        assert_eq!(node.lost_taints.len(), 1);
        let toleration = Duration::from_secs(30);
        assert!(!node.lost(toleration, at("2026-12-25T12:00:34.999Z")));
        assert!(node.lost(toleration, at("2026-12-25T12:00:35Z")));
        // Ready again, whatever the taint: not lost.
        let ready = super::Node {
            readiness: Readiness::Ready,
            ..node.clone()
        };
        assert!(!ready.lost(toleration, at("2026-12-25T13:00:00Z")));
        // A toleration no clock reaches.
        assert!(!node.lost(Duration::MAX, at("2026-12-25T13:00:00Z")));
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_without_conditions_or_times_is_never_declared_lost() {
        let unheard = node(
            "{}",
            r#"{"taints":[{"key":"node.kubernetes.io/not-ready","effect":"NoExecute"}]}"#,
        )
        .expect("a node");
        assert_eq!(unheard.readiness, Readiness::Unknown);
        assert!(!unheard.lost(Duration::ZERO, at("2030-01-01T00:00:00Z")));
        let ready = node(
            r#"{"conditions":[{"type":"Ready","status":"True"}]}"#,
            "null",
        )
        .expect("a node");
        assert_eq!(ready.readiness, Readiness::Ready);
        let not = node(
            r#"{"conditions":[{"type":"Ready","status":"False"}]}"#,
            "{}",
        )
        .expect("a node");
        assert_eq!(not.readiness, Readiness::NotReady);
        assert_eq!(path("node1"), "/api/v1/nodes/node1");
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_node_of_another_form_is_refused_by_its_member() {
        let refused =
            |status: &str, spec: &str| node(status, spec).expect_err("refused").to_string();
        assert_eq!(
            refused("[]", "{}"),
            "the node node1's status.conditions is no array"
        );
        assert_eq!(
            refused(r#"{"conditions":{}}"#, "{}"),
            "the node node1's status.conditions is no array"
        );
        assert_eq!(
            refused("{}", r#"{"taints":1}"#),
            "the node node1's spec.taints is no array"
        );
        let late = r#"{"taints":[{"key":"node.kubernetes.io/unreachable","effect":"NoExecute","timeAdded":"yesterday"}]}"#;
        assert_eq!(
            refused("{}", late),
            "the node node1's spec.taints[].timeAdded is no RFC 3339 time"
        );
        let typed = r#"{"taints":[{"key":"node.kubernetes.io/unreachable","effect":"NoExecute","timeAdded":1}]}"#;
        assert_eq!(
            refused("{}", typed),
            "the node node1's spec.taints[].timeAdded is no RFC 3339 time"
        );
        let lease =
            object::read(br#"{"kind":"Lease","metadata":{"name":"db","resourceVersion":"1"}}"#)
                .expect("an object");
        assert_eq!(
            Node::of(&lease[0]).expect_err("refused").to_string(),
            "the object db is a Lease, no Node"
        );
    }
}
