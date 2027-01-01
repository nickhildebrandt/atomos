// SPDX-License-Identifier: Apache-2.0

//! A node, as Kubernetes keeps it: its name, its labels and its readiness
//! -- the `Ready` condition its kubelet reports, which the node lifecycle
//! controller sets to `Unknown` once it no longer hears the kubelet (the
//! API's `NodeCondition`, `core/v1`).

use std::collections::BTreeMap;

use atomos_json::Value;

use crate::object::{Name, Object};

/// The path of the node `name`.
#[must_use]
pub fn path(name: &Name) -> String {
    format!("/api/v1/nodes/{name}")
}

atomos_error::error! {
    /// Why an object is no node this client takes.
    #[derive(Debug)]
    pub enum Error {
        /// It is an object of another kind.
        #[error("the object {name} is a {kind}, no Node")]
        OtherKind {
            /// Its name.
            name: Name,
            /// Its kind.
            kind: String,
        },
        /// A member is of another type than the API writes.
        #[error("the node {name}'s {member} is no {expected}")]
        Malformed {
            /// Its name.
            name: Name,
            /// The member.
            member: &'static str,
            /// What it would be.
            expected: &'static str,
        },
    }
}

/// A node's `Ready` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// `True`: its kubelet says it is ready.
    Ready,
    /// `False`: its kubelet says it is not.
    NotReady,
    /// `Unknown`, or no `Ready` condition at all: its kubelet has not been
    /// heard.
    Unknown,
}

/// A node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its name.
    pub name: Name,
    /// Its labels.
    pub labels: BTreeMap<String, String>,
    /// Its `Ready` condition.
    pub readiness: Readiness,
}

impl Node {
    /// The node `object` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is of another kind, or its conditions are not of
    /// the API's form.
    pub fn of(object: &Object) -> Result<Self, Error> {
        if object.kind() != "Node" {
            return Err(Error::OtherKind {
                name: object.name().clone(),
                kind: object.kind().to_owned(),
            });
        }
        let conditions = conditions(object.member("status")).ok_or_else(|| Error::Malformed {
            name: object.name().clone(),
            member: "status.conditions",
            expected: "array",
        })?;
        let readiness = conditions
            .iter()
            .find(|condition| text(condition, "type") == Some("Ready"))
            .map_or(Readiness::Unknown, |ready| match text(ready, "status") {
                Some("True") => Readiness::Ready,
                Some("False") => Readiness::NotReady,
                _ => Readiness::Unknown,
            });
        Ok(Self {
            name: object.name().clone(),
            labels: object.labels().clone(),
            readiness,
        })
    }
}

/// The conditions of `status`: empty where it or they are absent or null,
/// none where either is of another type.
fn conditions(status: Option<&Value>) -> Option<&[Value]> {
    match status {
        None | Some(Value::Null) => Some(&[]),
        Some(Value::Object(status)) => match status.get("conditions") {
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
    use super::{Node, Readiness, path};
    use crate::object;

    fn node(status: &str) -> Result<Node, super::Error> {
        let text = format!(
            r#"{{"kind":"Node","metadata":{{"name":"node1","resourceVersion":"1",
                "labels":{{"kubernetes.io/hostname":"node1","topology.kubernetes.io/zone":"a"}}}},
                "status":{status}}}"#
        );
        Node::of(&object::read(text.as_bytes()).expect("an object")[0])
    }

    fn ready(status: &str) -> String {
        format!(
            r#"{{"conditions":[{{"type":"MemoryPressure","status":"False"}},
                {{"type":"Ready","status":{status},"reason":"KubeletReady"}}]}}"#
        )
    }

    /// Verifies: REQ-KUBERNETES-6. Technique: partition -- the `Ready`
    /// condition's status `True`, `False` and `Unknown`, a status the API
    /// does not write, and the condition absent. Oracle: specification
    /// (the API's `NodeCondition`).
    #[test]
    fn a_node_s_readiness_is_its_ready_condition_and_unknown_without_one() {
        for (status, readiness) in [
            (ready(r#""True""#), Readiness::Ready),
            (ready(r#""False""#), Readiness::NotReady),
            (ready(r#""Unknown""#), Readiness::Unknown),
            (ready(r#""Maybe""#), Readiness::Unknown),
            (ready("1"), Readiness::Unknown),
            (
                r#"{"conditions":[{"type":"DiskPressure","status":"True"}]}"#.to_owned(),
                Readiness::Unknown,
            ),
            (r#"{"conditions":[]}"#.to_owned(), Readiness::Unknown),
            (r#"{"conditions":null}"#.to_owned(), Readiness::Unknown),
            ("{}".to_owned(), Readiness::Unknown),
            ("null".to_owned(), Readiness::Unknown),
        ] {
            assert_eq!(
                node(&status).expect("a node").readiness,
                readiness,
                "{status}"
            );
        }
    }

    /// Verifies: REQ-KUBERNETES-6. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_node_is_read_with_its_name_and_labels() {
        let read = node(&ready(r#""True""#)).expect("a node");
        assert_eq!(read.name.as_str(), "node1");
        assert_eq!(
            read.labels
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [
                ("kubernetes.io/hostname", "node1"),
                ("topology.kubernetes.io/zone", "a"),
            ]
        );
        assert_eq!(path(&read.name), "/api/v1/nodes/node1");
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_node_of_another_form_is_refused_by_its_member() {
        let refused = |status: &str| node(status).expect_err("refused").to_string();
        assert_eq!(
            refused("[]"),
            "the node node1's status.conditions is no array"
        );
        assert_eq!(
            refused(r#"{"conditions":{}}"#),
            "the node node1's status.conditions is no array"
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
