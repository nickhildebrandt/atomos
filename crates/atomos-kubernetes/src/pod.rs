// SPDX-License-Identifier: Apache-2.0

//! A pod, as a program of atomos's reads it: its namespace, its `uid`, the
//! one identity the API gives it for its whole life whatever its name,
//! whether it claims a volume, and the node it was bound to.

use atomos_json::Value;

use crate::object::{Name, Namespace, Object};

/// The path of the pod `name` in `namespace`.
#[must_use]
pub fn path(namespace: &Namespace, name: &Name) -> String {
    format!("/api/v1/namespaces/{namespace}/pods/{name}")
}

atomos_error::error! {
    /// Why an object is no pod this client takes.
    #[derive(Debug)]
    pub enum Error {
        /// It is an object of another kind.
        #[error("the object {name} is a {kind}, no Pod")]
        OtherKind {
            /// Its name.
            name: Name,
            /// Its kind.
            kind: String,
        },
        /// A member is missing or of another type than the API writes.
        #[error("the pod {name}'s {member} is missing or no {expected}")]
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

/// A pod's `uid`, in the form the API gives every object's: RFC 9562's, in
/// lower case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid(String);

impl Uid {
    /// The length of one.
    pub const LENGTH: usize = 36;

    /// `text` as a uid: none where it is not one.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let shaped = bytes.len() == Self::LENGTH
            && bytes.iter().enumerate().all(|(at, byte)| {
                if [8, 13, 18, 23].contains(&at) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
                }
            });
        shaped.then(|| Self(text.to_owned()))
    }

    /// As the API writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pod {
    /// The object it is.
    pub object: Object,
    /// Its namespace.
    pub namespace: Namespace,
    /// Its uid.
    pub uid: Uid,
    /// Whether it claims a volume (`persistentVolumeClaim`, or an
    /// `ephemeral` one, which is claimed for it).
    pub claims: bool,
    /// The node it is bound to; none before it is.
    pub node: Option<String>,
}

impl Pod {
    /// The pod `object` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is of another kind, or a member it needs is
    /// missing or not of the API's form.
    pub fn of(object: Object) -> Result<Self, Error> {
        if object.kind() != "Pod" {
            return Err(Error::OtherKind {
                name: object.name().clone(),
                kind: object.kind().to_owned(),
            });
        }
        let malformed = |member, expected| Error::Malformed {
            name: object.name().clone(),
            member,
            expected,
        };
        let namespace = object
            .namespace()
            .cloned()
            .ok_or_else(|| malformed("metadata.namespace", "name"))?;
        let uid = object
            .uid()
            .and_then(Uid::read)
            .ok_or_else(|| malformed("metadata.uid", "RFC 9562 uid"))?;
        let Some(Value::Object(spec)) = object.member("spec") else {
            return Err(malformed("spec", "object"));
        };
        let claims = match spec.get("volumes") {
            None | Some(Value::Null) => false,
            Some(Value::Array(volumes)) => volumes.iter().any(|volume| {
                ["persistentVolumeClaim", "ephemeral"]
                    .iter()
                    .any(|source| volume.get(source).is_some_and(|value| !value.is_null()))
            }),
            Some(_) => return Err(malformed("spec.volumes", "array")),
        };
        let node = match spec.get("nodeName") {
            None | Some(Value::Null) => None,
            Some(Value::String(node)) if node.is_empty() => None,
            Some(Value::String(node)) => Some(node.clone()),
            Some(_) => return Err(malformed("spec.nodeName", "string")),
        };
        Ok(Self {
            object,
            namespace,
            uid,
            claims,
            node,
        })
    }

    /// Its path, which a write over it is made to.
    #[must_use]
    pub fn path(&self) -> String {
        path(&self.namespace, self.object.name())
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};

    use super::{Pod, Uid, path};
    use crate::object;

    const UID: &str = "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a";

    fn pod(spec: &Value) -> Result<Pod, super::Error> {
        let text = json!({
            "kind": "Pod", "apiVersion": "v1",
            "metadata": {"name": "db-0", "namespace": "shop", "uid": UID, "resourceVersion": "8"},
            "spec": spec, "status": {"phase": "Running"},
        });
        Pod::of(
            object::read(text.to_string().as_bytes())
                .expect("an object")
                .remove(0),
        )
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition -- no volumes, a
    /// volume of no claim, a claim, an ephemeral claim; bound and not
    /// bound. Oracle: specification.
    #[test]
    fn a_pod_is_read_with_its_uid_claims_and_node() {
        let read = pod(&json!({"containers": [{"name": "db", "image": "db"}],
                               "volumes": [{"name": "run", "emptyDir": {}}]}))
        .expect("a pod");
        assert_eq!(read.uid.as_str(), UID);
        assert!(!read.claims);
        assert_eq!(read.node, None);
        assert_eq!(read.path(), "/api/v1/namespaces/shop/pods/db-0");
        assert_eq!(
            path(&read.namespace, read.object.name()),
            "/api/v1/namespaces/shop/pods/db-0"
        );
        let bound = pod(&json!({"nodeName": "node2", "volumes": null})).expect("a pod");
        assert_eq!(
            (bound.claims, bound.node.as_deref()),
            (false, Some("node2"))
        );
        for volume in [
            json!({"persistentVolumeClaim": {"claimName": "data"}}),
            json!({"ephemeral": {}}),
        ] {
            let read = pod(&json!({"volumes": [volume], "nodeName": ""})).expect("a pod");
            assert!(read.claims && read.node.is_none());
        }
        let unclaimed = pod(&json!({"volumes": [{"persistentVolumeClaim": null}]})).expect("a pod");
        assert!(!unclaimed.claims);
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_of_another_form_is_refused_by_its_member() {
        let refused = |spec: Value| pod(&spec).expect_err("refused").to_string();
        assert_eq!(
            refused(json!([])),
            "the pod db-0's spec is missing or no object"
        );
        assert_eq!(
            refused(json!({"volumes": 1})),
            "the pod db-0's spec.volumes is missing or no array"
        );
        assert_eq!(
            refused(json!({"nodeName": 1})),
            "the pod db-0's spec.nodeName is missing or no string"
        );
        let without = |metadata: Value| {
            let text = json!({"kind": "Pod", "metadata": metadata, "spec": {}}).to_string();
            Pod::of(object::read(text.as_bytes()).expect("an object").remove(0))
                .expect_err("refused")
                .to_string()
        };
        assert_eq!(
            without(json!({"name": "p", "resourceVersion": "1", "uid": UID})),
            "the pod p's metadata.namespace is missing or no name"
        );
        assert_eq!(
            without(json!({"name": "p", "namespace": "n", "resourceVersion": "1", "uid": "x"})),
            "the pod p's metadata.uid is missing or no RFC 9562 uid"
        );
        let node =
            object::read(br#"{"kind":"Node","metadata":{"name":"n","resourceVersion":"1"}}"#)
                .expect("an object")
                .remove(0);
        assert_eq!(
            Pod::of(node).expect_err("refused").to_string(),
            "the object n is a Node, no Pod"
        );
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_uid_is_rfc_9562_s_form_in_lower_case() {
        assert!(Uid::read(UID).is_some());
        for refused in [
            "",
            "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3",
            "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3aa",
            "7C9D1E5A-0B6F-4C3A-9A51-2F7E0C1D2B3A",
            "7c9d1e5a00b6f-4c3a-9a51-2f7e0c1d2b3a",
            "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3g",
            "../../../../../../../../../../../../",
        ] {
            assert!(Uid::read(refused).is_none(), "{refused}");
        }
    }
}
