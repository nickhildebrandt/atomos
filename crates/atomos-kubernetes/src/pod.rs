// SPDX-License-Identifier: Apache-2.0

//! A pod, as a node agent needs it: its `uid`, by which the kubelet names its
//! control group; its quality of service, by which the kubelet places it;
//! the scheduling gates that hold it back from every node; whether it
//! claims a volume; and the node it was bound to. And its release
//! ([`Pod::released`]): a gate removed and its node affinity narrowed to one
//! node, in one update -- what Kubernetes lets a gated pod's spec be changed
//! by (Pod Scheduling Readiness, KEP-3838): its node selector terms set
//! where there were none, else a requirement added to each, never one
//! changed or taken away.

use serde_json::{Map, Value, json};

use crate::object::Object;

/// The path of the pod `name` in `namespace`.
#[must_use]
pub fn path(namespace: &str, name: &str) -> String {
    format!("/api/v1/namespaces/{namespace}/pods/{name}")
}

/// Why an object is no pod this client takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is an object of another kind.
    #[error("the object {name} is a {kind}, no Pod")]
    OtherKind {
        /// Its name.
        name: String,
        /// Its kind.
        kind: String,
    },
    /// A member is missing or of another type than the API writes.
    #[error("the pod {name}'s {member} is missing or no {expected}")]
    Malformed {
        /// Its name.
        name: String,
        /// The member.
        member: &'static str,
        /// What it would be.
        expected: &'static str,
    },
}

/// A pod's `uid`, in the form the API gives every object's: RFC 4122's, in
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

    /// As systemd's driver of the kubelet names its slice: each `-`, which
    /// would part the slice's name, written `_`.
    #[must_use]
    pub fn escaped(&self) -> String {
        self.0.replace('-', "_")
    }
}

/// A pod's quality of service (`status.qosClass`), which the kubelet places
/// its control group by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qos {
    /// Its requests are its limits.
    Guaranteed,
    /// It requests something.
    Burstable,
    /// It requests nothing.
    BestEffort,
}

/// A pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pod {
    /// The object it is.
    pub object: Object,
    /// Its namespace.
    pub namespace: String,
    /// Its uid.
    pub uid: Uid,
    /// Its quality of service: none before the API server said it.
    pub qos: Option<Qos>,
    /// Its scheduling gates, by name.
    pub gates: Vec<String>,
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
        if object.kind != "Pod" {
            return Err(Error::OtherKind {
                name: object.name,
                kind: object.kind,
            });
        }
        let malformed = |member, expected| Error::Malformed {
            name: object.name.clone(),
            member,
            expected,
        };
        let namespace = object
            .namespace
            .clone()
            .ok_or_else(|| malformed("metadata.namespace", "name"))?;
        let uid = object
            .uid
            .as_deref()
            .and_then(Uid::read)
            .ok_or_else(|| malformed("metadata.uid", "RFC 4122 uid"))?;
        let Some(Value::Object(spec)) = object.member("spec") else {
            return Err(malformed("spec", "object"));
        };
        let gates = items(spec.get("schedulingGates"))
            .ok_or_else(|| malformed("spec.schedulingGates", "array"))?
            .iter()
            .map(|gate| gate.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| malformed("spec.schedulingGates[].name", "string"))?;
        let claims = items(spec.get("volumes"))
            .ok_or_else(|| malformed("spec.volumes", "array"))?
            .iter()
            .any(|volume| {
                ["persistentVolumeClaim", "ephemeral"]
                    .iter()
                    .any(|source| volume.get(source).is_some_and(|value| !value.is_null()))
            });
        let node = match spec.get("nodeName") {
            None | Some(Value::Null) => None,
            Some(Value::String(node)) if node.is_empty() => None,
            Some(Value::String(node)) => Some(node.clone()),
            Some(_) => return Err(malformed("spec.nodeName", "string")),
        };
        let qos = match object
            .member("status")
            .and_then(|status| status.get("qosClass"))
        {
            None | Some(Value::Null) => None,
            Some(Value::String(class)) => Some(match class.as_str() {
                "Guaranteed" => Qos::Guaranteed,
                "Burstable" => Qos::Burstable,
                "BestEffort" => Qos::BestEffort,
                _ => return Err(malformed("status.qosClass", "class of the API's")),
            }),
            Some(_) => return Err(malformed("status.qosClass", "class of the API's")),
        };
        Ok(Self {
            object,
            namespace,
            uid,
            qos,
            gates,
            claims,
            node,
        })
    }

    /// Its path, which a write over it is made to.
    #[must_use]
    pub fn path(&self) -> String {
        path(&self.namespace, &self.object.name)
    }

    /// The pod released to `node` alone: the scheduling gate `gate` removed
    /// and its node affinity narrowed to `node` by the node's name, in one
    /// write over the version read. None where `gate` does not hold it.
    #[must_use]
    pub fn released(&self, gate: &str, node: &str) -> Option<Vec<u8>> {
        if !self.gates.iter().any(|held| held == gate) {
            return None;
        }
        let requirement = json!({"key": "metadata.name", "operator": "In", "values": [node]});
        Some(self.object.written(&self.object.version, |members| {
            let mut spec = taken(members, "spec");
            let gates: Vec<Value> = spec
                .get("schedulingGates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|held| held.get("name").and_then(Value::as_str) != Some(gate))
                .cloned()
                .collect();
            spec.insert("schedulingGates".to_owned(), Value::Array(gates));
            let terms = narrowed(&spec, &requirement);
            // spec.affinity.nodeAffinity.requiredDuringScheduling...: each
            // made an object where it is none, the terms set in the last.
            let mut affinity = taken(&mut spec, "affinity");
            let mut node = taken(&mut affinity, "nodeAffinity");
            let mut required = taken(&mut node, REQUIRED);
            required.insert("nodeSelectorTerms".to_owned(), Value::Array(terms));
            node.insert(REQUIRED.to_owned(), Value::Object(required));
            affinity.insert("nodeAffinity".to_owned(), Value::Object(node));
            spec.insert("affinity".to_owned(), Value::Object(affinity));
            members.insert("spec".to_owned(), Value::Object(spec));
        }))
    }
}

/// The node selector terms `spec` requires, each given `requirement` among
/// its fields; one term of `requirement` alone where there are none.
fn narrowed(spec: &Map<String, Value>, requirement: &Value) -> Vec<Value> {
    let mut terms = spec
        .get("affinity")
        .and_then(|affinity| {
            affinity.pointer(
                "/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms",
            )
        })
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for term in &mut terms {
        if let Some(term) = term.as_object_mut() {
            let mut fields = term
                .get("matchFields")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            fields.push(requirement.clone());
            term.insert("matchFields".to_owned(), Value::Array(fields));
        }
    }
    if terms.is_empty() {
        terms.push(json!({"matchFields": [requirement]}));
    }
    terms
}

/// The affinity a pod must meet to be scheduled at all.
const REQUIRED: &str = "requiredDuringSchedulingIgnoredDuringExecution";

/// The member `name` taken out of `parent`: its members, none where it is
/// none or no object.
fn taken(parent: &mut Map<String, Value>, name: &str) -> Map<String, Value> {
    match parent.remove(name) {
        Some(Value::Object(members)) => members,
        _ => Map::new(),
    }
}

/// The items of `value`, an array: none where it is absent or null; `None`
/// where it is another type.
fn items(value: Option<&Value>) -> Option<&[Value]> {
    match value {
        None | Some(Value::Null) => Some(&[]),
        Some(Value::Array(items)) => Some(items),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Pod, Qos, Uid, path};
    use crate::object;

    const UID: &str = "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a";

    fn pod(spec: &Value, status: &Value) -> Result<Pod, super::Error> {
        let text = json!({
            "kind": "Pod", "apiVersion": "v1",
            "metadata": {"name": "db-0", "namespace": "shop", "uid": UID, "resourceVersion": "8"},
            "spec": spec, "status": status,
        });
        Pod::of(
            object::read(text.to_string().as_bytes())
                .expect("an object")
                .remove(0),
        )
    }

    fn gated() -> Value {
        json!({"schedulingGates": [{"name": "atomos.dev/holder"}, {"name": "other"}],
               "containers": [{"name": "db", "image": "db"}],
               "volumes": [{"name": "run", "emptyDir": {}}]})
    }

    fn requirement(node: &str) -> Value {
        json!({"key": "metadata.name", "operator": "In", "values": [node]})
    }

    fn spec_of(written: &[u8]) -> Value {
        let read = Pod::of(object::read(written).expect("read").remove(0)).expect("a pod");
        read.object.member("spec").cloned().expect("its spec")
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_is_read_with_its_uid_class_gates_claims_and_node() {
        let read = pod(&gated(), &json!({"qosClass": "BestEffort"})).expect("a pod");
        assert_eq!(read.uid.as_str(), UID);
        assert_eq!(read.uid.escaped(), "7c9d1e5a_0b6f_4c3a_9a51_2f7e0c1d2b3a");
        assert_eq!(read.qos, Some(Qos::BestEffort));
        assert_eq!(read.gates, ["atomos.dev/holder", "other"]);
        assert!(!read.claims);
        assert_eq!(read.node, None);
        assert_eq!(read.path(), "/api/v1/namespaces/shop/pods/db-0");
        assert_eq!(path("a", "b"), "/api/v1/namespaces/a/pods/b");
        for (class, qos) in [
            ("Guaranteed", Qos::Guaranteed),
            ("Burstable", Qos::Burstable),
        ] {
            let read =
                pod(&json!({"nodeName": "node2"}), &json!({"qosClass": class})).expect("a pod");
            assert_eq!((read.qos, read.node.as_deref()), (Some(qos), Some("node2")));
        }
        for volume in [
            json!({"persistentVolumeClaim": {"claimName": "data"}}),
            json!({"ephemeral": {}}),
        ] {
            let read =
                pod(&json!({"volumes": [volume], "nodeName": ""}), &Value::Null).expect("a pod");
            assert!(read.claims && read.node.is_none() && read.qos.is_none());
        }
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_of_another_form_is_refused_by_its_member() {
        let refused =
            |spec: Value, status: Value| pod(&spec, &status).expect_err("refused").to_string();
        assert_eq!(
            refused(json!([]), Value::Null),
            "the pod db-0's spec is missing or no object"
        );
        assert_eq!(
            refused(json!({"schedulingGates": {}}), Value::Null),
            "the pod db-0's spec.schedulingGates is missing or no array"
        );
        assert_eq!(
            refused(json!({"schedulingGates": [{"name": 1}]}), Value::Null),
            "the pod db-0's spec.schedulingGates[].name is missing or no string"
        );
        assert_eq!(
            refused(json!({"volumes": 1}), Value::Null),
            "the pod db-0's spec.volumes is missing or no array"
        );
        assert_eq!(
            refused(json!({"nodeName": 1}), Value::Null),
            "the pod db-0's spec.nodeName is missing or no string"
        );
        for class in [json!("Platinum"), json!(1)] {
            assert_eq!(
                refused(json!({}), json!({"qosClass": class})),
                "the pod db-0's status.qosClass is missing or no class of the API's"
            );
        }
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
            "the pod p's metadata.uid is missing or no RFC 4122 uid"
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
    fn a_uid_is_rfc_4122_s_form_in_lower_case() {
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

    /// Verifies: REQ-KUBERNETES-5. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_gated_pod_is_released_to_one_node_in_one_write_that_only_narrows() {
        let read = pod(&gated(), &Value::Null).expect("a pod");
        let released = read
            .released("atomos.dev/holder", "node1")
            .expect("released");
        let spec = spec_of(&released);
        assert_eq!(spec["schedulingGates"], json!([{"name": "other"}]));
        assert_eq!(
            spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"],
            json!([{"matchFields": [requirement("node1")]}])
        );
        assert_eq!(spec["containers"], gated()["containers"]);
        let again = Pod::of(object::read(&released).expect("read").remove(0)).expect("a pod");
        assert_eq!(again.object.version, "8");
        // Released, it is no longer held by the gate.
        assert_eq!(again.released("atomos.dev/holder", "node1"), None);
    }

    /// Verifies: REQ-KUBERNETES-5. Technique: partition. Oracle: specification.
    #[test]
    fn terms_a_pod_already_requires_are_each_narrowed_never_replaced() {
        let mut spec = gated();
        spec["affinity"] = json!({
            "podAntiAffinity": {"x": 1},
            "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["a"]}]},
                {"matchFields": [{"key": "metadata.name", "operator": "NotIn", "values": ["node3"]}]},
                "not an object",
            ]}},
        });
        let read = pod(&spec, &Value::Null).expect("a pod");
        let written = spec_of(
            &read
                .released("atomos.dev/holder", "node2")
                .expect("released"),
        );
        assert_eq!(written["affinity"]["podAntiAffinity"], json!({"x": 1}));
        assert_eq!(
            written["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"],
            json!([
                {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["a"]}],
                 "matchFields": [requirement("node2")]},
                {"matchFields": [{"key": "metadata.name", "operator": "NotIn", "values": ["node3"]},
                                 requirement("node2")]},
                "not an object",
            ])
        );
        // An affinity of another form is made one.
        let mut odd = gated();
        odd["affinity"] = json!("odd");
        let read = pod(&odd, &Value::Null).expect("a pod");
        let written = spec_of(
            &read
                .released("atomos.dev/holder", "node2")
                .expect("released"),
        );
        assert_eq!(
            written["affinity"],
            json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchFields": [requirement("node2")]}]}}})
        );
    }
}
