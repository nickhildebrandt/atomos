// SPDX-License-Identifier: Apache-2.0

//! A Lease (`coordination.k8s.io/v1`): its holder (`holderIdentity`), how
//! often the holder changed (`leaseTransitions`, an `int32` the API keeps),
//! and the record written back as a compare-and-swap on its version, with
//! its `renewTime` the wall clock's now, so that no write leaves the record
//! as it was (decision 0127 rule 7).

use std::time::Duration;

use serde_json::{Map, Value};

use crate::object::Object;

/// The path of the API group Leases are in.
pub const GROUP: &str = "/apis/coordination.k8s.io/v1";

/// Why an object is no Lease this client takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is an object of another kind.
    #[error("the object {name} is a {kind}, no Lease")]
    OtherKind {
        /// Its name.
        name: String,
        /// Its kind.
        kind: String,
    },
    /// It is in no namespace, which every Lease is.
    #[error("the Lease {name} is in no namespace")]
    Unplaced {
        /// Its name.
        name: String,
    },
    /// A member of its `spec` is of another type, or out of its range.
    #[error("the Lease {name}'s spec.{member} is no {expected}")]
    Malformed {
        /// Its name.
        name: String,
        /// The member.
        member: &'static str,
        /// What it would be.
        expected: &'static str,
    },
}

/// A Lease, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The object it is.
    pub object: Object,
    /// Its namespace.
    pub namespace: String,
    /// Who holds it, its `holderIdentity`: none before anybody did.
    pub holder: Option<String>,
    /// How often its holder changed, its `leaseTransitions`: nought where
    /// it was never written.
    pub transitions: u32,
}

impl Lease {
    /// The Lease `object` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is of another kind, in no namespace, or its
    /// holder or transitions are of another type than the API's.
    pub fn of(object: Object) -> Result<Self, Error> {
        if object.kind != "Lease" {
            return Err(Error::OtherKind {
                name: object.name,
                kind: object.kind,
            });
        }
        let Some(namespace) = object.namespace.clone() else {
            return Err(Error::Unplaced { name: object.name });
        };
        let malformed = |member, expected| Error::Malformed {
            name: object.name.clone(),
            member,
            expected,
        };
        let spec = match object.member("spec") {
            None | Some(Value::Null) => None,
            Some(Value::Object(spec)) => Some(spec),
            Some(_) => return Err(malformed("", "object")),
        };
        let holder = match spec.and_then(|spec| spec.get("holderIdentity")) {
            None | Some(Value::Null) => None,
            Some(Value::String(holder)) => Some(holder.clone()),
            Some(_) => return Err(malformed("holderIdentity", "string")),
        };
        let transitions = match spec.and_then(|spec| spec.get("leaseTransitions")) {
            None | Some(Value::Null) => 0,
            Some(Value::Number(number)) => number
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .filter(|number| i32::try_from(*number).is_ok())
                .ok_or_else(|| malformed("leaseTransitions", "int32 that is not negative"))?,
            Some(_) => return Err(malformed("leaseTransitions", "int32 that is not negative")),
        };
        Ok(Self {
            object,
            namespace,
            holder,
            transitions,
        })
    }

    /// Its path, which a write over it is made to.
    #[must_use]
    pub fn path(&self) -> String {
        path(&self.namespace, &self.object.name)
    }

    /// The Lease written over the version `expected`, held by `holder`
    /// after `transitions` changes of holder, renewed at `renewed` by the
    /// wall clock and lasting `duration` -- its `acquireTime` too where the
    /// holder changes. Every other member as it was read.
    #[must_use]
    pub fn written(
        &self,
        expected: &str,
        holder: &str,
        transitions: u32,
        (renewed, duration): (jiff::Timestamp, Duration),
    ) -> Vec<u8> {
        let changes_holder = self.holder.as_deref() != Some(holder);
        self.object.written(expected, |members| {
            // A spec that is none, or no object, is written anew.
            let mut spec = match members.remove("spec") {
                Some(Value::Object(spec)) => spec,
                _ => Map::new(),
            };
            let moment = Value::String(micro_time(renewed));
            spec.insert(
                "holderIdentity".to_owned(),
                Value::String(holder.to_owned()),
            );
            spec.insert("leaseTransitions".to_owned(), Value::from(transitions));
            spec.insert(
                "leaseDurationSeconds".to_owned(),
                Value::from(duration.as_secs()),
            );
            if changes_holder {
                spec.insert("acquireTime".to_owned(), moment.clone());
            }
            spec.insert("renewTime".to_owned(), moment);
            members.insert("spec".to_owned(), Value::Object(spec));
        })
    }
}

/// The path of the Lease `name` in `namespace`.
#[must_use]
pub fn path(namespace: &str, name: &str) -> String {
    format!("{GROUP}/namespaces/{namespace}/leases/{name}")
}

/// The path of every Lease of every namespace carrying the label `label`,
/// whatever its value: a label's name is a DNS subdomain, a `/` and a name
/// of `[A-Za-z0-9._-]`, of which the `/` alone is written escaped.
#[must_use]
pub fn labelled(label: &str) -> String {
    format!("{GROUP}/leases?labelSelector={}", label.replace('/', "%2F"))
}

/// `moment` as the API's `MicroTime`: RFC 3339 in UTC to the microsecond.
#[must_use]
pub fn micro_time(moment: jiff::Timestamp) -> String {
    format!(
        "{}.{:06}Z",
        moment.strftime("%Y-%m-%dT%H:%M:%S"),
        moment.subsec_microsecond().unsigned_abs()
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, Lease, labelled, micro_time, path};
    use crate::object::{self, Object};

    fn object(text: &str) -> Object {
        object::read(text.as_bytes()).expect("an object").remove(0)
    }

    fn lease(spec: &str) -> Result<Lease, Error> {
        Lease::of(object(&format!(
            r#"{{"kind":"Lease","apiVersion":"coordination.k8s.io/v1",
                "metadata":{{"name":"db","namespace":"shop","resourceVersion":"4711"}},
                "spec":{spec}}}"#
        )))
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_lease_is_read_with_its_holder_and_transitions() {
        let held = lease(r#"{"holderIdentity":"node1","leaseTransitions":3}"#).expect("a Lease");
        assert_eq!(held.holder.as_deref(), Some("node1"));
        assert_eq!(held.transitions, 3);
        assert_eq!(
            held.path(),
            "/apis/coordination.k8s.io/v1/namespaces/shop/leases/db"
        );
        let never = lease("{}").expect("a Lease");
        assert_eq!((never.holder, never.transitions), (None, 0));
        let nulls = lease(r#"{"holderIdentity":null,"leaseTransitions":null}"#).expect("a Lease");
        assert_eq!((nulls.holder, nulls.transitions), (None, 0));
        assert_eq!(lease("null").expect("a Lease").transitions, 0);
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: boundary. Oracle: specification.
    #[test]
    fn transitions_are_an_int32_that_is_not_negative() {
        let most = lease(r#"{"leaseTransitions":2147483647}"#).expect("a Lease");
        assert_eq!(most.transitions, 2_147_483_647);
        for refused in ["2147483648", "-1", "1.5", "\"3\""] {
            let read = lease(&format!(r#"{{"leaseTransitions":{refused}}}"#));
            assert_eq!(
                read.expect_err("refused").to_string(),
                "the Lease db's spec.leaseTransitions is no int32 that is not negative"
            );
        }
        assert_eq!(
            lease(r#"{"holderIdentity":7}"#)
                .expect_err("refused")
                .to_string(),
            "the Lease db's spec.holderIdentity is no string"
        );
        assert_eq!(
            lease("[]").expect_err("refused").to_string(),
            "the Lease db's spec. is no object"
        );
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_object_of_another_kind_or_place_is_no_lease() {
        let node = object(r#"{"kind":"Node","metadata":{"name":"node1","resourceVersion":"1"}}"#);
        assert_eq!(
            Lease::of(node).expect_err("refused").to_string(),
            "the object node1 is a Node, no Lease"
        );
        let nowhere = object(r#"{"kind":"Lease","metadata":{"name":"db","resourceVersion":"1"}}"#);
        assert_eq!(
            Lease::of(nowhere).expect_err("refused").to_string(),
            "the Lease db is in no namespace"
        );
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_write_names_the_version_it_replaces_and_renews_the_record() {
        let held = lease(r#"{"holderIdentity":"node1","leaseTransitions":3,"acquireTime":"x"}"#)
            .expect("a Lease");
        let at = jiff::Timestamp::new(1_798_200_000, 123_456_789).expect("a moment");
        let renewed = held.written("4711", "node1", 3, (at, Duration::from_secs(15)));
        let again = Lease::of(object::read(&renewed).expect("read").remove(0)).expect("a Lease");
        assert_eq!(again.object.version, "4711");
        assert_eq!(
            (again.holder.as_deref(), again.transitions),
            (Some("node1"), 3)
        );
        let spec = again.object.member("spec").expect("its spec");
        assert_eq!(spec["renewTime"], "2026-12-25T12:00:00.123456Z");
        assert_eq!(spec["leaseDurationSeconds"], 15);
        // The same holder: its acquisition is as it was.
        assert_eq!(spec["acquireTime"], "x");
        // A new holder: acquired now, one transition on.
        let taken = held.written("4711", "node2", 4, (at, Duration::from_secs(15)));
        let taken = Lease::of(object::read(&taken).expect("read").remove(0)).expect("a Lease");
        let spec = taken.object.member("spec").expect("its spec");
        assert_eq!(spec["acquireTime"], "2026-12-25T12:00:00.123456Z");
        assert_eq!(taken.transitions, 4);
        // A Lease without a spec is given one.
        let bare = lease("null").expect("a Lease");
        let written = bare.written("4711", "node1", 1, (at, Duration::from_secs(15)));
        let read = Lease::of(object::read(&written).expect("read").remove(0)).expect("a Lease");
        assert_eq!(read.holder.as_deref(), Some("node1"));
    }

    #[test]
    fn paths_name_the_group_the_namespace_and_the_label() {
        assert_eq!(
            path("a", "b"),
            "/apis/coordination.k8s.io/v1/namespaces/a/leases/b"
        );
        assert_eq!(
            labelled("atomos.dev/guard"),
            "/apis/coordination.k8s.io/v1/leases?labelSelector=atomos.dev%2Fguard"
        );
        assert_eq!(
            micro_time(jiff::Timestamp::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
    }
}
