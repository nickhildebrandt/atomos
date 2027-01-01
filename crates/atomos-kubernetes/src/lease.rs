// SPDX-License-Identifier: Apache-2.0

//! A Lease (`coordination.k8s.io/v1`), the record a leader election is
//! held by: its holder (`holderIdentity`), how often the holder changed
//! (`leaseTransitions`, an `int32` the API keeps), and the record written
//! back as a compare-and-swap on its version, with its `renewTime` the wall
//! clock's now -- and its `acquireTime` where the holder changes -- as
//! Kubernetes' own leader election writes it, so that no write leaves the
//! record as it was.

use atomos_json::{Map, Value};

use crate::object::{Name, Namespace, Object};

/// The path of the API group Leases are in.
pub const GROUP: &str = "/apis/coordination.k8s.io/v1";

/// The most a Lease's `int32` members may say.
const MOST: u32 = i32::MAX.unsigned_abs();

atomos_error::error! {
    /// Why an object is no Lease this client takes, or a Lease cannot be
    /// written as asked.
    #[derive(Debug)]
    pub enum Error {
        /// It is an object of another kind.
        #[error("the object {name} is a {kind}, no Lease")]
        OtherKind {
            /// Its name.
            name: Name,
            /// Its kind.
            kind: String,
        },
        /// It is in no namespace, which every Lease is.
        #[error("the Lease {name} is in no namespace")]
        Unplaced {
            /// Its name.
            name: Name,
        },
        /// Its `spec` or a member of it is of another type, or out of its
        /// range.
        #[error("the Lease {name}'s {member} is no {expected}")]
        Malformed {
            /// Its name.
            name: Name,
            /// The member, as a path of names.
            member: &'static str,
            /// What it would be.
            expected: &'static str,
        },
        /// Its holder changed as often as an `int32` counts: one more change
        /// cannot be written.
        #[error("the Lease {name}'s leaseTransitions can count no further change of holder")]
        Exhausted {
            /// Its name.
            name: Name,
        },
    }
}

/// How long a Lease lasts once renewed, its `leaseDurationSeconds`: whole
/// seconds, at least one and at most an `int32`'s greatest, as the API
/// takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seconds(u32);

impl Seconds {
    /// `seconds` as a Lease's duration: none where the API takes no such
    /// duration.
    #[must_use]
    pub const fn new(seconds: u32) -> Option<Self> {
        if seconds == 0 || seconds > MOST {
            None
        } else {
            Some(Self(seconds))
        }
    }

    /// Its seconds.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A Lease, as read: a view on the object it is, which it writes back
/// whole ([`Lease::written`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    object: Object,
    namespace: Namespace,
    holder: Option<String>,
    transitions: u32,
}

impl Lease {
    /// The Lease `object` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is of another kind, in no namespace, or its
    /// holder or transitions are of another type than the API's.
    pub fn of(object: Object) -> Result<Self, Error> {
        if object.kind() != "Lease" {
            return Err(Error::OtherKind {
                name: object.name().clone(),
                kind: object.kind().to_owned(),
            });
        }
        let Some(namespace) = object.namespace().cloned() else {
            return Err(Error::Unplaced {
                name: object.name().clone(),
            });
        };
        let malformed = |member, expected| Error::Malformed {
            name: object.name().clone(),
            member,
            expected,
        };
        let spec = match object.member("spec") {
            None | Some(Value::Null) => None,
            Some(Value::Object(spec)) => Some(spec),
            Some(_) => return Err(malformed("spec", "object")),
        };
        let holder = match spec.and_then(|spec| spec.get("holderIdentity")) {
            None | Some(Value::Null) => None,
            // An empty identity is nobody's, as client-go reads it.
            Some(Value::String(holder)) => (!holder.is_empty()).then(|| holder.clone()),
            Some(_) => return Err(malformed("spec.holderIdentity", "string")),
        };
        let int32 = "int32 that is not negative";
        let transitions = match spec.and_then(|spec| spec.get("leaseTransitions")) {
            None | Some(Value::Null) => 0,
            Some(Value::Number(number)) => number
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .filter(|number| *number <= MOST)
                .ok_or_else(|| malformed("spec.leaseTransitions", int32))?,
            Some(_) => return Err(malformed("spec.leaseTransitions", int32)),
        };
        Ok(Self {
            object,
            namespace,
            holder,
            transitions,
        })
    }

    /// The object it is.
    #[must_use]
    pub fn object(&self) -> &Object {
        &self.object
    }

    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Who holds it, its `holderIdentity`: none before anybody did, and
    /// none where it is empty -- nobody's, as client-go reads it.
    #[must_use]
    pub fn holder(&self) -> Option<&str> {
        self.holder.as_deref()
    }

    /// How often its holder changed, its `leaseTransitions`: nought where
    /// it was never written.
    #[must_use]
    pub fn transitions(&self) -> u32 {
        self.transitions
    }

    /// Its path, which a write of it is made to.
    #[must_use]
    pub fn path(&self) -> String {
        path(&self.namespace, self.object.name())
    }

    /// The Lease held by `holder`, renewed at `renewed` by the wall clock
    /// and lasting `lasts`, written over the version it was read at, as
    /// Kubernetes' own leader election writes it: where `holder` is not
    /// the one it was read with, its `acquireTime` is `renewed` too and its
    /// `leaseTransitions` one more than it read. Every other member as it
    /// was read.
    ///
    /// # Errors
    ///
    /// [`Error::Exhausted`] where the holder changes and its transitions
    /// are already an `int32`'s greatest.
    pub fn written(
        &self,
        holder: &str,
        renewed: jiff::Timestamp,
        lasts: Seconds,
    ) -> Result<Vec<u8>, Error> {
        let changes_holder = self.holder.as_deref() != Some(holder);
        let transitions = if changes_holder {
            self.transitions
                .checked_add(1)
                .filter(|transitions| *transitions <= MOST)
                .ok_or_else(|| Error::Exhausted {
                    name: self.object.name().clone(),
                })?
        } else {
            self.transitions
        };
        Ok(self.object.written(|members| {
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
            spec.insert("leaseDurationSeconds".to_owned(), Value::from(lasts.get()));
            if changes_holder {
                spec.insert("acquireTime".to_owned(), moment.clone());
            }
            spec.insert("renewTime".to_owned(), moment);
            members.insert("spec".to_owned(), Value::Object(spec));
        }))
    }
}

/// The path of the Lease `name` in `namespace`.
#[must_use]
pub fn path(namespace: &Namespace, name: &Name) -> String {
    format!("{GROUP}/namespaces/{namespace}/leases/{name}")
}

/// `moment` as the API's `MicroTime`: RFC 3339 in UTC to the microsecond,
/// as jiff writes an instant to six places of a second.
#[must_use]
pub fn micro_time(moment: jiff::Timestamp) -> String {
    format!("{moment:.6}")
}

#[cfg(test)]
mod tests {
    use super::{Error, Lease, Seconds, micro_time, path};
    use crate::object::{self, Name, Namespace, Object};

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

    fn again(written: &[u8]) -> Lease {
        Lease::of(object::read(written).expect("read").remove(0)).expect("a Lease")
    }

    fn fifteen() -> Seconds {
        Seconds::new(15).expect("a duration")
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_lease_is_read_with_its_holder_and_transitions() {
        let held = lease(r#"{"holderIdentity":"node1","leaseTransitions":3}"#).expect("a Lease");
        assert_eq!(held.holder(), Some("node1"));
        assert_eq!(held.transitions(), 3);
        assert_eq!(held.namespace().as_str(), "shop");
        assert_eq!(held.object().name().as_str(), "db");
        assert_eq!(
            held.path(),
            "/apis/coordination.k8s.io/v1/namespaces/shop/leases/db"
        );
        let never = lease("{}").expect("a Lease");
        assert_eq!((never.holder(), never.transitions()), (None, 0));
        let nulls = lease(r#"{"holderIdentity":null,"leaseTransitions":null}"#).expect("a Lease");
        assert_eq!((nulls.holder(), nulls.transitions()), (None, 0));
        // An empty identity is nobody's (client-go's `HolderIdentity == ""`).
        let released = lease(r#"{"holderIdentity":"","leaseTransitions":2}"#).expect("a Lease");
        assert_eq!((released.holder(), released.transitions()), (None, 2));
        assert_eq!(lease("null").expect("a Lease").transitions(), 0);
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: boundary. Oracle: specification.
    #[test]
    fn transitions_are_an_int32_that_is_not_negative() {
        let most = lease(r#"{"leaseTransitions":2147483647}"#).expect("a Lease");
        assert_eq!(most.transitions(), 2_147_483_647);
        for refused in ["2147483648", "4294967296", "-1", "1.5", "\"3\""] {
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
            "the Lease db's spec is no object"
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

    /// Verifies: REQ-KUBERNETES-4. Technique: state-transition -- renewed
    /// by its holder, taken by another, taken where nobody held it, and
    /// taken where no further change can be counted. Oracle: specification
    /// (Kubernetes' leader election: `acquireTime` and one transition more
    /// where the holder changes).
    #[test]
    fn a_write_renews_the_record_and_counts_a_change_of_holder_itself() {
        let held = lease(r#"{"holderIdentity":"node1","leaseTransitions":3,"acquireTime":"x"}"#)
            .expect("a Lease");
        let at = jiff::Timestamp::new(1_798_200_000, 123_456_789).expect("a moment");
        let renewed = again(&held.written("node1", at, fifteen()).expect("written"));
        assert_eq!(renewed.object().version(), "4711");
        assert_eq!(
            (renewed.holder(), renewed.transitions()),
            (Some("node1"), 3)
        );
        let spec = renewed.object().member("spec").expect("its spec");
        assert_eq!(spec["renewTime"], "2026-12-25T12:00:00.123456Z");
        assert_eq!(spec["leaseDurationSeconds"], 15);
        // The same holder: its acquisition is as it was.
        assert_eq!(spec["acquireTime"], "x");
        // A new holder: acquired now, one transition on.
        let taken = again(&held.written("node2", at, fifteen()).expect("written"));
        let spec = taken.object().member("spec").expect("its spec");
        assert_eq!(spec["acquireTime"], "2026-12-25T12:00:00.123456Z");
        assert_eq!((taken.holder(), taken.transitions()), (Some("node2"), 4));
        // A Lease without a spec, held by nobody, is given one: its first
        // holder is a change of holder.
        let bare = lease("null").expect("a Lease");
        let first = again(&bare.written("node1", at, fifteen()).expect("written"));
        assert_eq!((first.holder(), first.transitions()), (Some("node1"), 1));
        // At an int32's greatest: renewed, but never taken by another.
        let most =
            lease(r#"{"holderIdentity":"node1","leaseTransitions":2147483647}"#).expect("a Lease");
        assert!(most.written("node1", at, fifteen()).is_ok());
        assert_eq!(
            most.written("node2", at, fifteen())
                .expect_err("refused")
                .to_string(),
            "the Lease db's leaseTransitions can count no further change of holder"
        );
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: boundary -- nought, one, an
    /// `int32`'s greatest and one more. Oracle: specification (the API's
    /// `leaseDurationSeconds`: greater than nought, an `int32`).
    #[test]
    fn a_lease_s_duration_is_whole_seconds_the_api_takes() {
        assert_eq!(Seconds::new(0), None);
        assert_eq!(Seconds::new(1).map(Seconds::get), Some(1));
        assert_eq!(
            Seconds::new(2_147_483_647).map(Seconds::get),
            Some(2_147_483_647)
        );
        assert_eq!(Seconds::new(2_147_483_648), None);
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: boundary -- the epoch.
    /// Oracle: specification (the
    /// API's paths of a namespaced object, and `MicroTime`: RFC 3339 in UTC
    /// to the microsecond).
    #[test]
    fn a_path_names_the_group_and_the_namespace_and_a_moment_is_a_micro_time() {
        let namespace = Namespace::read("a").expect("a namespace");
        let name = Name::read("b").expect("a name");
        assert_eq!(
            path(&namespace, &name),
            "/apis/coordination.k8s.io/v1/namespaces/a/leases/b"
        );
        assert_eq!(
            micro_time(jiff::Timestamp::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: boundary -- a whole second,
    /// a fraction finer than a microsecond, the last microsecond of a
    /// second, and one before 1970, whose second is the one before its
    /// fraction. Oracle: specification (the API's `MicroTime`, a time
    /// "with microsecond level precision", written by apimachinery's
    /// layout `RFC3339Micro`, `2006-01-02T15:04:05.000000Z07:00` in Go's
    /// notation: six places of a second always, and `Z` for UTC).
    #[test]
    fn a_moment_is_written_to_six_places_of_its_second() {
        let at = |text: &str| text.parse::<jiff::Timestamp>().expect("a moment");
        for (moment, text) in [
            ("2026-12-27T19:30:00Z", "2026-12-27T19:30:00.000000Z"),
            (
                "2026-12-27T19:30:00.123456789Z",
                "2026-12-27T19:30:00.123456Z",
            ),
            (
                "2026-12-27T19:30:00.999999999Z",
                "2026-12-27T19:30:00.999999Z",
            ),
            ("1969-12-31T23:59:59.75Z", "1969-12-31T23:59:59.750000Z"),
        ] {
            assert_eq!(micro_time(at(moment)), text, "{moment}");
        }
    }
}
