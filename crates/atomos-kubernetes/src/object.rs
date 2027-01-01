// SPDX-License-Identifier: Apache-2.0

//! An object of the API's, or a list of them, as the API server writes it
//! -- the one reader of what it answers ([`read`]). An object keeps every
//! member it was read with, so that a view that changes some writes it back
//! with the rest as the API gave it ([`Object::written`]): a write never
//! drops a field this client does not know of, which a `PUT` of an object
//! read in part would.
//!
//! Its metadata is held to the API's own rules where atomos builds a path or
//! a decision on it: the name a DNS subdomain and the namespace a DNS label
//! as the API admits them, each of a type of its own ([`Name`],
//! [`Namespace`]) that every path of this crate is built from -- so that no
//! text a caller hands in reaches a path unchecked -- the version an opaque
//! string that is not empty, the labels and annotations strings.

use std::collections::BTreeMap;
use std::fmt;

use atomos_json::{Map, Value};

use crate::NotJson;

/// The most bytes a name of the API's may have (a DNS subdomain's, RFC 1123).
pub const MOST_NAME: usize = 253;

atomos_error::error! {
    /// Why an answer is no object of the API's.
    #[derive(Debug)]
    pub enum Error {
        /// It is no JSON: where it stops being JSON, never what it holds.
        #[error(transparent)]
        NotJson(#[from] NotJson),
        /// It is no object, or a list whose items are none.
        #[error("the answer is no object of the API's")]
        NoObject,
        /// A member the API always writes is missing or of another type.
        #[error("the object's {member} is missing or no {expected}")]
        Malformed {
            /// The member, as a path of names.
            member: &'static str,
            /// What it would be.
            expected: &'static str,
        },
        /// A name or namespace is none the API admits.
        #[error("the object's {member} {name:?} is no name the API admits")]
        Unnamed {
            /// Which.
            member: &'static str,
            /// What it says.
            name: String,
        },
    }
}

/// An object's name, as the API admits one: a DNS subdomain (RFC 1123) of
/// at most [`MOST_NAME`] bytes -- no `/`, no `..`, so that a path built of
/// it names the object and nothing beside it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// `text` as a name: none where the API admits no such name.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        subdomain(text).then(|| Self(text.to_owned()))
    }

    /// As the API writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A namespace's name, as the API admits one: a DNS label (RFC 1123).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace(String);

impl Namespace {
    /// `text` as a namespace's name: none where the API admits no such
    /// name.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        label(text).then(|| Self(text.to_owned()))
    }

    /// As the API writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An object of the API's, as it was read: what it says of itself is
/// read-only, so that a write of it names the version it was read at and no
/// other ([`Object::written`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    kind: String,
    namespace: Option<Namespace>,
    name: Name,
    version: String,
    uid: Option<String>,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    metadata: Map<String, Value>,
    members: Map<String, Value>,
}

impl Object {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Its namespace; none for a kind of the cluster's, a node.
    #[must_use]
    pub fn namespace(&self) -> Option<&Namespace> {
        self.namespace.as_ref()
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Its `resourceVersion`, which a write of it names.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Its `uid`; none where the API did not write one.
    #[must_use]
    pub fn uid(&self) -> Option<&str> {
        self.uid.as_deref()
    }

    /// Its labels.
    #[must_use]
    pub fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    /// Its annotations.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }

    /// Its `metadata`, every member as it was read: what a write of it
    /// carries back unchanged.
    #[must_use]
    pub fn metadata(&self) -> &Map<String, Value> {
        &self.metadata
    }

    /// The member `name` of its top level other than its `metadata`:
    /// `spec`, `status`.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Value> {
        self.members.get(name)
    }

    /// The object as the API writes it, with `changed` applied to its
    /// members, its `metadata` among them -- every other member as it was
    /// read -- naming the version it was read at, always: its
    /// `resourceVersion` is the one it was read with, whatever `changed`
    /// did, and a `metadata` that `changed` took away or made no object is
    /// the one it was read with. So a write of it is the API's
    /// compare-and-swap over that version, and never a write over whatever
    /// the API holds.
    #[must_use]
    pub fn written(&self, changed: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut value = self.members.clone();
        value.insert("metadata".to_owned(), Value::Object(self.metadata.clone()));
        changed(&mut value);
        let mut metadata = match value.remove("metadata") {
            Some(Value::Object(metadata)) => metadata,
            _ => self.metadata.clone(),
        };
        metadata.insert(
            "resourceVersion".to_owned(),
            Value::String(self.version.clone()),
        );
        value.insert("metadata".to_owned(), Value::Object(metadata));
        // A map of JSON values is always written: atomos-json fails only on
        // a key that is no string, which a map of strings never has.
        atomos_json::to_vec(&Value::Object(value)).unwrap_or_default()
    }
}

/// The objects `input` holds: the one object it is, or every item of the
/// list it is (a kind whose name ends in `List`, its `items`), each named
/// by the list's kind less `List`.
///
/// # Errors
///
/// [`Error`] where `input` is no JSON, no object, or one whose metadata
/// the API would not have written.
pub fn read(input: &[u8]) -> Result<Vec<Object>, Error> {
    let value: Value = atomos_json::from_slice(input).map_err(|error| NotJson::of(&error))?;
    let Value::Object(mut top) = value else {
        return Err(Error::NoObject);
    };
    let kind = match top.get("kind") {
        Some(Value::String(kind)) => kind.clone(),
        _ => {
            return Err(Error::Malformed {
                member: "kind",
                expected: "string",
            });
        }
    };
    let Some(item_kind) = kind.strip_suffix("List").filter(|kind| !kind.is_empty()) else {
        return Ok(vec![object(kind, top)?]);
    };
    // The API lists objects, never lists: an item that would be a list is
    // none, and could not be written back as the one object it was read.
    if item_kind.ends_with("List") {
        return Err(Error::Malformed {
            member: "kind",
            expected: "kind of an object or of a list of objects",
        });
    }
    let Some(Value::Array(items)) = top.remove("items") else {
        return Err(Error::Malformed {
            member: "items",
            expected: "array",
        });
    };
    // The API writes a list's items without their kind and version, which
    // the list says once: each is given them, as a write of it names them.
    let version = top.get("apiVersion").cloned();
    items
        .into_iter()
        .map(|item| match item {
            Value::Object(mut item) => {
                item.insert("kind".to_owned(), Value::String(item_kind.to_owned()));
                if let Some(version) = &version {
                    item.entry("apiVersion").or_insert_with(|| version.clone());
                }
                object(item_kind.to_owned(), item)
            }
            _ => Err(Error::NoObject),
        })
        .collect()
}

/// The object of `kind` whose members are `members`.
fn object(kind: String, mut members: Map<String, Value>) -> Result<Object, Error> {
    let Some(Value::Object(metadata)) = members.remove("metadata") else {
        return Err(Error::Malformed {
            member: "metadata",
            expected: "object",
        });
    };
    let text = |member: &'static str, path: &'static str| match metadata.get(member) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Error::Malformed {
            member: path,
            expected: "string",
        }),
    };
    let name = text("name", "metadata.name")?.ok_or(Error::Malformed {
        member: "metadata.name",
        expected: "string",
    })?;
    let name = Name::read(&name).ok_or(Error::Unnamed {
        member: "name",
        name,
    })?;
    let namespace = text("namespace", "metadata.namespace")?
        .map(|namespace| {
            Namespace::read(&namespace).ok_or(Error::Unnamed {
                member: "namespace",
                name: namespace,
            })
        })
        .transpose()?;
    let version = text("resourceVersion", "metadata.resourceVersion")?
        .filter(|version| !version.is_empty())
        .ok_or(Error::Malformed {
            member: "metadata.resourceVersion",
            expected: "string that is not empty",
        })?;
    let uid = text("uid", "metadata.uid")?;
    let labels = strings(metadata.get("labels"), "metadata.labels")?;
    let annotations = strings(metadata.get("annotations"), "metadata.annotations")?;
    Ok(Object {
        kind,
        namespace,
        name,
        version,
        uid,
        labels,
        annotations,
        metadata,
        members,
    })
}

/// The map of strings `value` is: none where it is absent or null.
fn strings(value: Option<&Value>, member: &'static str) -> Result<BTreeMap<String, String>, Error> {
    let malformed = || Error::Malformed {
        member,
        expected: "map of strings",
    };
    match value {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(key, value)| match value {
                Value::String(text) => Ok((key.clone(), text.clone())),
                _ => Err(malformed()),
            })
            .collect(),
        Some(_) => Err(malformed()),
    }
}

/// Whether `name` is a DNS label as the API admits one (RFC 1123): 1 to 63
/// of `a-z`, `0-9` and `-`, beginning and ending with a letter or digit --
/// a namespace's name ([`Namespace`]).
fn label(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// Whether `name` is a DNS subdomain as the API admits one (RFC 1123): at
/// most [`MOST_NAME`] bytes of labels joined by dots -- an object's name
/// ([`Name`]).
fn subdomain(name: &str) -> bool {
    name.len() <= MOST_NAME && name.split('.').all(label)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{Error, Name, Namespace, label, read, subdomain};

    const LEASE: &str = r#"{"kind":"Lease","apiVersion":"coordination.k8s.io/v1",
        "metadata":{"name":"db","namespace":"shop","uid":"7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a",
            "resourceVersion":"4711","labels":{"app.kubernetes.io/part-of":""},
            "annotations":{"kubernetes.io/description":"the shop's leader"},"managedFields":[{"manager":"x"}]},
        "spec":{"holderIdentity":"node1","leaseTransitions":3}}"#;

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_object_is_read_with_its_metadata() {
        let read = read(LEASE.as_bytes()).expect("an object");
        let [lease] = read.as_slice() else {
            panic!("one object, not {read:?}");
        };
        assert_eq!(lease.kind(), "Lease");
        assert_eq!(lease.namespace().map(Namespace::as_str), Some("shop"));
        assert_eq!(lease.name().as_str(), "db");
        assert_eq!(lease.name().to_string(), "db");
        assert_eq!(lease.version(), "4711");
        assert_eq!(lease.uid(), Some("7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a"));
        assert_eq!(
            lease
                .labels()
                .get("app.kubernetes.io/part-of")
                .map(String::as_str),
            Some("")
        );
        assert_eq!(
            lease
                .annotations()
                .get("kubernetes.io/description")
                .map(String::as_str),
            Some("the shop's leader")
        );
        assert_eq!(
            lease.metadata().get("managedFields"),
            Some(&atomos_json::json!([{"manager": "x"}]))
        );
        assert!(lease.member("spec").is_some() && lease.member("status").is_none());
        // Its metadata is no member: it is the object's own.
        assert_eq!(lease.member("metadata"), None);
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_is_read_as_its_items_each_of_the_list_s_kind() {
        let list = format!(
            r#"{{"kind":"LeaseList","apiVersion":"coordination.k8s.io/v1",
                "metadata":{{"resourceVersion":"9"}},"items":[{LEASE},{LEASE}]}}"#
        );
        let read = read(list.as_bytes()).expect("a list");
        assert_eq!(read.len(), 2);
        assert!(read.iter().all(|object| object.kind() == "Lease"));
        let empty = read_of(r#"{"kind":"LeaseList","metadata":{},"items":[]}"#);
        let left = &empty;
        assert!(left.is_empty(), "{left:?}");
        // A list that names no version gives its items none: each keeps
        // its own.
        let unversioned = read_of(
            r#"{"kind":"LeaseList","metadata":{},
                "items":[{"metadata":{"name":"db","resourceVersion":"1"}}]}"#,
        );
        assert_eq!(unversioned.len(), 1);
        assert_eq!(unversioned[0].member("apiVersion"), None);
    }

    fn read_of(text: &str) -> Vec<super::Object> {
        read(text.as_bytes()).expect("read")
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: metamorphic. Oracle: relation.
    #[test]
    fn an_object_written_back_keeps_every_member_it_did_not_change() {
        let [lease] = <[_; 1]>::try_from(read_of(LEASE)).expect("one");
        let written = lease.written(|members| {
            members.insert(
                "spec".to_owned(),
                atomos_json::json!({"holderIdentity": "node2"}),
            );
        });
        let [again] = <[_; 1]>::try_from(read(&written).expect("read again")).expect("one");
        assert_eq!(again.version(), "4711");
        assert_eq!(again.labels(), lease.labels());
        assert_eq!(again.annotations(), lease.annotations());
        assert_eq!(
            again.member("spec"),
            Some(&atomos_json::json!({"holderIdentity": "node2"}))
        );
        assert_eq!(again.member("apiVersion"), lease.member("apiVersion"));
        assert_eq!(again.metadata(), lease.metadata());
    }

    /// Verifies: REQ-KUBERNETES-4. Technique: partition -- a change that
    /// leaves the metadata, one that changes its version, one that takes
    /// it away and one that makes it no object. Oracle: specification (the
    /// API's compare-and-swap: a write names the version it read).
    #[test]
    fn a_write_names_the_version_it_was_read_at_whatever_the_change_did() {
        let [lease] = <[_; 1]>::try_from(read_of(LEASE)).expect("one");
        let version_of = |written: &[u8]| {
            let read = read(written).expect("read again");
            read[0].version().to_owned()
        };
        assert_eq!(version_of(&lease.written(|_| {})), "4711");
        let relabelled = lease.written(|members| {
            if let Some(atomos_json::Value::Object(metadata)) = members.get_mut("metadata") {
                metadata.insert("resourceVersion".to_owned(), "9".into());
                metadata.insert("labels".to_owned(), atomos_json::json!({"tier": "a"}));
            }
        });
        let [again] = <[_; 1]>::try_from(read(&relabelled).expect("read again")).expect("one");
        assert_eq!(again.version(), "4711");
        assert_eq!(again.labels().get("tier").map(String::as_str), Some("a"));
        let taken = lease.written(|members| {
            members.remove("metadata");
        });
        let [again] = <[_; 1]>::try_from(read(&taken).expect("read again")).expect("one");
        assert_eq!(again.metadata(), lease.metadata());
        let replaced = lease.written(|members| {
            members.insert("metadata".to_owned(), atomos_json::Value::Null);
        });
        assert_eq!(version_of(&replaced), "4711");
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle: specification.
    #[test]
    fn what_the_api_would_not_have_written_is_refused_by_its_cause() {
        let refused = |text: &str| read(text.as_bytes()).expect_err("refused").to_string();
        assert_eq!(refused("[1]"), "the answer is no object of the API's");
        assert_eq!(
            refused("{"),
            "the answer is no JSON of the form asked: it ends before it is whole, at line 1, \
             column 1"
        );
        assert!(matches!(read(b"{"), Err(Error::NotJson(_))));
        assert_eq!(refused("{}"), "the object's kind is missing or no string");
        assert_eq!(
            refused(r#"{"kind":"LeaseList"}"#),
            "the object's items is missing or no array"
        );
        assert_eq!(
            refused(r#"{"kind":"LeaseList","items":[1]}"#),
            "the answer is no object of the API's"
        );
        assert_eq!(
            refused(
                r#"{"kind":"LeaseListList","items":[{"metadata":{"name":"a","resourceVersion":"1"}}]}"#
            ),
            "the object's kind is missing or no kind of an object or of a list of objects"
        );
        assert_eq!(
            refused(r#"{"kind":"Lease"}"#),
            "the object's metadata is missing or no object"
        );
        assert_eq!(
            refused(r#"{"kind":"Lease","metadata":{"resourceVersion":"1"}}"#),
            "the object's metadata.name is missing or no string"
        );
        assert_eq!(
            refused(r#"{"kind":"Lease","metadata":{"name":7}}"#),
            "the object's metadata.name is missing or no string"
        );
        assert_eq!(
            refused(r#"{"kind":"Lease","metadata":{"name":"../x","resourceVersion":"1"}}"#),
            r#"the object's name "../x" is no name the API admits"#
        );
        assert_eq!(
            refused(
                r#"{"kind":"Lease","metadata":{"name":"a","namespace":"a.b","resourceVersion":"1"}}"#
            ),
            r#"the object's namespace "a.b" is no name the API admits"#
        );
        assert_eq!(
            refused(r#"{"kind":"Lease","metadata":{"name":"a","resourceVersion":""}}"#),
            "the object's metadata.resourceVersion is missing or no string that is not empty"
        );
        assert_eq!(
            refused(
                r#"{"kind":"Lease","metadata":{"name":"a","resourceVersion":"1","labels":{"x":1}}}"#
            ),
            "the object's metadata.labels is missing or no map of strings"
        );
        assert_eq!(
            refused(
                r#"{"kind":"Lease","metadata":{"name":"a","resourceVersion":"1","annotations":[]}}"#
            ),
            "the object's metadata.annotations is missing or no map of strings"
        );
        // A kind of the cluster's has no namespace; null labels are none.
        let node = read_of(
            r#"{"kind":"Node","metadata":{"name":"node1","resourceVersion":"1","labels":null}}"#,
        );
        assert_eq!(node[0].namespace(), None);
        let left = node[0].labels();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: boundary. Oracle: specification.
    #[test]
    fn names_are_held_to_rfc_1123_at_their_bounds() {
        for admitted in ["a", "0", "a-b", &"a".repeat(63)] {
            assert!(label(admitted), "{admitted}");
        }
        for refused in ["", "-a", "a-", "A", "a_b", "a.b", &"a".repeat(64)] {
            assert!(!label(refused), "{refused}");
        }
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(longest.len(), 253);
        assert!(subdomain(&longest) && subdomain("node1.lab"));
        assert!(!subdomain(&format!("{longest}e")) && !subdomain("a..b") && !subdomain(""));
        // The types every path is built of are made of what the rules take
        // alone: a name with a `/` or `..`, which would reach another
        // resource, is none.
        assert_eq!(
            Name::read("db-0.shop")
                .map(|name| name.to_string())
                .as_deref(),
            Some("db-0.shop")
        );
        assert_eq!(
            Namespace::read("shop")
                .map(|name| name.to_string())
                .as_deref(),
            Some("shop")
        );
        for refused in ["db-0/status", "..", "a/../b", ""] {
            assert_eq!(Name::read(refused), None, "{refused}");
            assert_eq!(Namespace::read(refused), None, "{refused}");
        }
        assert_eq!(Namespace::read("a.b"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-KUBERNETES-3. Technique: property. Oracle: invariant.
        #[test]
        fn any_input_is_read_or_refused_and_what_is_read_reads_again_the_same(
            input in any::<Vec<u8>>(),
        ) {
            if let Ok(objects) = read(&input) {
                for object in objects {
                    prop_assert!(subdomain(object.name().as_str()));
                    let again = read(&object.written(|_| {})).expect("read again");
                    prop_assert_eq!(&again[0], &object);
                }
            }
        }

        /// Verifies: REQ-KUBERNETES-4. Technique: property. Oracle: relation.
        #[test]
        fn any_object_written_back_reads_as_it_was(
            name in "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?",
            version in "[0-9]{1,12}",
            annotation in ".{0,40}",
        ) {
            let text = atomos_json::json!({
                "kind": "Lease",
                "metadata": {
                    "name": name, "resourceVersion": version,
                    "annotations": {"kubernetes.io/description": annotation},
                },
            })
            .to_string();
            let objects = read(text.as_bytes()).expect("read");
            let again = read(&objects[0].written(|_| {})).expect("read again");
            prop_assert_eq!(again, objects);
        }
    }
}
