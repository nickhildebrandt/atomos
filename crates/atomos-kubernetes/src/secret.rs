// SPDX-License-Identifier: Apache-2.0

//! A Secret (`v1`), as a program of atomos's writes one and reads what the
//! API answers of it: written whole by server-side apply ([`Applied`],
//! [`crate::Client::apply_secret`]), read without its values ([`read`],
//! [`Secret`]).
//!
//! **What is written** is one form for every writer, byte for byte the same
//! for the same Secret ([`Applied::body`]): its name and namespace, its
//! labels and annotations, the type `Opaque`, and its data -- each value in
//! base64 under a key the API admits ([`Key`]), at most [`MOST_DATA`] bytes
//! of values in all, the API's own bound. So two writers that hold the same
//! Secret apply the same bytes, and neither needs to read what the other
//! wrote. The body is made in one buffer of its exact length, which a
//! [`Bytes`] holds and wipes: no copy of a value is left behind it.
//!
//! **What is read** of an answer is what a writer checks its write by --
//! the name, the namespace, the labels, the annotations and which keys its
//! data holds -- and never a value: the values are passed over unread
//! ([`serde::de::IgnoredAny`]), so that no value is copied out of the
//! answer, which its caller wipes -- nor the annotation in which `kubectl`'s
//! client-side apply keeps a copy of the whole object it applied, values
//! and all ([`LAST_APPLIED`]). A refusal of what is read says where it
//! stops being what it is to be and never a value it holds ([`NotJson`]);
//! a name, a kind or a key it refuses, it names ([`Error`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_json::Value;
use atomos_secret::{Bytes, Zeroize as _};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::NotJson;
use crate::object::{Name, Namespace};

/// The most bytes of values a Secret's data holds, all keys together: the
/// API's bound (`MaxSecretSize`, 1 MiB), which it refuses a Secret past.
pub const MOST_DATA: usize = 1 << 20;

/// The most bytes a key of a Secret's data has (`IsConfigMapKey`, a DNS
/// subdomain's length).
pub const MOST_KEY: usize = 253;

/// The path of the Secret `name` in `namespace`.
#[must_use]
pub fn path(namespace: &Namespace, name: &Name) -> String {
    format!("/api/v1/namespaces/{namespace}/secrets/{name}")
}

/// A key of a Secret's data, as the API admits one (`IsConfigMapKey`): 1 to
/// [`MOST_KEY`] bytes of ASCII letters, digits, `-`, `_` and `.`, neither
/// `.` nor beginning with `..` -- the name of a file where the Secret is
/// mounted, which so never leaves its directory. Its alphabet needs no
/// escape in JSON.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(String);

impl Key {
    /// `text` as a key: none where the API admits no such key.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let admitted = (1..=MOST_KEY).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            && text != "."
            && !text.starts_with("..");
        admitted.then(|| Self(text.to_owned()))
    }

    /// As the API writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

atomos_error::error! {
    /// Why a Secret is not written: its values are more than the API admits.
    #[error("the Secret's values are {length} bytes, more than the API's {MOST_DATA}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TooLarge {
        /// How many bytes its values are, all together.
        pub length: usize,
    }
}

/// A Secret as its writer wants it: what a server-side apply of it writes.
#[derive(Debug)]
pub struct Applied {
    namespace: Namespace,
    name: Name,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    data: BTreeMap<Key, Bytes>,
}

impl Applied {
    /// The Secret `name` in `namespace`, with `labels`, `annotations` and
    /// `data`.
    ///
    /// # Errors
    ///
    /// [`TooLarge`] where `data`'s values are more than [`MOST_DATA`]
    /// bytes together.
    pub fn new(
        namespace: Namespace,
        name: Name,
        labels: BTreeMap<String, String>,
        annotations: BTreeMap<String, String>,
        data: BTreeMap<Key, Bytes>,
    ) -> Result<Self, TooLarge> {
        let length = data.values().map(|value| value.expose_secret().len()).sum();
        if length > MOST_DATA {
            return Err(TooLarge { length });
        }
        Ok(Self {
            namespace,
            name,
            labels,
            annotations,
            data,
        })
    }

    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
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

    /// The keys of its data, in their order.
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.data.keys()
    }

    /// The body of its apply, in JSON: `apiVersion`, `kind`, `metadata`
    /// (`name`, `namespace`, `labels`, `annotations`), `type` and `data`,
    /// each map in its keys' order -- the same bytes for the same Secret,
    /// whoever writes it. Made in one buffer of its exact length, so that
    /// no value is copied anywhere a [`Bytes`] does not wipe.
    #[must_use]
    pub fn body(&self) -> Bytes {
        let head = format!(
            "{{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{{\"name\":{},\
             \"namespace\":{},\"labels\":{},\"annotations\":{}}},\"type\":\"Opaque\",\"data\":{{",
            Value::from(self.name.as_str()),
            Value::from(self.namespace.as_str()),
            strings(&self.labels),
            strings(&self.annotations),
        );
        // `"<key>":"<base64>"` for each, a comma between, and `}}` to end:
        // a key's alphabet and base64's need no escape.
        let entries: usize = self
            .data
            .iter()
            .map(|(key, value)| key.0.len() + encoded(value.expose_secret().len()) + 5)
            .sum();
        let length = head.len() + entries + self.data.len().saturating_sub(1) + 2;
        let mut body = Vec::with_capacity(length);
        body.extend_from_slice(head.as_bytes());
        for (at, (key, value)) in self.data.iter().enumerate() {
            if at > 0 {
                body.push(b',');
            }
            body.push(b'"');
            body.extend_from_slice(key.0.as_bytes());
            body.extend_from_slice(b"\":\"");
            let mut value = atomos_cryptography::base64::encode(value.expose_secret());
            body.extend_from_slice(value.as_bytes());
            value.zeroize();
            body.push(b'"');
        }
        body.extend_from_slice(b"}}");
        debug_assert_eq!(body.len(), length, "the body's length counted ahead");
        Bytes::from(body)
    }
}

/// How many bytes standard base64 with its padding writes `length` bytes
/// in (RFC 4648 section 4).
const fn encoded(length: usize) -> usize {
    length.div_ceil(3) * 4
}

/// A map of strings as a JSON object, written by the workspace's one JSON
/// writer as a [`Value`] is shown: a string's escapes are its, and no
/// serialisation is asked that could fail.
fn strings(map: &BTreeMap<String, String>) -> Value {
    Value::Object(
        map.iter()
            .map(|(key, value)| (key.clone(), Value::from(value.as_str())))
            .collect(),
    )
}

atomos_error::error! {
    /// Why an answer is no Secret this client reads.
    #[derive(Debug)]
    pub enum Error {
        /// It is no JSON, or JSON of no form a Secret has -- a member missing,
        /// or of another type: where, and never what it holds.
        #[error(transparent)]
        NotJson(#[from] NotJson),
        /// It is an object of another kind.
        #[error("the answer is a {kind}, no Secret")]
        OtherKind {
            /// The kind it says it is.
            kind: String,
        },
        /// Its name or namespace is none the API admits.
        #[error("the Secret's {member} {name:?} is no name the API admits")]
        Unnamed {
            /// Which.
            member: &'static str,
            /// What it says.
            name: String,
        },
        /// A key of its data is none the API admits.
        #[error("the Secret's key {key:?} is none the API admits")]
        Unkeyed {
            /// The key.
            key: String,
        },
    }
}

/// A Secret as the API answered it, without its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    namespace: Namespace,
    name: Name,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    keys: BTreeSet<Key>,
}

impl Secret {
    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Its labels.
    #[must_use]
    pub fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    /// Its annotations, every one but [`LAST_APPLIED`], which was passed
    /// over unread.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<String, String> {
        &self.annotations
    }

    /// The keys its data holds.
    #[must_use]
    pub fn keys(&self) -> &BTreeSet<Key> {
        &self.keys
    }
}

/// A Secret as the API writes it, the members this reader takes: of its
/// data the keys alone.
#[derive(Deserialize)]
struct Written {
    kind: String,
    metadata: Metadata,
    #[serde(default)]
    data: Option<Keys>,
}

/// The keys of a Secret's `data`, its values passed over unread.
#[derive(Default)]
struct Keys(Vec<String>);

impl<'de> Deserialize<'de> for Keys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What reads the map's keys and passes its values over.
        struct Taken;

        impl<'de> Visitor<'de> for Taken {
            type Value = Keys;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of a Secret's data")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Keys, A::Error> {
                let mut keys = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    keys.push(key);
                }
                Ok(Keys(keys))
            }
        }

        deserializer.deserialize_map(Taken)
    }
}

/// The annotation in which `kubectl`'s client-side apply keeps the whole
/// object it last applied, as JSON: of a Secret, its `data` and any
/// `stringData` in plain text. Never read: its value is passed over as the
/// values are.
pub const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

/// A Secret's annotations, but [`LAST_APPLIED`], whose value is passed
/// over unread.
struct Annotations(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for Annotations {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What reads the annotations and passes [`LAST_APPLIED`]'s value
        /// over.
        struct Taken;

        impl<'de> Visitor<'de> for Taken {
            type Value = Annotations;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of a Secret's annotations")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Annotations, A::Error> {
                let mut annotations = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == LAST_APPLIED {
                        map.next_value::<IgnoredAny>()?;
                    } else {
                        let value = map.next_value::<String>()?;
                        annotations.insert(key, value);
                    }
                }
                Ok(Annotations(annotations))
            }
        }

        deserializer.deserialize_map(Taken)
    }
}

/// A Secret's `metadata`, the members this reader takes.
#[derive(Deserialize)]
struct Metadata {
    name: String,
    namespace: String,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    annotations: Option<Annotations>,
}

/// The Secret `input`, an answer of the API server's, is -- without its
/// values.
///
/// # Errors
///
/// [`Error`] where `input` is no JSON, of no form a Secret has, of another
/// kind, or names a Secret, a namespace or a key the API admits none of.
pub fn read(input: &[u8]) -> Result<Secret, Error> {
    let written: Written = atomos_json::from_slice(input).map_err(|error| NotJson::of(&error))?;
    if written.kind != "Secret" {
        return Err(Error::OtherKind { kind: written.kind });
    }
    let Metadata {
        name,
        namespace,
        labels,
        annotations,
    } = written.metadata;
    let name = Name::read(&name).ok_or(Error::Unnamed {
        member: "name",
        name,
    })?;
    let namespace = Namespace::read(&namespace).ok_or(Error::Unnamed {
        member: "namespace",
        name: namespace,
    })?;
    let keys = written
        .data
        .unwrap_or_default()
        .0
        .into_iter()
        .map(|key| Key::read(&key).ok_or(Error::Unkeyed { key }))
        .collect::<Result<_, _>>()?;
    Ok(Secret {
        namespace,
        name,
        labels: labels.unwrap_or_default(),
        annotations: annotations.map_or_default(|kept| kept.0),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use atomos_json::Value;
    use proptest::prelude::{Just, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::{collection, string};

    use super::{Applied, Key, MOST_DATA, MOST_KEY, Secret, TooLarge, encoded, path, read};
    use crate::object::{Name, Namespace};

    fn namespace(text: &str) -> Namespace {
        Namespace::read(text).expect("a namespace")
    }

    fn name(text: &str) -> Name {
        Name::read(text).expect("a name")
    }

    fn key(text: &str) -> Key {
        Key::read(text).expect("a key")
    }

    fn strings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// Everything `refused` and every cause under it say, by `Display` and
    /// by `Debug`.
    fn told(refused: &(dyn std::error::Error + 'static)) -> String {
        let mut said = String::new();
        let mut cause = Some(refused);
        while let Some(level) = cause {
            let _ = write!(said, " {level} {level:?}");
            cause = level.source();
        }
        said
    }

    /// Whether every key a Secret names is one the API admits.
    fn admitted(secret: &Secret) -> bool {
        secret
            .keys()
            .iter()
            .all(|key| Key::read(key.as_str()).is_some())
    }

    fn applied(data: &[(&str, &[u8])]) -> Applied {
        Applied::new(
            namespace("shop"),
            name("shop-secrets"),
            strings(&[("app.kubernetes.io/managed-by", "atomos")]),
            strings(&[("atomos.ts13.de/generation", "3")]),
            data.iter()
                .map(|(text, value)| (key(text), atomos_secret::bytes(value)))
                .collect(),
        )
        .expect("within the API's bound")
    }

    /// Verifies: REQ-KUBERNETES-3. Technique: partition. Oracle:
    /// specification (the API's path of a namespaced object of the core
    /// group, `/api/v1/namespaces/<namespace>/<resource>/<name>`).
    #[test]
    fn a_secret_s_path_is_built_of_its_namespace_and_name() {
        assert_eq!(
            path(&namespace("shop"), &name("shop-secrets")),
            "/api/v1/namespaces/shop/secrets/shop-secrets"
        );
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: boundary -- no byte, one,
    /// [`MOST_KEY`] and one more; `.`, `..` and a key beginning with them;
    /// each byte outside the alphabet. Oracle: specification (Kubernetes'
    /// `IsConfigMapKey`).
    #[test]
    fn a_key_is_held_to_the_api_s_alphabet_and_length() {
        for admitted in ["a", "A-z_0.9", ".a", "a..b", "a.", &"k".repeat(MOST_KEY)] {
            assert_eq!(
                Key::read(admitted).map(|key| key.to_string()).as_deref(),
                Some(admitted)
            );
        }
        for refused in [
            "",
            ".",
            "..",
            "..a",
            &"k".repeat(MOST_KEY + 1),
            "a/b",
            "a b",
            "a\"b",
            "a\\b",
            "\u{e4}",
        ] {
            assert!(Key::read(refused).is_none(), "{refused:?}");
        }
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: partition. Oracle:
    /// specification (Kubernetes' API conventions for server-side apply:
    /// the object as its writer wants it, with `apiVersion`, `kind` and
    /// `metadata.name`; a Secret's `data` in base64, RFC 4648 section 4).
    #[test]
    fn an_applied_secret_is_written_in_the_one_form_of_an_apply() {
        let applied = applied(&[("token", b"hunter2"), ("api-key", b"\0\xff")]);
        assert_eq!(applied.namespace(), &namespace("shop"));
        assert_eq!(applied.name(), &name("shop-secrets"));
        assert_eq!(
            applied.labels(),
            &strings(&[("app.kubernetes.io/managed-by", "atomos")])
        );
        assert_eq!(
            applied.annotations(),
            &strings(&[("atomos.ts13.de/generation", "3")])
        );
        assert_eq!(
            applied.keys().map(Key::as_str).collect::<Vec<_>>(),
            ["api-key", "token"]
        );
        let body = applied.body();
        assert_eq!(
            std::str::from_utf8(body.expose_secret()).expect("text"),
            concat!(
                r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"shop-secrets","#,
                r#""namespace":"shop","labels":{"app.kubernetes.io/managed-by":"atomos"},"#,
                r#""annotations":{"atomos.ts13.de/generation":"3"}},"type":"Opaque","#,
                r#""data":{"api-key":"AP8=","token":"aHVudGVyMg=="}}"#
            )
        );
        let empty = Applied::new(
            namespace("shop"),
            name("empty"),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
        .expect("within the API's bound")
        .body();
        assert!(
            empty
                .expose_secret()
                .ends_with(br#""labels":{},"annotations":{}},"type":"Opaque","data":{}}"#),
            "{:?}",
            String::from_utf8_lossy(empty.expose_secret())
        );
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: boundary -- values of
    /// [`MOST_DATA`] bytes together, and one byte more, in one key and
    /// across two. Oracle: specification (the API's `MaxSecretSize`).
    #[test]
    fn a_secret_s_values_are_held_to_the_api_s_bound() {
        let made = |lengths: &[usize]| {
            Applied::new(
                namespace("shop"),
                name("big"),
                BTreeMap::new(),
                BTreeMap::new(),
                lengths
                    .iter()
                    .enumerate()
                    .map(|(at, length)| {
                        (
                            key(&format!("k{at}")),
                            atomos_secret::bytes(&vec![7; *length]),
                        )
                    })
                    .collect(),
            )
        };
        assert!(made(&[MOST_DATA]).is_ok());
        assert!(made(&[MOST_DATA - 1, 1]).is_ok());
        assert_eq!(
            made(&[MOST_DATA + 1]).expect_err("refused"),
            TooLarge {
                length: MOST_DATA + 1
            }
        );
        assert_eq!(
            made(&[MOST_DATA, 1]).expect_err("refused").to_string(),
            "the Secret's values are 1048577 bytes, more than the API's 1048576"
        );
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: boundary -- 0 to 4 bytes,
    /// each remainder of three. Oracle: specification (RFC 4648 section 4:
    /// four characters for each three bytes begun).
    #[test]
    fn base64_s_length_is_four_for_each_three_bytes_begun() {
        assert_eq!((0..=4).map(encoded).collect::<Vec<_>>(), [0, 4, 4, 4, 8]);
    }

    const ANSWERED: &str = r#"{"kind":"Secret","apiVersion":"v1","metadata":{"name":"shop-secrets","namespace":"shop","uid":"9c4f0f5e-8a6b-4c55-9f2d-1b2a3c4d5e6f","resourceVersion":"812","creationTimestamp":"2026-12-28T05:00:00Z","labels":{"app.kubernetes.io/managed-by":"atomos"},"annotations":{"atomos.ts13.de/generation":"3"},"managedFields":[{"manager":"atomos","operation":"Apply","apiVersion":"v1","time":"2026-12-28T05:00:00Z","fieldsType":"FieldsV1","fieldsV1":{"f:data":{"f:token":{}},"f:type":{}}}]},"data":{"api-key":"AP8=","token":"aHVudGVyMg=="},"type":"Opaque"}"#;

    /// Verifies: REQ-KUBERNETES-8. Technique: partition -- a Secret as
    /// the API server answers an apply, one `kubectl` applied client-side,
    /// one with nothing. Oracle: specification (the API's `managedFields`;
    /// `kubectl`'s `last-applied-configuration`, the whole object it
    /// applied).
    #[test]
    fn a_secret_is_read_with_its_keys_and_without_its_values() {
        let secret = read(ANSWERED.as_bytes()).expect("a Secret");
        assert!(admitted(&secret));
        assert_eq!(secret.namespace(), &namespace("shop"));
        assert_eq!(secret.name(), &name("shop-secrets"));
        assert_eq!(
            secret.labels(),
            &strings(&[("app.kubernetes.io/managed-by", "atomos")])
        );
        assert_eq!(
            secret.annotations(),
            &strings(&[("atomos.ts13.de/generation", "3")])
        );
        assert_eq!(
            secret.keys(),
            &[key("api-key"), key("token")]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        let shown = format!("{secret:?}");
        assert!(
            !shown.contains("aHVudGVyMg==") && !shown.contains("AP8="),
            "{shown}"
        );
        // A Secret once written by kubectl's client-side apply: its copy of
        // the whole Secret, values and `stringData` in plain text, is
        // passed over; the other annotations are read.
        let applied_by_kubectl = read(
            br#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"apiVersion\":\"v1\",\"data\":{\"token\":\"aHVudGVyMg==\"},\"kind\":\"Secret\",\"stringData\":{\"password\":\"xyzzy\"}}\n","atomos.ts13.de/generation":"3"}},"data":{"token":"aHVudGVyMg=="}}"#,
        )
        .expect("a Secret");
        assert_eq!(
            applied_by_kubectl.annotations(),
            &strings(&[("atomos.ts13.de/generation", "3")])
        );
        let shown = format!("{applied_by_kubectl:?}");
        assert!(
            !shown.contains("aHVudGVyMg==") && !shown.contains("xyzzy"),
            "{shown}"
        );
        // A Secret without data, labels or annotations, as the API writes
        // one with none, or with them null.
        let bare =
            read(br#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","labels":null}}"#)
                .expect("a Secret");
        assert!(
            bare.keys().is_empty() && bare.labels().is_empty() && bare.annotations().is_empty()
        );
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: partition -- no JSON, JSON
    /// of another form, another kind, a name, a namespace and a key the API
    /// admits none of. Oracle: specification.
    #[test]
    fn what_is_no_secret_is_refused_by_its_cause() {
        let refused = |text: &str| read(text.as_bytes()).expect_err("refused").to_string();
        assert_eq!(
            refused("{\n  \"kind\": "),
            "the answer is no JSON of the form asked: it ends before it is whole, at line 2, \
             column 10"
        );
        assert_eq!(
            refused(r#"{"kind":"Secret","metadata":{"name":5,"namespace":"n"}}"#),
            "the answer is no JSON of the form asked: a value is not what the document holds \
             there, at line 1, column 37"
        );
        assert_eq!(
            refused(r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":[]}"#),
            "the answer is no JSON of the form asked: a value is not what the document holds \
             there, at line 1, column 64"
        );
        assert_eq!(
            refused(r#"{"kind":"ConfigMap","metadata":{"name":"s","namespace":"n"}}"#),
            "the answer is a ConfigMap, no Secret"
        );
        assert_eq!(
            refused(r#"{"kind":"Secret","metadata":{"name":"S","namespace":"n"}}"#),
            "the Secret's name \"S\" is no name the API admits"
        );
        assert_eq!(
            refused(r#"{"kind":"Secret","metadata":{"name":"s","namespace":"a.b"}}"#),
            "the Secret's namespace \"a.b\" is no name the API admits"
        );
        assert_eq!(
            refused(
                r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"../x":""}}"#
            ),
            "the Secret's key \"../x\" is none the API admits"
        );
    }

    /// Verifies: REQ-KUBERNETES-8. Technique: partition -- a value that
    /// breaks the JSON, and one of another type than a value's. Oracle:
    /// invariant (C-ERROR-8: a refusal holds no byte of a secret it was
    /// handed).
    #[test]
    fn a_refused_secret_s_refusal_holds_no_byte_of_its_values() {
        for answer in [
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":hunter2-xyzzy}}"#,
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","labels":{"a":["hunter2-xyzzy"]}}}"#,
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":"hunter2-xyzzy""#,
            // A string where a map is: the JSON reader's own message
            // quotes it whole.
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":"hunter2-xyzzy"}"#,
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","labels":"hunter2-xyzzy"}}"#,
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","annotations":"hunter2-xyzzy"}}"#,
            r#"{"kind":"Secret","metadata":{"name":"s","namespace":"n","annotations":{"a":["hunter2-xyzzy"]}}}"#,
            r#"{"kind":"Status","code":"hunter2-xyzzy"}"#,
        ] {
            // As a caller of the client is handed it, its causes with it.
            let said = told(&crate::Error::Misread(
                read(answer.as_bytes()).expect_err("refused"),
            ));
            // Nor does the object reader's or the Status reader's
            // refusal of it.
            let object = crate::object::read(answer.as_bytes())
                .err()
                .map_or_default(|refused| told(&refused));
            let status = crate::status::read(answer.as_bytes())
                .err()
                .map_or_default(|refused| told(&refused));
            for said in [said, object, status] {
                assert!(
                    !said.contains("hunter2") && !said.contains("xyzzy"),
                    "{said}"
                );
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-KUBERNETES-8. Technique: property. Oracle:
        /// invariant (the body is the one form of the Secret it writes:
        /// read back as JSON, it holds each value under its key; and its
        /// length is the one counted ahead, so its buffer never grew and
        /// left a copy behind -- `body`'s own check, which a test's build
        /// makes).
        #[test]
        fn a_body_reads_back_as_the_secret_it_writes(
            data in collection::btree_map(
                string::string_regex("[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,15}").expect("a pattern"),
                collection::vec(any::<u8>(), 0..64),
                0..6,
            ),
            labels in collection::btree_map(".{0,8}", ".{0,8}", 0..4),
        ) {
            let body = Applied::new(
                namespace("shop"),
                name("shop-secrets"),
                labels.clone(),
                labels.clone(),
                data.iter()
                    .map(|(text, value)| (key(text), atomos_secret::bytes(value)))
                    .collect(),
            )
            .expect("within the API's bound")
            .body();
            let value: Value = atomos_json::from_slice(body.expose_secret()).expect("JSON");
            prop_assert_eq!(&value["kind"], "Secret");
            prop_assert_eq!(&value["metadata"]["namespace"], "shop");
            let written: BTreeMap<String, String> =
                atomos_json::from_value(value["metadata"]["labels"].clone()).expect("labels");
            prop_assert_eq!(&written, &labels);
            let Value::Object(values) = &value["data"] else {
                return Err(proptest::test_runner::TestCaseError::fail("no data"));
            };
            prop_assert_eq!(values.len(), data.len());
            for (text, bytes) in &data {
                let encoded = values[text.as_str()].as_str().expect("base64");
                prop_assert_eq!(
                    &atomos_cryptography::base64::decode(encoded).expect("base64"),
                    bytes
                );
            }
        }

        /// Verifies: REQ-KUBERNETES-8. Technique: property. Oracle:
        /// invariant: whatever an answer is, it is read or refused, and a
        /// Secret read names only keys the API admits.
        #[test]
        fn any_input_is_read_or_refused_and_never_panics(
            input in prop_oneof![any::<Vec<u8>>(), Just(ANSWERED.as_bytes().to_vec())],
        ) {
            prop_assert!(read(&input).ok().is_none_or(|secret| admitted(&secret)));
        }
    }
}
