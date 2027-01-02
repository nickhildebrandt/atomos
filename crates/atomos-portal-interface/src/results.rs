// SPDX-License-Identifier: Apache-2.0

//! The results and details a portal answers in (the XDG Desktop Portal
//! specification): an `a{sv}` -- a request's results, a session's details,
//! a namespace of settings --, each key a name the portal's interface
//! defines and its value in a variant; and why an answer of the portal's
//! could not be read, the one error of every reader of this crate.
//!
//! **Read strictly.** A dictionary is read whole or refused: a key twice,
//! which would leave which value holds to the reader, is refused
//! ([`Error::Twice`]); each value is taken out of its variant once; and a
//! typed getter refuses a value of another type than the interface gives
//! its key ([`Error::Kind`]) rather than reading it as absent, so that a
//! portal's mistake is said where it is read. What the specification
//! leaves open -- a key the reader does not know -- is kept, and read by
//! whoever knows it.

use std::collections::BTreeMap;

use atomos_dbus::message::{self, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::{Array, Value};

/// Why an answer of the portal's could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The message's body breaks the wire's rules.
    #[error("the answer's body could not be read")]
    Body(#[source] message::Error),
    /// The answer is of another signature than its interface gives it.
    #[error("the answer is of the signature {found}, not {expected}")]
    Signature {
        /// The signature its interface gives it.
        expected: &'static str,
        /// The signature it came in.
        found: String,
    },
    /// A request's response code none the specification names.
    #[error("the response code {0} is none the specification names")]
    Code(u32),
    /// An answer's number none its interface names.
    #[error("the answer {0} is none its interface names")]
    Outcome(u32),
    /// A key the dictionary holds twice.
    #[error("the answer holds {0} twice")]
    Twice(String),
    /// A value of another type than its key's.
    #[error("{key} is of the type {found}, not {expected}")]
    Kind {
        /// The key.
        key: String,
        /// The type its interface gives it.
        expected: &'static str,
        /// The type it came in.
        found: String,
    },
}

/// The refusal of `message` as of another signature than `expected`.
fn unshaped(message: &Message, expected: &'static str) -> Error {
    Error::Signature {
        expected,
        found: message.signature().to_string(),
    }
}

/// The body of `message`, where its signature is `expected`: `N` values.
///
/// # Errors
///
/// [`Error::Signature`] for another signature, and [`Error::Body`] for a
/// body that breaks the wire's rules.
pub(crate) fn shaped<'a, const N: usize>(
    message: &'a Message,
    expected: &'static str,
) -> Result<&'a [Value; N], Error> {
    if message.signature().to_string() != expected {
        return Err(unshaped(message, expected));
    }
    let body = message.body().map_err(Error::Body)?;
    <&[Value; N]>::try_from(body).map_err(|_| unshaped(message, expected))
}

/// `value`, a value of the shape `message`'s signature `expected` gives
/// it, taken out: none is the signature's refusal.
///
/// # Errors
///
/// [`Error::Signature`] where `value` is none.
pub(crate) fn typed<T>(
    value: Option<T>,
    message: &Message,
    expected: &'static str,
) -> Result<T, Error> {
    value.ok_or_else(|| unshaped(message, expected))
}

/// What a portal answered: each key with its value, out of its variant.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Results {
    entries: BTreeMap<String, Value>,
}

impl Results {
    /// The dictionary `value`, an `a{sv}`, read.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] where it is no `a{sv}`, and [`Error::Twice`]
    /// for a key it holds twice.
    pub fn read(value: &Value) -> Result<Self, Error> {
        let found = value.type_of().to_string();
        if found != "a{sv}" {
            return Err(Error::Signature {
                expected: "a{sv}",
                found,
            });
        }
        let mut entries = BTreeMap::new();
        let dictionary = value.array().map(Array::entries).into_iter().flatten();
        for (key, value) in dictionary.filter_map(|(key, value)| key.string().zip(value.variant()))
        {
            if entries.insert(key.to_owned(), value.clone()).is_some() {
                return Err(Error::Twice(key.to_owned()));
            }
        }
        Ok(Self { entries })
    }

    /// The value of `key`, where it is answered.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.get(key)
    }

    /// The keys answered, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// The text `key` holds, where it is answered.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] where it holds no text.
    pub fn string(&self, key: &str) -> Result<Option<&str>, Error> {
        self.typed(key, "s", Value::string)
    }

    /// The object path `key` holds, where it is answered.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] where it holds no object path.
    pub fn object_path(&self, key: &str) -> Result<Option<&ObjectPath>, Error> {
        self.typed(key, "o", Value::object_path)
    }

    /// The number `key` holds, where it is answered.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] where it holds no `u`.
    pub fn uint32(&self, key: &str) -> Result<Option<u32>, Error> {
        self.typed(key, "u", Value::uint32)
    }

    /// The signed number `key` holds, where it is answered.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] where it holds no `i`.
    pub fn int32(&self, key: &str) -> Result<Option<i32>, Error> {
        self.typed(key, "i", Value::int32)
    }

    /// The truth `key` holds, where it is answered.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] where it holds no `b`.
    pub fn boolean(&self, key: &str) -> Result<Option<bool>, Error> {
        self.typed(key, "b", Value::boolean)
    }

    /// The value of `key` as `read` takes it, where it is answered: one of
    /// the type `expected`.
    fn typed<'a, T>(
        &'a self,
        key: &str,
        expected: &'static str,
        read: impl Fn(&'a Value) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        self.entries
            .get(key)
            .map(|value| {
                read(value).ok_or_else(|| Error::Kind {
                    key: key.to_owned(),
                    expected,
                    found: value.type_of().to_string(),
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{Error, Results};

    /// `entries` as an `a{sv}`.
    fn dictionary(entries: Vec<(&str, Value)>) -> Value {
        Value::Array(Array::variant_dictionary(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        ))
    }

    /// Requirement: a portal's results are read by their interface's
    /// types. Technique: partition (each getter's type, a key absent, a
    /// value of another type). Oracle: specification -- `a{sv}`, each
    /// value in a variant.
    #[test]
    fn each_result_is_read_by_its_type_and_one_of_another_type_refused() {
        let path = ObjectPath::read("/a/b").expect("a path");
        let results = Results::read(&dictionary(vec![
            ("text", Value::from("x")),
            ("path", Value::ObjectPath(path.clone())),
            ("number", Value::Uint32(7)),
            ("truth", Value::Boolean(true)),
        ]))
        .expect("read");
        assert_eq!(
            results.keys().collect::<Vec<_>>(),
            ["number", "path", "text", "truth"]
        );
        assert_eq!(results.get("text"), Some(&Value::from("x")));
        assert_eq!(results.string("text"), Ok(Some("x")));
        assert_eq!(results.object_path("path"), Ok(Some(&path)));
        assert_eq!(results.uint32("number"), Ok(Some(7)));
        assert_eq!(results.boolean("truth"), Ok(Some(true)));
        assert_eq!(results.string("absent"), Ok(None));
        assert_eq!(
            results.boolean("text"),
            Err(Error::Kind {
                key: "text".to_owned(),
                expected: "b",
                found: "s".to_owned()
            })
        );
        assert_eq!(Results::default().get("text"), None);
    }

    /// Requirement: a dictionary of results is read whole or refused.
    /// Technique: partition (a key twice, values out of variants, no
    /// array, an array of another element). Oracle: specification.
    #[test]
    fn a_dictionary_with_a_key_twice_or_of_another_shape_is_refused() {
        let twice = Value::Array(
            Array::dictionary(
                Type::String,
                Type::Variant,
                vec![
                    (Value::from("k"), Value::Variant(Box::new(Value::Uint32(1)))),
                    (Value::from("k"), Value::Variant(Box::new(Value::Uint32(2)))),
                ],
            )
            .expect("a dictionary"),
        );
        assert_eq!(Results::read(&twice), Err(Error::Twice("k".to_owned())));
        let strings = Value::Array(Array::string_dictionary([("k".to_owned(), "v".to_owned())]));
        let texts = Value::Array(Array::of_strings(vec!["k".to_owned()]));
        for (value, found) in [(strings, "a{ss}"), (texts, "as"), (Value::Uint32(1), "u")] {
            assert_eq!(
                Results::read(&value),
                Err(Error::Signature {
                    expected: "a{sv}",
                    found: found.to_owned()
                })
            );
        }
    }
}
