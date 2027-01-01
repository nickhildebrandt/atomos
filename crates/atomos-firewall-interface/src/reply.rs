// SPDX-License-Identifier: Apache-2.0

//! A reply of `de.ts13.atomos.Firewall`: the change held, which says
//! nothing more ([`held`]), or one of the interface's three refusals
//! ([`Refusal`], read by [`refusal`]) -- written by the owner and read by
//! its callers, by this one definition.

use atomos_json::{Map, Value};
use atomos_varlink::message::Reply;

use crate::{INTERFACE, NO_SUCH_SET, NOT_APPLIED, VALUE_REFUSED};

/// Why a change was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The build declared no set of that name.
    NoSuchSet(String),
    /// An element -- its place through `add` and then `remove` -- says no
    /// value of the set's key: the text at `value` is none, or, where
    /// `value` is none, its timeout is refused.
    ValueRefused {
        /// The element's place.
        element: usize,
        /// The place of the text that is no value, if one is.
        value: Option<usize>,
    },
    /// The kernel did not take the change, or did not hold it when read
    /// back: its errno, where it said one.
    NotApplied(Option<i32>),
}

impl Refusal {
    /// The error's name.
    #[must_use]
    pub fn error(&self) -> &'static str {
        match self {
            Self::NoSuchSet(_) => NO_SUCH_SET,
            Self::ValueRefused { .. } => VALUE_REFUSED,
            Self::NotApplied(_) => NOT_APPLIED,
        }
    }

    /// The reply that says it.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let mut parameters = Map::new();
        match self {
            Self::NoSuchSet(set) => {
                parameters.insert("set".to_owned(), Value::from(set.as_str()));
            }
            Self::ValueRefused { element, value } => {
                parameters.insert("element".to_owned(), Value::from(*element));
                if let Some(value) = value {
                    parameters.insert("value".to_owned(), Value::from(*value));
                }
            }
            Self::NotApplied(errno) => {
                if let Some(errno) = errno {
                    parameters.insert("errno".to_owned(), Value::from(*errno));
                }
            }
        }
        Reply::failed(self.error(), parameters)
    }
}

/// The reply that says the change is held.
#[must_use]
pub fn held() -> Reply {
    Reply::new(Map::new())
}

atomos_error::error! {
    /// Error parameters that are not the error's.
    #[error("the parameters of {0} are not the interface's")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Mismatched(pub &'static str);
}

/// The refusal an error reply says: its name and its parameters -- none
/// where the name is no error of the interface's, such as one of
/// Varlink's own.
///
/// # Errors
///
/// [`Mismatched`] where the parameters are not the error's.
pub fn refusal(
    error: &str,
    parameters: &Map<String, Value>,
) -> Result<Option<Refusal>, Mismatched> {
    let name = error
        .strip_prefix(INTERFACE)
        .and_then(|rest| rest.strip_prefix('.'));
    let count = |key: &str| {
        parameters
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|number| usize::try_from(number).ok())
    };
    let keys = |allowed: &[&str]| parameters.keys().all(|key| allowed.contains(&key.as_str()));
    Ok(Some(match name {
        Some("NoSuchSet") => Refusal::NoSuchSet(
            parameters
                .get("set")
                .and_then(Value::as_str)
                .filter(|_| keys(&["set"]))
                .ok_or(Mismatched(NO_SUCH_SET))?
                .to_owned(),
        ),
        Some("ValueRefused") => {
            let element = count("element")
                .filter(|_| keys(&["element", "value"]))
                .ok_or(Mismatched(VALUE_REFUSED))?;
            let value = match parameters.get("value") {
                None | Some(Value::Null) => None,
                Some(_) => Some(count("value").ok_or(Mismatched(VALUE_REFUSED))?),
            };
            Refusal::ValueRefused { element, value }
        }
        Some("NotApplied") => {
            if !keys(&["errno"]) {
                return Err(Mismatched(NOT_APPLIED));
            }
            Refusal::NotApplied(match parameters.get("errno") {
                None | Some(Value::Null) => None,
                Some(errno) => Some(
                    errno
                        .as_i64()
                        .and_then(|errno| i32::try_from(errno).ok())
                        .ok_or(Mismatched(NOT_APPLIED))?,
                ),
            })
        }
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};

    use super::{Mismatched, Refusal, held, refusal};

    fn object(value: Value) -> Map<String, Value> {
        let Value::Object(object) = value else {
            panic!("an object");
        };
        object
    }

    /// Verifies: REQ-FIREWALL-228. Technique: partition, each error.
    /// Oracle: specification, the interface's description.
    /// Each refusal written reads back as itself; a change held says
    /// nothing; an error of Varlink's own is none of the interface's.
    #[test]
    fn each_refusal_written_reads_back_as_itself() {
        for written in [
            Refusal::NoSuchSet("attested".to_owned()),
            Refusal::ValueRefused {
                element: 3,
                value: Some(1),
            },
            Refusal::ValueRefused {
                element: 0,
                value: None,
            },
            Refusal::NotApplied(Some(1)),
            Refusal::NotApplied(None),
        ] {
            let reply = written.reply();
            let error = reply.error.clone().expect("an error");
            assert_eq!(error, written.error());
            assert_eq!(refusal(&error, &reply.parameters), Ok(Some(written)));
        }
        assert!(held().parameters.is_empty() && held().error.is_none());
        assert_eq!(
            refusal("org.varlink.service.PermissionDenied", &Map::new()),
            Ok(None)
        );
    }

    /// Verifies: REQ-FIREWALL-228. Technique: partition. Oracle:
    /// specification, the interface's description.
    /// Parameters that are not the error's are said as such.
    #[test]
    fn an_error_s_parameters_not_its_own_are_said() {
        for (name, parameters) in [
            ("de.ts13.atomos.Firewall.NoSuchSet", json!({})),
            (
                "de.ts13.atomos.Firewall.NoSuchSet",
                json!({"set": "s", "x": 1}),
            ),
            (
                "de.ts13.atomos.Firewall.ValueRefused",
                json!({"element": -1}),
            ),
            (
                "de.ts13.atomos.Firewall.ValueRefused",
                json!({"element": 1, "value": "a"}),
            ),
            ("de.ts13.atomos.Firewall.NotApplied", json!({"errno": "x"})),
            ("de.ts13.atomos.Firewall.NotApplied", json!({"cause": 1})),
        ] {
            assert!(
                matches!(
                    refusal(name, &object(parameters.clone())),
                    Err(Mismatched(_))
                ),
                "{name} {parameters}"
            );
        }
    }
}
