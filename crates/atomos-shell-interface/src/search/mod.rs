// SPDX-License-Identifier: GPL-3.0-or-later

//! The search's interface as a provider serves it and the shell asks it:
//! `org.gnome.Shell.SearchProvider2`, GNOME's, its semantics kept
//! (decision 0262 point 3), written once for every app that provides
//! results -- its description, its five calls read to their arguments and
//! made as messages, and its answers written in the one shape the shell
//! reads ([`crate::items::metas`]), so that no provider writes a
//! description's dictionary of its own.
//!
//! A provider answers each call with an [`Answer`] of the call's kind, in
//! its own time: [`Provider`] serves the interface by `atomos-dbus`
//! (decision 0393), handing each call read, and what its answer owes
//! ([`Owed`]), to the provider; the provider makes the answer's message
//! of its answer once it has it, and its connection's driver sends it.

use atomos_dbus::description::{self, Argument, Interface, Method, Object, Property};
use atomos_dbus::message::{self, Flags, Message};
use atomos_dbus::served::{Failure, Implementation, Outcome};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::INVALID_ARGS;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_shell_model::provided::{Meta, RESULT_ID_BYTES, RESULTS, SEARCH};

/// The interface's name, GNOME Shell's.
pub const NAME: ReverseDomainName = ReverseDomainName::standard(Standard::Gnome, SEARCH);

/// The query's terms.
const TERMS: Argument = Argument::new("terms", "as");

/// The time of the person's action.
const TIMESTAMP: Argument = Argument::new("timestamp", "u");

/// The results' identifiers.
const RESULT_SET: &[Argument] = &[Argument::new("results", "as")];

/// The interface, described: GNOME Shell's
/// `data/dbus-interfaces/org.gnome.Shell.SearchProvider2.xml`.
pub const DESCRIPTION: Interface = Interface::new(
    NAME,
    &[
        Method::new("GetInitialResultSet", &[TERMS], RESULT_SET),
        Method::new(
            "GetSubsearchResultSet",
            &[Argument::new("previous_results", "as"), TERMS],
            RESULT_SET,
        ),
        Method::new(
            "GetResultMetas",
            &[Argument::new("identifiers", "as")],
            &[Argument::new("metas", "aa{sv}")],
        ),
        Method::new(
            "ActivateResult",
            &[Argument::new("identifier", "s"), TERMS, TIMESTAMP],
            &[],
        ),
        Method::new("LaunchSearch", &[TERMS, TIMESTAMP], &[]),
    ],
    &[],
    &[],
);

/// The object a provider serves the interface by.
///
/// # Errors
///
/// `atomos-dbus`'s, were the description to break the grammars, which a
/// test holds it to.
pub fn object() -> Result<Object, description::Error> {
    Object::new(&[&DESCRIPTION])
}

/// `GetInitialResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initial {
    /// The query's terms.
    pub terms: Vec<String>,
}

/// `GetSubsearchResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subsearch {
    /// The results of the wider query.
    pub previous: Vec<String>,
    /// The narrower query's terms.
    pub terms: Vec<String>,
}

/// `GetResultMetas`' arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metas {
    /// The results to describe.
    pub identifiers: Vec<String>,
}

/// `ActivateResult`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activate {
    /// The result.
    pub identifier: String,
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// `LaunchSearch`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// A call of the interface, read to its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `GetInitialResultSet`.
    Initial(Initial),
    /// `GetSubsearchResultSet`.
    Subsearch(Subsearch),
    /// `GetResultMetas`.
    Metas(Metas),
    /// `ActivateResult`.
    Activate(Activate),
    /// `LaunchSearch`.
    Launch(Launch),
}

/// A call whose method the interface has not, or whose arguments are of
/// other types than it takes: what `atomos-dbus` refuses before a call
/// reaches the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{method} is no method of {SEARCH}, or takes other arguments")]
pub struct Mistyped {
    /// The method's name.
    pub method: &'static str,
}

/// The texts of an `as`.
fn texts(value: &Value) -> Option<Vec<String>> {
    value
        .array()?
        .items()
        .iter()
        .map(|text| text.string().map(str::to_owned))
        .collect()
}

/// The `as` of `texts`.
fn listed(texts: &[String]) -> Value {
    Value::from(Array::of_strings(texts.to_vec()))
}

impl Call {
    /// The call of `method` -- the method of [`DESCRIPTION`] a call named,
    /// as `atomos-dbus` hands it to the provider -- with the arguments
    /// `body`.
    ///
    /// # Errors
    ///
    /// [`Mistyped`] where `method` is none of the interface's, or `body` is
    /// of other types than it takes.
    pub fn read(method: &Method, body: &[Value]) -> Result<Self, Mistyped> {
        let mistyped = Mistyped {
            method: method.name(),
        };
        let read = match (method.name(), body) {
            ("GetInitialResultSet", [terms]) => {
                texts(terms).map(|terms| Self::Initial(Initial { terms }))
            }
            ("GetSubsearchResultSet", [previous, terms]) => texts(previous)
                .zip(texts(terms))
                .map(|(previous, terms)| Self::Subsearch(Subsearch { previous, terms })),
            ("GetResultMetas", [identifiers]) => {
                texts(identifiers).map(|identifiers| Self::Metas(Metas { identifiers }))
            }
            ("ActivateResult", [identifier, terms, timestamp]) => {
                match (identifier.string(), texts(terms), timestamp.uint32()) {
                    (Some(identifier), Some(terms), Some(timestamp)) => {
                        Some(Self::Activate(Activate {
                            identifier: identifier.to_owned(),
                            terms,
                            timestamp,
                        }))
                    }
                    _ => None,
                }
            }
            ("LaunchSearch", [terms, timestamp]) => texts(terms)
                .zip(timestamp.uint32())
                .map(|(terms, timestamp)| Self::Launch(Launch { terms, timestamp })),
            _ => None,
        };
        read.ok_or(mistyped)
    }

    /// The method's name.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::Initial(_) => "GetInitialResultSet",
            Self::Subsearch(_) => "GetSubsearchResultSet",
            Self::Metas(_) => "GetResultMetas",
            Self::Activate(_) => "ActivateResult",
            Self::Launch(_) => "LaunchSearch",
        }
    }

    /// The call's arguments, of the method's types.
    #[must_use]
    pub fn arguments(&self) -> Vec<Value> {
        match self {
            Self::Initial(Initial { terms }) => vec![listed(terms)],
            Self::Subsearch(Subsearch { previous, terms }) => {
                vec![listed(previous), listed(terms)]
            }
            Self::Metas(Metas { identifiers }) => vec![listed(identifiers)],
            Self::Activate(Activate {
                identifier,
                terms,
                timestamp,
            }) => vec![
                identifier.as_str().into(),
                listed(terms),
                (*timestamp).into(),
            ],
            Self::Launch(Launch { terms, timestamp }) => {
                vec![listed(terms), (*timestamp).into()]
            }
        }
    }

    /// The message that asks the provider named `destination`, serving at
    /// `path`, for the call.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where `destination` is no bus name or `path` no
    /// object path.
    pub fn message(&self, destination: &str, path: &str) -> Result<Message, message::Error> {
        Message::method_call(path, self.method())?
            .with_interface(NAME)?
            .with_destination(destination)?
            .with_body(self.arguments())
    }
}

/// A provider's answer to a call, of the call's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `GetInitialResultSet` and `GetSubsearchResultSet`: the results'
    /// identifiers, the best first.
    Results(Vec<String>),
    /// `GetResultMetas`: a description for each identifier asked, in its
    /// order.
    Metas(Vec<Meta>),
    /// `ActivateResult` and `LaunchSearch`, which answer nothing.
    Done,
}

impl Answer {
    /// The answer's out arguments, as the interface types them: `as`,
    /// `aa{sv}`, or none.
    #[must_use]
    pub fn values(&self) -> Vec<Value> {
        match self {
            Self::Results(results) => vec![listed(results)],
            Self::Metas(metas) => vec![described(metas)],
            Self::Done => Vec::new(),
        }
    }

    /// The results an answer to `GetInitialResultSet` or
    /// `GetSubsearchResultSet` says in `body`, its one `as`, read to the
    /// shell's bound as they are read: the first [`RESULTS`] identifiers
    /// that are neither empty nor longer than [`RESULT_ID_BYTES`], none
    /// past them read (decision 0262 point 7); none where it is of another
    /// type.
    #[must_use]
    pub fn results(body: &[Value]) -> Option<Vec<String>> {
        match body {
            [results] if results.type_of() == Type::Array(Box::new(Type::String)) => {
                results.array().map(|identifiers| {
                    identifiers
                        .items()
                        .iter()
                        .filter_map(Value::string)
                        .filter(|id| !id.is_empty() && id.len() <= RESULT_ID_BYTES)
                        .take(RESULTS)
                        .map(str::to_owned)
                        .collect()
                })
            }
            _ => None,
        }
    }
}

/// The `aa{sv}` of `metas`, each with the keys the shell reads
/// ([`Meta::read`]): `id`, `name`, and `description` and `gicon` where
/// there are some.
#[must_use]
pub fn described(metas: &[Meta]) -> Value {
    Value::from(Array::of_variant_dictionaries(metas.iter().map(|meta| {
        let mut entries = vec![
            ("id".to_owned(), Value::from(meta.id.as_str())),
            ("name".to_owned(), Value::from(meta.name.as_str())),
        ];
        entries.extend(
            meta.description
                .as_deref()
                .map(|description| ("description".to_owned(), Value::from(description))),
        );
        entries.extend(
            meta.icon
                .as_deref()
                .map(|icon| ("gicon".to_owned(), Value::from(icon))),
        );
        entries
    })))
}

/// What a call's answer owes: the call it answers, kept as it came, and
/// whether its caller expects an answer at all.
#[derive(Debug)]
pub struct Owed {
    call: Message,
}

impl Owed {
    /// What `call`, a call read off the wire, is owed.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where `call` is no call that was sent -- it has no
    /// serial -- or does not write again.
    pub fn of(call: &Message) -> Result<Self, message::Error> {
        let serial = call.serial().ok_or(message::Error::NotACall)?;
        Ok(Self {
            call: Message::read(&call.encode(serial)?)?,
        })
    }

    /// The message that answers the call with `answer`: its return, or its
    /// failure; none where its caller expects none.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where the answer could not be made.
    pub fn answered(
        self,
        answer: Result<Answer, Failure>,
    ) -> Result<Option<Message>, message::Error> {
        if self.call.flags().contains(Flags::NO_REPLY_EXPECTED) {
            return Ok(None);
        }
        match answer {
            Ok(answer) => Message::method_return(&self.call)?.with_body(answer.values()),
            Err(failure) => Message::error(&self.call, failure.name(), failure.text()),
        }
        .map(Some)
    }
}

/// What serves the interface for a provider: each call read and handed,
/// with what its answer owes, to the provider's `answering`, which answers
/// in its own time ([`Owed::answered`]).
pub struct Provider<F> {
    answering: F,
}

impl<F> std::fmt::Debug for Provider<F> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Provider").finish_non_exhaustive()
    }
}

impl<F: FnMut(Call, Owed)> Provider<F> {
    /// The provider that hands each call to `answering`.
    pub const fn new(answering: F) -> Self {
        Self { answering }
    }
}

impl<F: FnMut(Call, Owed)> Implementation for Provider<F> {
    fn call(&mut self, _: &'static Interface, method: &'static Method, call: &Message) -> Outcome {
        let read = Call::read(method, call.body().unwrap_or_default())
            .map_err(|mistyped| Failure::new(INVALID_ARGS, atomos_error::said(&mistyped)));
        match (read, Owed::of(call)) {
            (Ok(read), Ok(owed)) => {
                (self.answering)(read, owed);
                Outcome::Later
            }
            (Err(failure), _) => Outcome::Failed(failure),
            (_, Err(unkept)) => Outcome::Failed(Failure::new(
                atomos_dbus::specified::FAILED,
                format!(
                    "the call could not be kept to answer: {}",
                    atomos_error::said(&unkept)
                ),
            )),
        }
    }

    /// The interface has no property: never asked.
    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        Value::from(false)
    }
}

#[cfg(test)]
mod tests;
