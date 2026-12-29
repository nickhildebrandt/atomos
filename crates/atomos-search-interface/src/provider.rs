// SPDX-License-Identifier: Apache-2.0

//! GNOME Shell's `org.gnome.Shell.SearchProvider2` as the search serves it
//! (decision 0205, roadmap M22.48), its semantics kept (decision 0262), at
//! [`PATH`](crate::PATH) under the name [`NAME`](crate::NAME) -- the name
//! its hidden desktop entry's ID makes, by which the shell knows it for the
//! one provider of file names (decision 0262, point 1).
//!
//! What a call says is read strictly ([`call`]): its method by its name,
//! its arguments by their types, the terms and identifiers bounded, as
//! anything another process sends is untrusted (rulebook R18.2). What
//! the provider answers is made here ([`results`], [`metas`]).
//!
//! **Opening is Files'.** The service links no GLib, and the type of a
//! file and the app that opens it are GIO's to tell. A result activated
//! is handed to Files by the application interface every app of the
//! desktop serves (`org.freedesktop.Application.ActivateAction`, decision
//! 0238): its action [`OPEN_FILE`](crate::OPEN_FILE), which opens a folder in a window of
//! Files and any other file in its type's app; the heading's
//! `LaunchSearch` is Files' action [`SEARCH`](crate::SEARCH), a window of the home
//! searching for the terms. Neither waits for Files: the bus starts it
//! where it does not run.
//!
//! **The service's own.** Beside GNOME's interface, the object has one of
//! atomos's, [`INDEX`](crate::INDEX): its method
//! [`CATCH_UP`](crate::CATCH_UP) takes nothing and answers nothing, once
//! the index has taken in every change of the home made before the call --
//! what a caller that has just changed the home waits on before it
//! searches; its method [`FIND`](crate::FIND) is [`crate::find`]'s.

use atomos_dbus::message::{Flags, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

use crate::{
    APPLICATION, FILES, FILES_PATH, IDENTIFIER_BYTES, IDENTIFIERS, Refused, TERM_BYTES, TERMS,
    Unmade, arguments, text, texts,
};

/// What the shell shows of a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Its identifier, as the result set gave it.
    pub id: String,
    /// Its name, as a person reads it: a name that is no UTF-8 with the
    /// bytes that are not shown as U+FFFD.
    pub name: String,
    /// The directory it is in, the home written `~`.
    pub description: String,
}

/// A call of the interface, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `GetInitialResultSet`: the results of `terms`.
    Initial {
        /// What the person typed, in words.
        terms: Vec<String>,
    },
    /// `GetSubsearchResultSet`: the results of `terms`, which narrow the
    /// last -- searched again, exact, not filtered (decision 0205,
    /// point 8), so the results before are not read.
    Subsearch {
        /// What the person typed, in words.
        terms: Vec<String>,
    },
    /// `GetResultMetas`: what the shell shows of each result.
    Metas {
        /// The results, as a result set gave them.
        identifiers: Vec<String>,
    },
    /// `ActivateResult`: the result opened.
    Activate {
        /// The result.
        identifier: String,
    },
    /// `LaunchSearch`: Files searching for the terms.
    Launch {
        /// What the person typed, in words.
        terms: Vec<String>,
    },
}

/// The call of `member` with the arguments `body`, read.
///
/// # Errors
///
/// [`Refused`] for a method the interface has not, arguments of another
/// signature, or terms and identifiers past their bounds.
pub fn call(member: &str, body: &[Value]) -> Result<Call, Refused> {
    match member {
        "GetInitialResultSet" => {
            let [terms] = arguments("GetInitialResultSet", "as", body)?;
            Ok(Call::Initial {
                terms: texts("GetInitialResultSet", "terms", terms, TERMS, TERM_BYTES)?,
            })
        }
        "GetSubsearchResultSet" => {
            let [previous, terms] = arguments("GetSubsearchResultSet", "asas", body)?;
            // The results before are not read, but held to their bound.
            texts(
                "GetSubsearchResultSet",
                "previous results",
                previous,
                IDENTIFIERS,
                IDENTIFIER_BYTES,
            )?;
            Ok(Call::Subsearch {
                terms: texts("GetSubsearchResultSet", "terms", terms, TERMS, TERM_BYTES)?,
            })
        }
        "GetResultMetas" => {
            let [identifiers] = arguments("GetResultMetas", "as", body)?;
            Ok(Call::Metas {
                identifiers: texts(
                    "GetResultMetas",
                    "identifiers",
                    identifiers,
                    IDENTIFIERS,
                    IDENTIFIER_BYTES,
                )?,
            })
        }
        "ActivateResult" => {
            let [identifier, terms, _] = arguments("ActivateResult", "sasu", body)?;
            texts("ActivateResult", "terms", terms, TERMS, TERM_BYTES)?;
            Ok(Call::Activate {
                identifier: text(
                    "ActivateResult",
                    "an identifier",
                    identifier,
                    IDENTIFIER_BYTES,
                )?,
            })
        }
        "LaunchSearch" => {
            let [terms, _] = arguments("LaunchSearch", "asu", body)?;
            Ok(Call::Launch {
                terms: texts("LaunchSearch", "terms", terms, TERMS, TERM_BYTES)?,
            })
        }
        other => Err(Refused::UnknownMethod(other.to_owned())),
    }
}

/// The answer to `call` of a result set: `identifiers`, best first.
///
/// # Errors
///
/// [`Unmade`] where `call` is none an answer can be made to.
pub fn results(call: &Message, identifiers: Vec<String>) -> Result<Message, Unmade> {
    let items = identifiers.into_iter().map(Value::from).collect();
    let array = Array::new(Type::String, items)?;
    Ok(Message::method_return(call)?.with_body(vec![Value::Array(array)])?)
}

/// The answer to `call` of `GetResultMetas`: of each result, its
/// identifier, its name, its folder and its icon -- a themed icon's name
/// alone, as the shell takes one (decision 0262, point 7).
///
/// # Errors
///
/// [`Unmade`] where `call` is none an answer can be made to.
pub fn metas(call: &Message, described: Vec<(Meta, &'static str)>) -> Result<Message, Unmade> {
    let dictionaries = described
        .into_iter()
        .map(|(meta, icon)| {
            Value::Array(Array::variant_dictionary([
                ("id".to_owned(), Value::from(meta.id)),
                ("name".to_owned(), Value::from(meta.name)),
                ("description".to_owned(), Value::from(meta.description)),
                ("gicon".to_owned(), Value::from(icon)),
            ]))
        })
        .collect();
    let element = Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )));
    let array = Array::new(element, dictionaries)?;
    Ok(Message::method_return(call)?.with_body(vec![Value::Array(array)])?)
}

/// Files asked to run its action `action` with the text `parameter`:
/// `org.freedesktop.Application.ActivateAction`, no answer waited for,
/// Files started by the bus where it does not run.
///
/// # Errors
///
/// [`Unmade`] where the message cannot be made.
pub fn asked_of_files(action: &str, parameter: String) -> Result<Message, Unmade> {
    let parameters = Array::new(
        Type::Variant,
        vec![Value::Variant(Box::new(parameter.into()))],
    )?;
    let platform = Array::variant_dictionary(Vec::new());
    let body = vec![
        action.into(),
        Value::Array(parameters),
        Value::Array(platform),
    ];
    let call = Message::method_call(FILES_PATH, "ActivateAction")?
        .with_interface(APPLICATION)?
        .with_destination(FILES.word())?;
    Ok(call.with_body(body)?.with_flags(Flags::NO_REPLY_EXPECTED))
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::{Flags, Message};
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_METHOD};
    use atomos_dbus::value::{Array, Value};

    use super::{Call, Meta, asked_of_files, call, metas, results};
    use crate::{IDENTIFIER_BYTES, IDENTIFIERS, Refused, TERM_BYTES, TERMS};

    /// An `as` of `texts`.
    fn strings(texts: &[&str]) -> Value {
        Value::Array(
            Array::new(
                Type::String,
                texts.iter().map(|&text| text.into()).collect(),
            )
            .expect("an as"),
        )
    }

    /// Requirement: every method of `SearchProvider2` is read to its
    /// arguments (decision 0262: GNOME's semantics kept; roadmap M22.48).
    /// Technique: equivalence partitioning, one call of each method.
    /// Oracle: GNOME Shell's `org.gnome.Shell.SearchProvider2.xml`.
    #[test]
    fn every_method_is_read_to_its_arguments() {
        let terms = strings(&["caf", "mar"]);
        assert_eq!(
            call("GetInitialResultSet", std::slice::from_ref(&terms)),
            Ok(Call::Initial {
                terms: vec!["caf".to_owned(), "mar".to_owned()]
            })
        );
        assert_eq!(
            call(
                "GetSubsearchResultSet",
                &[strings(&["file:///home/ada/x"]), terms.clone()]
            ),
            Ok(Call::Subsearch {
                terms: vec!["caf".to_owned(), "mar".to_owned()]
            })
        );
        assert_eq!(
            call("GetResultMetas", &[strings(&["a", "b"])]),
            Ok(Call::Metas {
                identifiers: vec!["a".to_owned(), "b".to_owned()]
            })
        );
        assert_eq!(
            call(
                "ActivateResult",
                &["file:///home/ada/x".into(), terms.clone(), Value::Uint32(7)]
            ),
            Ok(Call::Activate {
                identifier: "file:///home/ada/x".to_owned()
            })
        );
        assert_eq!(
            call("LaunchSearch", &[terms, Value::Uint32(7)]),
            Ok(Call::Launch {
                terms: vec!["caf".to_owned(), "mar".to_owned()]
            })
        );
    }

    /// Requirement: what another process sends is untrusted and bounded
    /// (decision 0262, point 7; rulebook R18.2). Technique: boundary
    /// values -- the most terms, identifiers and bytes and one past each
    /// -- and partitions of wrong signatures and unknown methods. Oracle:
    /// the bounds of decision 0205 (eight words, 64 results) and the
    /// standard errors of the D-Bus specification.
    #[test]
    fn a_call_past_its_bounds_or_of_another_signature_is_refused() {
        let many = |count: usize, text: &str| -> Value {
            strings(&std::iter::repeat_n(text, count).collect::<Vec<_>>())
        };
        let long_term = "x".repeat(TERM_BYTES + 1);
        let long_identifier = "x".repeat(IDENTIFIER_BYTES + 1);
        assert!(call("GetInitialResultSet", &[many(TERMS, "a")]).is_ok());
        for (member, body, named) in [
            (
                "GetInitialResultSet",
                vec![many(TERMS + 1, "a")],
                LIMITS_EXCEEDED,
            ),
            (
                "GetInitialResultSet",
                vec![many(1, &long_term)],
                LIMITS_EXCEEDED,
            ),
            (
                "GetSubsearchResultSet",
                vec![many(IDENTIFIERS + 1, "a"), many(1, "a")],
                LIMITS_EXCEEDED,
            ),
            (
                "GetResultMetas",
                vec![many(1, &long_identifier)],
                LIMITS_EXCEEDED,
            ),
            (
                "ActivateResult",
                vec![
                    long_identifier.as_str().into(),
                    many(0, "a"),
                    Value::Uint32(0),
                ],
                LIMITS_EXCEEDED,
            ),
            (
                "ActivateResult",
                vec!["x".into(), many(TERMS + 1, "a"), Value::Uint32(0)],
                LIMITS_EXCEEDED,
            ),
            ("GetInitialResultSet", vec!["a".into()], INVALID_ARGS),
            ("GetResultMetas", Vec::new(), INVALID_ARGS),
            ("LaunchSearch", vec![many(1, "a")], INVALID_ARGS),
            ("Quit", Vec::new(), UNKNOWN_METHOD),
        ] {
            let refused = call(member, &body).expect_err(member);
            assert_eq!(
                refused.error_name(),
                named,
                "{member}: {}",
                atomos_error::said(&refused)
            );
            assert!(refused.to_string().contains(member) || member == "Quit");
        }
        assert_eq!(
            Refused::UnknownMethod("Quit".to_owned()).to_string(),
            "org.gnome.Shell.SearchProvider2 has no method Quit"
        );
        assert_eq!(
            call("GetInitialResultSet", &["a".into()])
                .expect_err("refused")
                .to_string(),
            "GetInitialResultSet takes (as), not (s)"
        );
    }

    /// Requirement: the answers are of the shapes the shell reads
    /// (decision 0262; atomos-shell-model's `Meta::read`). Technique: one
    /// answer of each kind. Oracle: the introspection's out arguments,
    /// `as` and `aa{sv}`, and the keys `id`, `name`, `description` and
    /// `gicon`; Files asked by `ActivateAction(sava{sv})` without a reply.
    #[test]
    fn the_answers_are_of_the_interface_s_shapes() {
        let asked =
            Message::method_call("/de/ts13/atomos/Search", "GetInitialResultSet").expect("a call");
        let answered = results(&asked, vec!["file:///home/ada/a".to_owned()]);
        assert!(
            answered.is_err(),
            "a call never read has no serial to answer"
        );
        let read = read_back(
            Message::method_call("/de/ts13/atomos/Search", "GetResultMetas").expect("a call"),
        );
        let answered = results(&read, vec!["file:///home/ada/a".to_owned()]).expect("an answer");
        assert_eq!(answered.signature().to_string(), "as");
        let described = metas(
            &read,
            vec![(
                Meta {
                    id: "file:///home/ada/a".to_owned(),
                    name: "a".to_owned(),
                    description: "~".to_owned(),
                },
                "folder",
            )],
        )
        .expect("an answer");
        assert_eq!(described.signature().to_string(), "aa{sv}");
        let first = &described.body().expect("a body")[0];
        let meta = &first.array().expect("an array").items()[0];
        let gicon = meta
            .array()
            .and_then(|entries| entries.entry("gicon"))
            .and_then(Value::variant);
        assert_eq!(gicon.and_then(Value::string), Some("folder"));
        let opening = asked_of_files("open-file", "file:///home/ada/a".to_owned()).expect("made");
        assert_eq!(opening.signature().to_string(), "sava{sv}");
        assert_eq!(opening.flags(), Flags::NO_REPLY_EXPECTED);
        assert_eq!(
            opening.destination().map(ToString::to_string).as_deref(),
            Some("de.ts13.atomos.Files")
        );
    }

    /// `message` as a peer reads it: with a serial and a sender.
    fn read_back(message: Message) -> Message {
        let message = message.with_sender(":1.7").expect("a sender");
        let bytes = message.encode(std::num::NonZeroU32::MIN).expect("encoded");
        Message::read(&bytes).expect("read")
    }
}
