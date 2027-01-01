// SPDX-License-Identifier: Apache-2.0

//! The names beneath a folder that match what a person typed, as Files'
//! search asks the index for them (roadmap M22.54): the method [`FIND`]
//! of the service's own interface [`INDEX`](crate::INDEX), `Find(s
//! folder, s text, b hidden) -> (b held, as found, b complete, as
//! closed)`.
//!
//! - `folder` is the folder searched, its `file` URI as atomos's one codec
//!   writes it (decision 0366), and `text` what the person typed, matched
//!   by the desktop's one pattern as the shell's query is (decision 0205).
//! - `hidden` says whether names hidden by a leading dot are wanted --
//!   beneath the folder: a folder searched may itself be hidden, its
//!   entries are not for that -- as Files' Show Hidden Files says it. Files
//!   asks by a question of its own, never through the shell's answer.
//! - `held` says whether the index holds the folder: the home, or a
//!   directory of it whose contents the index holds, once the index was
//!   walked or read from the file kept at the last session -- what changed
//!   between two sessions held once the walk at the start has swapped in.
//!   Where it does not -- a folder outside the home, beneath a directory
//!   the index leaves out or holds closed, or a home not walked yet --
//!   nothing is found, and the caller walks the folder itself.
//! - `found` is the URIs of the names that match, best first, at most
//!   [`FOUND`]; `complete` whether every name that matched, and every
//!   directory held closed, is among them.
//! - `closed` is the URIs of the directories beneath the folder that the
//!   index holds closed -- without their contents: a repository's
//!   metadata, `node_modules`, a tagged cache, a mount it does not walk
//!   (decision 0205, point 4) -- hidden ones only where `hidden` wants
//!   them, at most [`FOUND`]: where the index has not reached, which the
//!   caller walks itself.
//!
//! What either side says is read strictly ([`read`], [`found`]): its
//! signature, its bounds, and an answer that holds no folder with names
//! found or closed in it.

use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

use crate::{FIND, IDENTIFIER_BYTES, NAME, PATH, Refused, TERM_BYTES, Unmade, arguments, text};

/// The most names an answer holds: the most Files lists of one search.
pub const FOUND: usize = 10_000;

/// What a caller asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Find {
    /// The folder searched: its `file` URI.
    pub folder: String,
    /// What the person typed.
    pub text: String,
    /// Whether names hidden by a leading dot beneath the folder are
    /// wanted.
    pub hidden: bool,
}

/// What the index answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The index holds the folder: the URIs of the names beneath it that
    /// match, best first, whether they are every one that does, and the
    /// URIs of the directories beneath it it holds closed.
    Held {
        /// The names' URIs.
        found: Vec<String>,
        /// Whether no name that matched, nor directory closed, was left
        /// out.
        complete: bool,
        /// The directories held closed, which the caller walks.
        closed: Vec<String>,
    },
    /// The index does not hold the folder whole: the caller walks it.
    Unheld,
}

atomos_error::error! {
    /// Why an answer is none the service gives.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// It is of another signature.
        #[error("{FIND} answered ({given}), not (basbas)")]
        Signature {
            /// The signature it was of.
            given: String,
        },
        /// It holds more names, or longer ones, than an answer holds.
        #[error("{FIND} answered {what} past its bound of {bound}")]
        Bound {
            /// What was too many or too long.
            what: &'static str,
            /// The bound.
            bound: usize,
        },
        /// It says the folder is not held, and names found or closed in it.
        #[error("{FIND} answered names found or closed in a folder it does not hold")]
        Unheld,
    }
}

atomos_error::error! {
    /// Why the index could not be asked.
    #[derive(Debug)]
    pub enum Error {
        /// The call could not be made.
        #[error("the call of {FIND} could not be made")]
        Unmade(#[from] Unmade),
        /// The bus, or the service, failed or refused it.
        #[error("{NAME} was not asked, or refused")]
        Bus(#[from] connection::Error),
        /// The answer is none the service gives.
        #[error("{NAME} answered what is no answer of its")]
        Malformed(#[from] Malformed),
    }
}

/// The call that asks `find` of the service.
///
/// # Errors
///
/// [`Unmade`] where a part of it breaks its grammar.
pub fn call(find: &Find) -> Result<Message, Unmade> {
    let call = Message::method_call(PATH, FIND)?
        .with_interface(atomos_namespace::name!("Search", "Index1"))?
        .with_destination(NAME.word())?;
    Ok(call.with_body(vec![
        find.folder.as_str().into(),
        find.text.as_str().into(),
        Value::Boolean(find.hidden),
    ])?)
}

/// The call of [`FIND`] with the arguments `body`, read.
///
/// # Errors
///
/// [`Refused`] for arguments of another signature, and a folder or a
/// text past its bound.
pub fn read(body: &[Value]) -> Result<Find, Refused> {
    let [folder, typed, hidden] = arguments(FIND, "ssb", body)?;
    Ok(Find {
        folder: text(FIND, "a folder", folder, IDENTIFIER_BYTES)?,
        text: text(FIND, "a text", typed, TERM_BYTES)?,
        hidden: matches!(hidden, Value::Boolean(true)),
    })
}

/// The answer to `call`: `found`.
///
/// # Errors
///
/// [`Unmade`] where `call` is none an answer can be made to.
pub fn answer(call: &Message, found: &Found) -> Result<Message, Unmade> {
    let (held, names, complete, closed) = match found {
        Found::Held {
            found,
            complete,
            closed,
        } => (true, found.as_slice(), *complete, closed.as_slice()),
        Found::Unheld => (false, [].as_slice(), true, [].as_slice()),
    };
    let texts = |texts: &[String]| -> Result<Value, Unmade> {
        let texts: Vec<Value> = texts.iter().map(|text| text.as_str().into()).collect();
        Ok(Value::Array(Array::new(Type::String, texts)?))
    };
    let body = vec![
        Value::Boolean(held),
        texts(names)?,
        Value::Boolean(complete),
        texts(closed)?,
    ];
    Ok(Message::method_return(call)?.with_body(body)?)
}

/// What `answer` says, read.
///
/// # Errors
///
/// [`Malformed`] for an answer of another signature, past its bounds, or
/// with names found or closed in a folder it does not hold.
pub fn found(answer: &Message) -> Result<Found, Malformed> {
    let body = answer.body().unwrap_or(&[]);
    let given: String = body
        .iter()
        .map(|value| value.type_of().to_string())
        .collect();
    let [
        Value::Boolean(held),
        Value::Array(names),
        Value::Boolean(complete),
        Value::Array(closed),
    ] = body
    else {
        return Err(Malformed::Signature { given });
    };
    if given != "basbas" {
        return Err(Malformed::Signature { given });
    }
    let names = uris(names, "names")?;
    let closed = uris(closed, "directories closed")?;
    match (held, names.is_empty() && closed.is_empty()) {
        (true, _) => Ok(Found::Held {
            found: names,
            complete: *complete,
            closed,
        }),
        (false, true) => Ok(Found::Unheld),
        (false, false) => Err(Malformed::Unheld),
    }
}

/// The URIs `array` holds, `what` an answer names: at most [`FOUND`], each
/// at most [`IDENTIFIER_BYTES`] long.
fn uris(array: &Array, what: &'static str) -> Result<Vec<String>, Malformed> {
    let items = array.items();
    if items.len() > FOUND {
        return Err(Malformed::Bound { what, bound: FOUND });
    }
    let uris: Vec<String> = items
        .iter()
        .filter_map(|item| item.string().map(str::to_owned))
        .collect();
    if uris.iter().any(|uri| uri.len() > IDENTIFIER_BYTES) {
        return Err(Malformed::Bound {
            what: "a URI",
            bound: IDENTIFIER_BYTES,
        });
    }
    Ok(uris)
}

/// `find` asked of the service on `connection`, its answer waited for
/// `within`, and read. The bus starts the service where it does not run.
///
/// # Errors
///
/// [`Error`] where the call cannot be made, the bus or the service fails
/// or refuses it, or its answer is none the service gives.
pub fn asked(connection: &mut Connection, find: &Find, within: Duration) -> Result<Found, Error> {
    let answer = connection.call(&call(find)?, within)?;
    Ok(found(&answer)?)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{INVALID_ARGS, LIMITS_EXCEEDED};
    use atomos_dbus::value::{Array, Value};

    use super::{FOUND, Find, Found, Malformed, answer, call, found, read};
    use crate::{IDENTIFIER_BYTES, TERM_BYTES};

    /// `message` as a peer reads it: with a serial and a sender.
    fn read_back(message: Message) -> Message {
        let message = message.with_sender(":1.7").expect("a sender");
        let bytes = message.encode(std::num::NonZeroU32::MIN).expect("encoded");
        Message::read(&bytes).expect("read")
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// Files asks the index by a question of its own that names whether
    /// hidden names are wanted (roadmap M22.54; clarity round 36, A36-3),
    /// and the service reads it as it was asked: hidden wanted and not,
    /// the call read back equal to the call made.
    #[test]
    fn a_question_is_read_back_as_it_was_asked() {
        for hidden in [false, true] {
            let asked = Find {
                folder: "file:///home/ada/Documents".to_owned(),
                text: "caf\u{e9} report".to_owned(),
                hidden,
            };
            let made = read_back(call(&asked).expect("a call"));
            assert_eq!(made.signature().to_string(), "ssb");
            let interface = made.interface().map(ToString::to_string);
            assert_eq!(interface.as_deref(), Some(crate::INDEX));
            assert_eq!(read(made.body().expect("a body")), Ok(asked));
        }
    }

    /// Verifies: R18.2. Technique: boundary, partition. Oracle: specification.
    ///
    /// What another process sends is untrusted and bounded: the longest
    /// folder and text and one byte past each, and a wrong signature,
    /// refused by the D-Bus specification's standard errors.
    #[test]
    fn a_question_past_its_bounds_or_of_another_signature_is_refused() {
        let ask = |folder: &str, text: &str| -> Vec<Value> {
            vec![folder.into(), text.into(), Value::Boolean(false)]
        };
        let longest_folder = "f".repeat(IDENTIFIER_BYTES);
        let longest_text = "t".repeat(TERM_BYTES);
        assert!(read(&ask(&longest_folder, &longest_text)).is_ok());
        let past_folder = "f".repeat(IDENTIFIER_BYTES + 1);
        let past_text = "t".repeat(TERM_BYTES + 1);
        for body in [ask(&past_folder, "t"), ask("f", &past_text)] {
            assert_eq!(
                read(&body).expect_err("refused").error_name(),
                LIMITS_EXCEEDED
            );
        }
        let refused = read(&["f".into(), "t".into()]).expect_err("refused");
        assert_eq!(refused.error_name(), INVALID_ARGS);
        assert_eq!(refused.to_string(), "Find takes (ssb), not (ss)");
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// The answer says whether the index holds the folder, the names
    /// found, whether they are all and the directories it holds closed
    /// (roadmap M22.54): held and complete, held and cut short with a
    /// directory closed, not held; each read back as it was made.
    #[test]
    fn an_answer_is_read_back_as_it_was_made() {
        let asked = read_back(
            call(&Find {
                folder: "file:///home/ada".to_owned(),
                text: "a".to_owned(),
                hidden: false,
            })
            .expect("a call"),
        );
        for made in [
            Found::Held {
                found: vec!["file:///home/ada/a".to_owned()],
                complete: true,
                closed: Vec::new(),
            },
            Found::Held {
                found: Vec::new(),
                complete: false,
                closed: vec!["file:///home/ada/node_modules".to_owned()],
            },
            Found::Unheld,
        ] {
            let answered = read_back(answer(&asked, &made).expect("an answer"));
            assert_eq!(answered.signature().to_string(), "basbas");
            assert_eq!(found(&answered), Ok(made));
        }
    }

    /// Verifies: R18.2. Technique: boundary, partition. Oracle: specification.
    ///
    /// An answer is read strictly: its signature `basbas`, its bounds --
    /// the most names and closed directories and one more, the longest URI
    /// and one byte more -- and nothing found or closed in a folder not
    /// held.
    #[test]
    fn an_answer_that_is_none_the_service_gives_is_refused() {
        let asked =
            read_back(Message::method_call("/de/ts13/atomos/Search", "Find").expect("a call"));
        let answered = |body: Vec<Value>| -> Message {
            read_back(
                Message::method_return(&asked)
                    .and_then(|answer| answer.with_body(body))
                    .expect("an answer"),
            )
        };
        let uris = |count: usize, uri: &str| -> Value {
            let items = std::iter::repeat_n(uri, count).map(Value::from).collect();
            Value::Array(Array::new(Type::String, items).expect("an as"))
        };
        let held = |names: Value, closed: Value| -> Vec<Value> {
            vec![Value::Boolean(true), names, Value::Boolean(true), closed]
        };
        let longest = "n".repeat(IDENTIFIER_BYTES);
        for body in [
            held(uris(FOUND, "n"), uris(FOUND, "c")),
            held(uris(1, &longest), uris(1, &longest)),
        ] {
            assert!(found(&answered(body)).is_ok());
        }
        let longer = "n".repeat(IDENTIFIER_BYTES + 1);
        let past = |what| Malformed::Bound { what, bound: FOUND };
        let too_long = Malformed::Bound {
            what: "a URI",
            bound: IDENTIFIER_BYTES,
        };
        let signature = |given: &str| Malformed::Signature {
            given: given.to_owned(),
        };
        let wrong_items =
            Value::Array(Array::new(Type::Boolean, vec![Value::Boolean(true)]).expect("an ab"));
        for (body, refused) in [
            (held(uris(FOUND + 1, "n"), uris(0, "c")), past("names")),
            (
                held(uris(0, "n"), uris(FOUND + 1, "c")),
                past("directories closed"),
            ),
            (held(uris(1, &longer), uris(0, "c")), too_long.clone()),
            (held(uris(0, "n"), uris(1, &longer)), too_long),
            (
                vec![
                    Value::Boolean(false),
                    uris(1, "n"),
                    Value::Boolean(true),
                    uris(0, "c"),
                ],
                Malformed::Unheld,
            ),
            (
                vec![
                    Value::Boolean(false),
                    uris(0, "n"),
                    Value::Boolean(true),
                    uris(1, "c"),
                ],
                Malformed::Unheld,
            ),
            (
                vec![Value::Boolean(true), uris(1, "n"), Value::Boolean(true)],
                signature("basb"),
            ),
            (vec![Value::Boolean(true); 4], signature("bbbb")),
            (held(wrong_items, uris(0, "c")), signature("babbas")),
        ] {
            assert_eq!(found(&answered(body)), Err(refused));
        }
    }

    mod round_trip {
        //! Any question and any answer within their bounds, made and read
        //! back.

        use proptest::collection::vec;
        use proptest::prelude::*;

        use super::{Find, Found, answer, call, found, read, read_back};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: R18.2. Technique: property. Oracle: invariant.
            ///
            /// Any question within its bounds is read by the service as
            /// Files asked it, and any answer the service gives is read by
            /// Files as it was given (roadmap M22.54): folders, texts of
            /// any printable characters, hidden wanted or not, held or not,
            /// any names found and directories closed.
            #[test]
            fn any_question_and_answer_are_read_back_as_they_were_made(
                folder in "file:///[a-z/]{0,40}",
                text in "\\PC{0,40}",
                hidden in any::<bool>(),
                held in any::<bool>(),
                names in vec("file:///[a-z./]{0,30}", 0..6),
                complete in any::<bool>(),
                closed in vec("file:///[a-z./]{0,30}", 0..4),
            ) {
                let asked = Find { folder, text, hidden };
                let made = read_back(call(&asked).expect("a call"));
                prop_assert_eq!(read(made.body().expect("a body")), Ok(asked));
                let given = if held {
                    Found::Held { found: names, complete, closed }
                } else {
                    Found::Unheld
                };
                let answered = read_back(answer(&made, &given).expect("an answer"));
                prop_assert_eq!(found(&answered), Ok(given));
            }
        }
    }
}
