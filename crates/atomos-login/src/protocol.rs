// SPDX-License-Identifier: Apache-2.0

//! The daemon's interface, `de.ts13.atomos.Login`, over Varlink as
//! `atomos-varlink` speaks it: a message is read and written by its
//! `message`, and `org.varlink.service` -- what the daemon is, and its
//! interface's description, `data/de.ts13.atomos.Login.varlink`, which
//! `varlinkctl introspect` reads -- is answered by its `service`.
//!
//! [`read`] is everything the daemon believes of what a client sent: a
//! frame longer than [`LONGEST`] never reaches it, anything that is no
//! Varlink call is refused whole, and a parameter the method does not take,
//! or of another type, is refused by its name.

use std::sync::LazyLock;

use atomos_json::{Map, Value};
use atomos_secret::{Buffer, SecretString};
use atomos_varlink::message::{self, Message};
use atomos_varlink::service::{Failure, Info, Interface};
use serde::{Deserialize, Serialize};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Login"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Login"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// The interface's description, in Varlink's interface definition
/// language.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the daemon listens, in its runtime directory (decision 0319): the
/// path its unit is to give it by `--socket`, and its clients -- the
/// greeter, the lock screen, `pam_exec`'s `verify` -- to connect to. No
/// unit or client in the tree names it yet: the daemon's unit comes with
/// roadmap M22.16, and `verify` is given the path by PAM's line.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-login", "Login");

/// The longest message read, its NUL included: a password and a name are
/// far shorter, and a client that sends more is cut off.
pub const LONGEST: usize = 64 * 1024;

/// What the daemon says of itself to `org.varlink.service.GetInfo`.
static INFO: LazyLock<Info> = LazyLock::new(|| Info::of("atomos-login", &[DEFINITION]));

/// A method of the interface, with what it was given. It is compared by
/// no `==`: an answer is a secret, compared by nothing but PAM.
#[derive(Debug)]
pub enum Method {
    /// `ListPeople`.
    ListPeople,
    /// `Begin`, for the account named, or for the caller's own person.
    Begin {
        /// The account, where one was named.
        account: Option<String>,
    },
    /// `Answer`, with the answer, wiped when it goes and never printed.
    Answer {
        /// The answer to the last prompt.
        answer: SecretString,
    },
    /// `Cancel`.
    Cancel,
    /// `StartSession`.
    StartSession,
    /// A method of `org.varlink.service`, with the reply every caller is
    /// given.
    Service(message::Reply),
}

/// A call: its method, and whether the client wants no reply.
#[derive(Debug)]
pub struct Call {
    /// What is called.
    pub method: Method,
    /// Varlink's `oneway`: no reply is sent.
    pub oneway: bool,
}

/// What a frame was, where it was no call the daemon takes.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Not a Varlink call at all -- not JSON, not an object, no method's
    /// name, a field Varlink does not define: the connection is ended.
    #[error("not a Varlink call")]
    Malformed,
    /// A call the daemon answers with Varlink's error, and goes on.
    #[error("a call refused: {0}")]
    Refused(Failure),
}

/// The parameters of one call, taken one by one: each read once, by its
/// name, and any left over refused -- and wiped as they go, taken or not,
/// as is any that is refused: a client may send a password where the
/// method takes none, or in a form it does not take.
struct Parameters(Map<String, Value>);

impl Parameters {
    /// A string parameter, which may be absent or null where `optional`.
    fn string(&mut self, name: &str, optional: bool) -> Result<Option<String>, Failure> {
        match self.0.remove(name) {
            Some(Value::String(text)) => Ok(Some(text)),
            None | Some(Value::Null) if optional => Ok(None),
            refused => {
                if let Some(value) = refused {
                    message::wiped(value);
                }
                Err(Failure::InvalidParameter(name.to_owned()))
            }
        }
    }

    /// The parameters are all read: one left is one the method does not
    /// take.
    fn done(self) -> Result<(), Failure> {
        match self.0.keys().next() {
            Some(name) => Err(Failure::InvalidParameter(name.clone())),
            None => Ok(()),
        }
    }
}

impl Drop for Parameters {
    fn drop(&mut self) {
        message::wiped(Value::Object(std::mem::take(&mut self.0)));
    }
}

/// The call a frame holds -- its bytes before the NUL.
///
/// # Errors
///
/// [`Unreadable::Malformed`] for what is no Varlink call;
/// [`Unreadable::Refused`] for one the daemon answers with an error: an
/// interface or a method it does not have, a parameter it does not take,
/// `upgrade` or `more`, which none of its methods offers.
pub fn read(frame: &[u8]) -> Result<Call, Unreadable> {
    let call = match message::read(frame) {
        Ok(Message::Call(call)) => call,
        Ok(Message::Reply(reply)) => {
            message::wiped(Value::Object(reply.parameters));
            return Err(Unreadable::Malformed);
        }
        Err(_) => return Err(Unreadable::Malformed),
    };
    let answered = INFO.answer(&call);
    // Taken apart, not copied: an answer's text is held once, and wiped;
    // every parameter is wiped as it goes, whatever the call is answered
    // with.
    let message::Call {
        method: name,
        parameters,
        oneway,
        more,
        upgrade,
    } = call;
    let mut parameters = Parameters(parameters);
    let refused = Unreadable::Refused;
    for (flag, set) in [("upgrade", upgrade), ("more", more)] {
        if set {
            // Varlink's own answer, which may say back what was sent,
            // goes unsent: wiped.
            if let Some(reply) = answered {
                message::wiped(Value::Object(reply.parameters));
            }
            return Err(refused(Failure::InvalidParameter(flag.to_owned())));
        }
    }
    if let Some(reply) = answered {
        return Ok(Call {
            method: Method::Service(reply),
            oneway,
        });
    }
    // `message::read` takes no method that is not an interface's name and
    // a member's.
    let (interface, member) = message::split(&name).unwrap_or_default();
    let method = match (interface, member) {
        (INTERFACE, "ListPeople") => Method::ListPeople,
        (INTERFACE, "Begin") => Method::Begin {
            account: parameters.string("account", true).map_err(refused)?,
        },
        (INTERFACE, "Answer") => Method::Answer {
            answer: SecretString::from(
                parameters
                    .string("answer", false)
                    .map_err(refused)?
                    .unwrap_or_default(),
            ),
        },
        (INTERFACE, "Cancel") => Method::Cancel,
        (INTERFACE, "StartSession") => Method::StartSession,
        (INTERFACE, _) => return Err(refused(Failure::MethodNotFound(name.clone()))),
        _ => return Err(refused(Failure::InterfaceNotFound(interface.to_owned()))),
    };
    parameters.done().map_err(refused)?;
    Ok(Call { method, oneway })
}

/// A person who may log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    /// The account.
    pub account: String,
    /// The name shown.
    pub name: String,
}

/// What kind of line a note is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteKind {
    /// An error PAM's modules said.
    Error,
    /// A line PAM's modules said.
    Information,
}

/// A line PAM's modules said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// Its kind.
    pub kind: NoteKind,
    /// Its text.
    pub text: String,
}

/// How a prompt's answer is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptStyle {
    /// Hidden: a password.
    Secret,
    /// Shown.
    Visible,
}

/// What PAM's modules ask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    /// How the answer is typed.
    pub style: PromptStyle,
    /// The prompt's text.
    pub text: String,
}

/// How far an authentication is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// What PAM's modules said since the last step.
    pub notes: Vec<Note>,
    /// What they ask now; none once the person is authenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<Prompt>,
}

/// An error of the interface's a call is answered with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `NotPermitted`.
    #[error("the caller may not ask this")]
    NotPermitted,
    /// `NoSuchPerson`.
    #[error("no person of this machine has the account {account:?}")]
    NoSuchPerson {
        /// The account named.
        account: String,
    },
    /// `AuthenticationFailed`.
    #[error("the authentication failed")]
    AuthenticationFailed {
        /// What PAM's modules said.
        notes: Vec<Note>,
    },
    /// `LockedOut`.
    #[error("too many failed attempts; the next is taken in {seconds} s")]
    LockedOut {
        /// How long until the next attempt is taken.
        seconds: u64,
    },
    /// `Unavailable`.
    #[error("what the authentication needs could not be reached")]
    Unavailable,
    /// `NotAuthenticating`.
    #[error("no authentication is under way")]
    NotAuthenticating,
    /// `NotAuthenticated`.
    #[error("the person is not authenticated")]
    NotAuthenticated,
    /// `SessionFailed`.
    #[error("systemd did not take the session's start")]
    SessionFailed,
}

/// The parameters of one field, `name`.
fn one(name: &str, value: Value) -> Map<String, Value> {
    let mut parameters = Map::new();
    parameters.insert(name.to_owned(), value);
    parameters
}

impl Error {
    /// Its name, of the interface's, and its parameters.
    fn wire(&self) -> (&'static str, Map<String, Value>) {
        match self {
            Self::NotPermitted => ("NotPermitted", Map::new()),
            Self::NoSuchPerson { account } => (
                "NoSuchPerson",
                one("account", Value::from(account.as_str())),
            ),
            Self::AuthenticationFailed { notes } => (
                "AuthenticationFailed",
                one("notes", atomos_json::json!(notes)),
            ),
            Self::LockedOut { seconds } => ("LockedOut", one("seconds", Value::from(*seconds))),
            Self::Unavailable => ("Unavailable", Map::new()),
            Self::NotAuthenticating => ("NotAuthenticating", Map::new()),
            Self::NotAuthenticated => ("NotAuthenticated", Map::new()),
            Self::SessionFailed => ("SessionFailed", Map::new()),
        }
    }
}

/// A reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `ListPeople`'s.
    People(Vec<Person>),
    /// `Begin`'s and `Answer`'s.
    Step(Step),
    /// `Cancel`'s and `StartSession`'s: nothing.
    Done,
    /// An error of the interface's.
    Error(Error),
    /// Varlink's own: `org.varlink.service`'s answer, or its error.
    Varlink(message::Reply),
}

/// The reply's frame: its JSON object and the NUL after it, written into
/// secret memory, and every text the reply held wiped. A reply may say
/// back what the caller sent -- Varlink's own, the interface asked for,
/// which may be a password sent in its place --, so it is written where
/// it is wiped when it goes, from the reply moved, never copied.
#[must_use]
pub fn write(reply: Reply) -> Buffer {
    let message = match reply {
        Reply::People(people) => message::Reply::new(one("people", atomos_json::json!(people))),
        Reply::Step(step) => message::Reply::new(one("step", atomos_json::json!(step))),
        Reply::Done => message::Reply::new(Map::new()),
        Reply::Error(error) => {
            let (name, parameters) = error.wire();
            message::Reply::failed(&format!("{INTERFACE}.{name}"), parameters)
        }
        Reply::Varlink(reply) => reply,
    };
    let frame = message.secret_frame();
    message::wiped(Value::Object(message.parameters));
    frame
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};
    use atomos_secret::SecretString;
    use atomos_varlink::message::{self, Message};
    use atomos_varlink::service::Failure;

    use super::{
        Call, DESCRIPTION, Error, Method, Note, NoteKind, Person, Prompt, PromptStyle, Reply, Step,
        Unreadable, read, write,
    };

    fn called(text: &str) -> Result<Call, Unreadable> {
        read(text.as_bytes())
    }

    /// What a test compares of a call: its form, with an answer's text
    /// written out, which nothing but a test reads.
    fn seen(call: &Result<Call, Unreadable>) -> String {
        match call {
            Ok(Call {
                method: Method::Answer { answer },
                oneway,
            }) => format!("Answer({:?}), oneway: {oneway}", answer.expose_secret()),
            other => format!("{other:?}"),
        }
    }

    fn written(reply: Reply) -> Value {
        let written = write(reply);
        let frame = written.expose_secret();
        assert_eq!(frame.last(), Some(&0), "ended by a NUL");
        atomos_json::from_slice(&frame[..frame.len() - 1]).expect("JSON")
    }

    /// The call a client writes: `method` of the interface, with
    /// `parameters`.
    fn sent(method: &str, parameters: &Value) -> Vec<u8> {
        let parameters = parameters.as_object().expect("an object").clone();
        message::Call::new(&format!("de.ts13.atomos.Login.{method}"), parameters).json()
    }

    /// Verifies: REQ-LOGIN-50. Technique: syntax. Oracle: specification (the interface's
    /// description, every method and parameter it takes).
    #[test]
    fn every_method_is_read_with_its_parameters() {
        let cases = [
            (
                r#"{"method":"de.ts13.atomos.Login.ListPeople"}"#,
                Method::ListPeople,
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.Begin","parameters":{"account":"alice"}}"#,
                Method::Begin {
                    account: Some("alice".to_owned()),
                },
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.Begin","parameters":{"account":null}}"#,
                Method::Begin { account: None },
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.Begin","parameters":{}}"#,
                Method::Begin { account: None },
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.Answer","parameters":{"answer":"secret"}}"#,
                Method::Answer {
                    answer: SecretString::from("secret"),
                },
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.Cancel"}"#,
                Method::Cancel,
            ),
            (
                r#"{"method":"de.ts13.atomos.Login.StartSession","parameters":{}}"#,
                Method::StartSession,
            ),
        ];
        for (text, method) in cases {
            assert_eq!(
                seen(&called(text)),
                seen(&Ok(Call {
                    method,
                    oneway: false
                })),
                "{text}"
            );
        }
        assert_eq!(
            seen(&called(
                r#"{"method":"de.ts13.atomos.Login.Cancel","oneway":true}"#
            )),
            seen(&Ok(Call {
                method: Method::Cancel,
                oneway: true
            }))
        );
        assert_eq!(
            seen(&called(
                r#"{"method":"de.ts13.atomos.Login.Answer","parameters":{"answer":"typed"}}"#
            )),
            "Answer(\"typed\"), oneway: false"
        );
    }

    /// Verifies: REQ-LOGIN-51. Technique: partition. Oracle: invariant (the typed text in
    /// no debugging form).
    ///
    /// Decision 0074: a secret is never printed. No debugging form of the
    /// call may contain the typed text -- zeroize 1.9.0's derived `Debug`
    /// printed it.
    #[test]
    fn a_typed_answer_is_never_printed_with_its_call() {
        let call = called(
            r#"{"method":"de.ts13.atomos.Login.Answer","parameters":{"answer":"hunter2-typed"}}"#,
        )
        .expect("read");
        for printed in [format!("{call:?}"), format!("{call:#?}")] {
            assert!(printed.contains("Answer"), "{printed}");
            assert!(!printed.contains("hunter2-typed"), "{printed}");
        }
    }

    /// Verifies: REQ-LOGIN-50, REQ-NAMESPACE-4. Technique: partition. Oracle: specification.
    #[test]
    fn the_service_interface_is_answered_as_varlink_answers_it() {
        let answered = |text: &str| match called(text) {
            Ok(Call {
                method: Method::Service(reply),
                ..
            }) => Some(reply),
            _ => None,
        };
        let info = answered(r#"{"method":"org.varlink.service.GetInfo"}"#).expect("answered");
        assert_eq!(info.error, None);
        assert_eq!(info.parameters["vendor"], "atomos");
        assert_eq!(info.parameters["product"], "atomos-login");
        assert_eq!(info.parameters["version"], atomos_version::STATED);
        assert_eq!(info.parameters["url"], "https://atomos.ts13.de");
        assert_eq!(
            info.parameters["interfaces"],
            json!(["org.varlink.service", "de.ts13.atomos.Login"])
        );
        let described = answered(
            r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"de.ts13.atomos.Login"}}"#,
        )
        .expect("answered");
        assert_eq!(described.parameters["description"], DESCRIPTION);
        assert!(DESCRIPTION.contains("interface de.ts13.atomos.Login\n"));
        let unknown = answered(
            r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"org.example"}}"#,
        )
        .expect("answered");
        assert_eq!(
            unknown,
            Failure::InterfaceNotFound("org.example".to_owned()).reply()
        );
        assert_eq!(
            answered(r#"{"method":"de.ts13.atomos.Login.Cancel"}"#),
            None
        );
    }

    /// Verifies: REQ-LOGIN-50. Technique: syntax. Oracle: specification.
    #[test]
    fn what_is_no_call_is_refused_whole() {
        for text in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"parameters":{}}"#,
            r#"{"method":1}"#,
            r#"{"method":"Cancel"}"#,
            r#"{"method":"de.ts13.atomos.Login.Cancel","extra":1}"#,
            r#"{"method":"de.ts13.atomos.Login.Cancel","parameters":[]}"#,
            r#"{"method":"de.ts13.atomos.Login.Cancel","oneway":"yes"}"#,
        ] {
            assert_eq!(called(text).err(), Some(Unreadable::Malformed), "{text}");
        }
    }

    /// Verifies: REQ-LOGIN-50. Technique: syntax, partition. Oracle: specification.
    #[test]
    fn a_call_the_daemon_does_not_take_is_answered_with_varlink_s_errors() {
        let refused = |text: &str, failure: Failure| {
            assert_eq!(
                called(text).err(),
                Some(Unreadable::Refused(failure)),
                "{text}"
            );
        };
        let invalid = |name: &str| Failure::InvalidParameter(name.to_owned());
        refused(
            r#"{"method":"de.ts13.atomos.Login.Cancel","upgrade":true}"#,
            invalid("upgrade"),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Cancel","more":true}"#,
            invalid("more"),
        );
        // Varlink's own interface, asked for more: its answer goes unsent.
        refused(
            r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"x"},"more":true}"#,
            invalid("more"),
        );
        refused(
            r#"{"method":"org.example.Cancel"}"#,
            Failure::InterfaceNotFound("org.example".to_owned()),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Unlock"}"#,
            Failure::MethodNotFound("de.ts13.atomos.Login.Unlock".to_owned()),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Begin","parameters":{"account":7}}"#,
            invalid("account"),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Answer","parameters":{}}"#,
            invalid("answer"),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Answer","parameters":{"answer":null}}"#,
            invalid("answer"),
        );
        refused(
            r#"{"method":"de.ts13.atomos.Login.Cancel","parameters":{"now":true}}"#,
            invalid("now"),
        );
    }

    #[test]
    fn every_reply_is_written_as_varlink_writes_it() {
        let person = Person {
            account: "alice".to_owned(),
            name: "Alice".to_owned(),
        };
        assert_eq!(
            written(Reply::People(vec![person])),
            json!({"parameters": {"people": [{"account": "alice", "name": "Alice"}]}})
        );
        let note = Note {
            kind: NoteKind::Information,
            text: "Welcome".to_owned(),
        };
        let step = Step {
            notes: vec![note.clone()],
            prompt: Some(Prompt {
                style: PromptStyle::Secret,
                text: "Password: ".to_owned(),
            }),
        };
        assert_eq!(
            written(Reply::Step(step)),
            json!({"parameters": {"step": {
                "notes": [{"kind": "information", "text": "Welcome"}],
                "prompt": {"style": "secret", "text": "Password: "},
            }}})
        );
        assert_eq!(
            written(Reply::Step(Step {
                notes: Vec::new(),
                prompt: None
            })),
            json!({"parameters": {"step": {"notes": []}}})
        );
        assert_eq!(written(Reply::Done), json!({"parameters": {}}));
        assert_eq!(
            written(Reply::Varlink(Failure::PermissionDenied.reply())),
            json!({"parameters": {}, "error": "org.varlink.service.PermissionDenied"})
        );
    }

    #[test]
    fn every_error_is_written_by_its_name_in_the_interface() {
        let cases = [
            (Error::NotPermitted, "NotPermitted", json!({})),
            (
                Error::NoSuchPerson {
                    account: "x".to_owned(),
                },
                "NoSuchPerson",
                json!({"account": "x"}),
            ),
            (
                Error::AuthenticationFailed {
                    notes: vec![Note {
                        kind: NoteKind::Error,
                        text: "no".to_owned(),
                    }],
                },
                "AuthenticationFailed",
                json!({"notes": [{"kind": "error", "text": "no"}]}),
            ),
            (
                Error::LockedOut { seconds: 9 },
                "LockedOut",
                json!({"seconds": 9}),
            ),
            (Error::Unavailable, "Unavailable", json!({})),
            (Error::NotAuthenticating, "NotAuthenticating", json!({})),
            (Error::NotAuthenticated, "NotAuthenticated", json!({})),
            (Error::SessionFailed, "SessionFailed", json!({})),
        ];
        let said = [
            "the caller may not ask this",
            "no person of this machine has the account \"x\"",
            "the authentication failed",
            "too many failed attempts; the next is taken in 9 s",
            "what the authentication needs could not be reached",
            "no authentication is under way",
            "the person is not authenticated",
            "systemd did not take the session's start",
        ];
        for ((error, name, parameters), said) in cases.into_iter().zip(said) {
            assert_eq!(error.to_string(), said);
            assert_eq!(
                written(Reply::Error(error)),
                json!({"error": format!("de.ts13.atomos.Login.{name}"), "parameters": parameters})
            );
        }
    }

    #[test]
    fn a_reply_written_is_one_varlink_reads() {
        let written = write(Reply::Error(Error::LockedOut { seconds: 3 }));
        let frame = written.expose_secret();
        let mut parameters = Map::new();
        parameters.insert("seconds".to_owned(), Value::from(3));
        assert_eq!(
            message::read(&frame[..frame.len() - 1]).ok(),
            Some(Message::Reply(message::Reply::failed(
                "de.ts13.atomos.Login.LockedOut",
                parameters
            )))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-LOGIN-50. Technique: property. Oracle: invariant (no panic).
        ///
        /// Whatever bytes come, they are read as a call or refused, and
        /// never more than that.
        #[test]
        fn any_frame_is_a_call_or_refused(frame in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let _ = read(&frame);
        }

        /// A call to Begin carries any account as it was written.
        #[test]
        fn any_account_is_carried_whole(account in "\\PC{0,40}") {
            let frame = sent("Begin", &json!({"account": account}));
            let read = read(&frame);
            proptest::prop_assert_eq!(
                seen(&read),
                seen(&Ok(Call { method: Method::Begin { account: Some(account) }, oneway: false }))
            );
        }
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name and its socket. Oracle: specification, decision 0319's names
    /// and the login page's PAM line.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(super::DEFINITION.name(), "de.ts13.atomos.Login");
        assert_eq!(super::INTERFACE, "de.ts13.atomos.Login");
        assert_eq!(super::SOCKET, "/run/atomos-login/de.ts13.atomos.Login");
    }
}
