// SPDX-License-Identifier: Apache-2.0

//! One Varlink message, as the protocol defines it (varlink.org, "Protocol"):
//! a JSON object -- a call, naming the method it calls, or a reply to one
//! -- which the stream ends with a NUL byte. [`read`] reads one, without
//! its NUL, and refuses what the protocol does not define: a field it does
//! not know, a field of another type, a name that is no interface's and
//! method's. A call's and a reply's `json` write one.
//!
//! Its fields are the protocol's and nothing else: a call has `method`,
//! `parameters`, `oneway`, `more` and `upgrade`; a reply `parameters`,
//! `continues` and `error`. A message with a `method` is a call; one
//! without, a reply.

use atomos_json::{Map, Value};
use atomos_secret::{Buffer, Zeroize as _};
use serde::Deserialize as _;

/// A call: the method called, its parameters, and how it is to be
/// answered.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Call {
    /// The method, by its interface's name and its own:
    /// `org.varlink.service.GetInfo`.
    pub method: String,
    /// Its parameters, an object.
    pub parameters: Map<String, Value>,
    /// Whether no reply is wanted.
    pub oneway: bool,
    /// Whether further replies are wanted, each a reply that `continues`
    /// but the last.
    pub more: bool,
    /// Whether the connection is to carry another protocol once the reply
    /// is sent.
    pub upgrade: bool,
}

/// A reply: parameters, or an error with its parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reply {
    /// Its parameters, an object: the method's results, or the error's.
    pub parameters: Map<String, Value>,
    /// Whether another reply to the same call follows.
    pub continues: bool,
    /// The error, by its interface's name and its own, where the call
    /// failed.
    pub error: Option<String>,
}

/// A message: a call or a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A call.
    Call(Call),
    /// A reply.
    Reply(Reply),
}

atomos_error::error! {
    /// Why a message could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// It is not JSON: where its reading stopped, and nothing of what was
        /// read, which may be a secret -- an answer a person typed (§6).
        #[error("the message is not JSON: its reading stopped at line {line}, column {column}")]
        Malformed {
            /// The line, counted from one.
            line: usize,
            /// The column, counted from one.
            column: usize,
        },
        /// It is JSON, and no object.
        #[error("the message is JSON, but no object")]
        NoObject,
        /// It has a field the protocol does not define for its kind.
        #[error("the {kind} has a field Varlink does not define: {field:?}")]
        Unknown {
            /// A call or a reply.
            kind: &'static str,
            /// The field.
            field: String,
        },
        /// A field of the protocol's holds another type than the protocol's.
        #[error("the message's field {0} is not {1}")]
        Mistyped(&'static str, &'static str),
        /// A name is no interface's name and member's.
        #[error("{0:?} is no interface's name followed by a member's")]
        Name(String),
    }
}

/// Whether `component` is one part of an interface's name between its
/// dots: a letter, then letters, digits and dashes, ending in no dash.
fn is_component(component: &str) -> bool {
    let mut characters = component.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && component
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        && !component.ends_with('-')
}

/// Whether `name` is an interface's name: two components or more,
/// joined by dots (`org.varlink.service`).
#[must_use]
pub fn is_interface(name: &str) -> bool {
    name.split('.').count() >= 2 && name.split('.').all(is_component)
}

/// Whether `name` is a member's name -- a method's, an error's, a type's:
/// a capital letter, then letters and digits (`GetInfo`).
#[must_use]
pub fn is_member(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
}

/// The interface and the member `name` joins, where it is an interface's
/// name, a dot and a member's.
#[must_use]
pub fn split(name: &str) -> Option<(&str, &str)> {
    let (interface, member) = name.rsplit_once('.')?;
    (is_interface(interface) && is_member(member)).then_some((interface, member))
}

/// The boolean field `field` of `object`, false where it is not there.
fn flag(object: &Map<String, Value>, field: &'static str) -> Result<bool, Error> {
    match object.get(field) {
        None => Ok(false),
        Some(Value::Bool(set)) => Ok(*set),
        Some(_) => Err(Error::Mistyped(field, "a boolean")),
    }
}

/// The parameters of `object`, empty where it has none; what stands in
/// their place where it is no object, wiped.
fn parameters(object: &mut Map<String, Value>) -> Result<Map<String, Value>, Error> {
    match object.remove("parameters") {
        None => Ok(Map::new()),
        Some(Value::Object(parameters)) => Ok(parameters),
        Some(other) => {
            wiped(other);
            Err(Error::Mistyped("parameters", "an object"))
        }
    }
}

/// `value` dropped with every text in it -- each string, each key of an
/// object -- wiped first, so that nothing of it is left in memory given
/// back: for what a message carried that may be a secret, a password a
/// person typed, and that is not kept.
pub fn wiped(value: Value) {
    texts(value, &mut |mut text| text.zeroize());
}

/// Every text `value` holds -- each string, each key of an object --
/// handed to `each` as it is taken out, the value dropped around them.
fn texts(value: Value, each: &mut dyn FnMut(String)) {
    match value {
        Value::String(text) => each(text),
        Value::Array(values) => {
            for value in values {
                texts(value, each);
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                each(key);
                texts(value, each);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A name `object` holds in `field`, checked to be an interface's and a
/// member's.
fn name(object: &Map<String, Value>, field: &'static str) -> Result<Option<String>, Error> {
    match object.get(field) {
        None => Ok(None),
        Some(Value::String(name)) if split(name).is_some() => Ok(Some(name.clone())),
        Some(Value::String(name)) => Err(Error::Name(name.clone())),
        Some(_) => Err(Error::Mistyped(field, "a string")),
    }
}

/// The first field of `object` that is not one of `known`.
fn unknown(object: &Map<String, Value>, known: &[&str], kind: &'static str) -> Result<(), Error> {
    match object.keys().find(|field| !known.contains(&field.as_str())) {
        Some(field) => Err(Error::Unknown {
            kind,
            field: field.clone(),
        }),
        None => Ok(()),
    }
}

/// One message, without the NUL that ends it on the stream.
///
/// Whatever of it is not handed on -- a message refused whole, the fields
/// of its envelope -- is [`wiped`] as it goes: a message may carry a
/// secret. What atomos-json leaves itself stays unwiped: what it had read
/// where the bytes are no JSON, the scratch it unescapes a text with
/// escapes into, the value of a member named twice, which the second
/// replaces, and the pieces of the input its vectorised search for an
/// error's line leaves on the stack (roadmap M3.104 is its carrier).
///
/// # Errors
///
/// [`Error`], naming what the protocol does not define.
pub fn read(input: &[u8]) -> Result<Message, Error> {
    let malformed = |error: atomos_json::Error| Error::Malformed {
        line: error.line(),
        column: error.column(),
    };
    let mut reader = atomos_json::Deserializer::from_slice(input);
    let value = Value::deserialize(&mut reader).map_err(malformed)?;
    // What follows the value: none but white space.
    if let Err(error) = reader.end() {
        wiped(value);
        return Err(malformed(error));
    }
    let Value::Object(mut object) = value else {
        wiped(value);
        return Err(Error::NoObject);
    };
    let read = message(&mut object);
    wiped(Value::Object(object));
    read
}

/// The message `object` holds, its parameters taken out of it.
fn message(object: &mut Map<String, Value>) -> Result<Message, Error> {
    if let Some(method) = name(object, "method")? {
        unknown(
            object,
            &["method", "parameters", "oneway", "more", "upgrade"],
            "call",
        )?;
        return Ok(Message::Call(Call {
            method,
            oneway: flag(object, "oneway")?,
            more: flag(object, "more")?,
            upgrade: flag(object, "upgrade")?,
            parameters: parameters(object)?,
        }));
    }
    unknown(object, &["parameters", "continues", "error"], "reply")?;
    Ok(Message::Reply(Reply {
        error: name(object, "error")?,
        continues: flag(object, "continues")?,
        parameters: parameters(object)?,
    }))
}

/// `object` written as JSON: a map of strings to values cannot fail to be.
fn written(object: Map<String, Value>) -> Vec<u8> {
    Value::Object(object).to_string().into_bytes()
}

impl Call {
    /// A call of `method` with `parameters`, answered once.
    #[must_use]
    pub fn new(method: &str, parameters: Map<String, Value>) -> Self {
        Self {
            method: method.to_owned(),
            parameters,
            ..Self::default()
        }
    }

    /// The call as the wire carries it, without its NUL: the flags only
    /// where they are set.
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let mut object = Map::new();
        object.insert("method".to_owned(), Value::String(self.method.clone()));
        object.insert(
            "parameters".to_owned(),
            Value::Object(self.parameters.clone()),
        );
        for (field, set) in [
            ("oneway", self.oneway),
            ("more", self.more),
            ("upgrade", self.upgrade),
        ] {
            if set {
                object.insert(field.to_owned(), Value::Bool(true));
            }
        }
        written(object)
    }
}

/// The call of `method` with one string parameter, `name`, that is a
/// secret -- a password a person typed -- as the wire carries it, without
/// its NUL.
///
/// It is written straight into secret memory, wiped when it goes, made
/// from the start exactly as large as it and the NUL a connection ends it
/// with ([`crate::connection::Connection::send_secret`]), so that it never
/// moves and holds no more secret memory than it needs: each string as
/// JSON escapes it (`escaped`). Room for the longest escape of every byte
/// (`\u001f`, six) held a 4 MiB answer in 24 MiB, three times the
/// memory-lock limit (coverage of 2026-12-27). [`Call::json`] would hold
/// the secret in an `atomos-json` value and in a string of its own,
/// neither ever wiped.
#[must_use]
pub fn secret_call(method: &str, name: &str, secret: &str) -> Buffer {
    let exact = [method, name, secret]
        .iter()
        .fold(SECRET_CALL_FRAME + 1, |sum, text| {
            sum.saturating_add(escaped(text))
        });
    let mut kept = Buffer::with_capacity(exact);
    let frame = &mut kept;
    frame.extend_from_slice(b"{\"method\":");
    // A string is always written: atomos-json fails only for a map key that
    // is no string, and secret memory takes every write.
    drop(atomos_json::to_writer(&mut *frame, method));
    frame.extend_from_slice(b",\"parameters\":{");
    drop(atomos_json::to_writer(&mut *frame, name));
    frame.push(b':');
    drop(atomos_json::to_writer(&mut *frame, secret));
    frame.extend_from_slice(b"}}");
    kept
}

/// The bytes of a [`secret_call`] around its three strings:
/// `{"method":,"parameters":{:}}`, 28; the strings' quotes are
/// [`escaped`]'s.
const SECRET_CALL_FRAME: usize = 28;

/// How many bytes `text` is as a JSON string, as `atomos-json` writes it:
/// its two quotes, and each byte as itself but for the quote and the
/// backslash and the control characters below 0x20 -- two bytes for `\"`,
/// `\\` and the five with a short escape (`\b`, `\t`, `\n`, `\f`, `\r`),
/// six for the rest (`\u001f`).
fn escaped(text: &str) -> usize {
    text.bytes().fold(2, |sum, byte| {
        sum.saturating_add(match byte {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d => 2,
            0x00..=0x1f => 6,
            _ => 1,
        })
    })
}

impl Reply {
    /// A reply with `parameters`, the last to its call.
    #[must_use]
    pub fn new(parameters: Map<String, Value>) -> Self {
        Self {
            parameters,
            ..Self::default()
        }
    }

    /// The error `error`, with `parameters`.
    #[must_use]
    pub fn failed(error: &str, parameters: Map<String, Value>) -> Self {
        Self {
            parameters,
            continues: false,
            error: Some(error.to_owned()),
        }
    }

    /// The reply as the wire carries it, without its NUL: `continues` only
    /// where it is set, the error only where there is one.
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        let mut object = Map::new();
        object.insert(
            "parameters".to_owned(),
            Value::Object(self.parameters.clone()),
        );
        if self.continues {
            object.insert("continues".to_owned(), Value::Bool(true));
        }
        if let Some(error) = &self.error {
            object.insert("error".to_owned(), Value::String(error.clone()));
        }
        written(object)
    }

    /// The reply as [`Reply::json`] writes it, and the NUL a connection
    /// ends it with, written straight into secret memory and wiped when it
    /// goes: for a reply that may say back what a caller sent -- the
    /// interface it asked for, which may be a password sent in its place.
    /// [`Reply::json`] would copy the reply's texts into a value of its own
    /// and write them into a vector that leaves each smaller one it grew
    /// out of unwiped. Grown, secret memory moves into larger secret memory
    /// and wipes what it left; most replies fit the room it is made with.
    #[must_use]
    pub fn secret_frame(&self) -> Buffer {
        let mut frame = Buffer::with_capacity(SECRET_REPLY_ROOM);
        // The members in the order `json` writes them, its map's: by name.
        frame.push(b'{');
        if self.continues {
            frame.extend_from_slice(b"\"continues\":true,");
        }
        // A string and an object of strings' names are always written:
        // atomos-json fails only for a map key that is no string, and secret
        // memory takes every write.
        if let Some(error) = &self.error {
            frame.extend_from_slice(b"\"error\":");
            drop(atomos_json::to_writer(&mut frame, error));
            frame.push(b',');
        }
        frame.extend_from_slice(b"\"parameters\":");
        drop(atomos_json::to_writer(&mut frame, &self.parameters));
        frame.extend_from_slice(b"}\0");
        frame
    }
}

/// The room a [`Reply::secret_frame`] is made with: a step, an error and
/// most of Varlink's own replies, within one cut of a shared region of
/// secret memory.
const SECRET_REPLY_ROOM: usize = 256;

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};

    use super::{Call, Error, Message, Reply, is_interface, is_member, read, secret_call, split};

    fn object(value: Value) -> Map<String, Value> {
        atomos_json::from_value(value).expect("an object")
    }

    #[test]
    fn a_call_is_read_with_its_flags_and_parameters() {
        let message =
            read(br#"{"method":"org.example.Thing.Get","parameters":{"a":1},"more":true}"#)
                .expect("a call");
        assert_eq!(
            message,
            Message::Call(Call {
                method: "org.example.Thing.Get".to_owned(),
                parameters: object(json!({"a": 1})),
                oneway: false,
                more: true,
                upgrade: false,
            })
        );
    }

    #[test]
    fn a_call_and_a_reply_read_back_as_themselves() {
        let mut call = Call::new("org.varlink.service.GetInfo", object(json!({"x": [1, 2]})));
        call.oneway = true;
        call.upgrade = true;
        call.more = true;
        assert_eq!(
            read(&call.json()).expect("read back"),
            Message::Call(call.clone())
        );
        let mut reply = Reply::failed(
            "org.varlink.service.InvalidParameter",
            object(json!({"parameter": "x"})),
        );
        reply.continues = true;
        assert_eq!(
            read(&reply.json()).expect("read back"),
            Message::Reply(reply)
        );
        let plain = Reply::new(Map::new());
        assert_eq!(plain.json(), br#"{"parameters":{}}"#);
        assert_eq!(
            Call::new("a.b.C", Map::new()).json(),
            br#"{"method":"a.b.C","parameters":{}}"#
        );
    }

    #[test]
    fn a_reply_without_parameters_has_none() {
        assert_eq!(
            read(br#"{"continues":false}"#).expect("a reply"),
            Message::Reply(Reply::default())
        );
    }

    #[test]
    fn what_the_protocol_does_not_define_is_refused_by_name() {
        let refused = |input: &[u8]| read(input).expect_err("refused").to_string();
        assert_eq!(refused(b"[1]"), "the message is JSON, but no object");
        assert_eq!(
            refused(b"{"),
            "the message is not JSON: its reading stopped at line 1, column 1"
        );
        // What was read is not said: an answer cut short stays unsaid.
        let cut =
            refused(br#"{"method":"de.ts13.atomos.Login.Answer","parameters":{"answer":"hunter2"#);
        assert!(!cut.contains("hunter2"), "{cut}");
        assert_eq!(
            refused(br#"{"method":"a.b.C","continues":true}"#),
            r#"the call has a field Varlink does not define: "continues""#
        );
        assert_eq!(
            refused(br#"{"parameters":{},"method2":1}"#),
            r#"the reply has a field Varlink does not define: "method2""#
        );
        assert_eq!(
            refused(br#"{"method":"a.b.C","more":1}"#),
            "the message's field more is not a boolean"
        );
        assert_eq!(
            refused(br#"{"method":"a.b.C","parameters":[]}"#),
            "the message's field parameters is not an object"
        );
        assert_eq!(
            refused(br#"{"method":1}"#),
            "the message's field method is not a string"
        );
        assert_eq!(
            refused(br#"{"method":"nodot"}"#),
            r#""nodot" is no interface's name followed by a member's"#
        );
        assert_eq!(
            refused(br#"{"error":"a.b.lower"}"#),
            r#""a.b.lower" is no interface's name followed by a member's"#
        );
        assert!(matches!(read(b"1"), Err(Error::NoObject)));
        // A message is the whole of what came: bytes after it refuse it,
        // white space alone does not.
        assert_eq!(
            refused(b"{} x"),
            "the message is not JSON: its reading stopped at line 1, column 4"
        );
        assert!(read(b"{\"parameters\":{}} \n").is_ok());
    }

    /// Every text a value holds is handed over to be wiped -- each string
    /// at any depth, each key of every object -- and nothing else
    /// (equivalence partitioning over JSON's kinds; the oracle is the
    /// texts the value was written with).
    #[test]
    fn every_text_a_value_holds_is_handed_over_to_be_wiped() {
        let value = json!({
            "answer": "secret",
            "nested": [null, true, 1.5, "deep", {"key": ["deeper"]}],
        });
        let mut handed = Vec::new();
        super::texts(value, &mut |text| handed.push(text));
        handed.sort();
        assert_eq!(
            handed,
            ["answer", "deep", "deeper", "key", "nested", "secret"]
        );
    }

    #[test]
    fn names_are_held_to_the_protocol_s_grammar() {
        assert!(is_interface("org.varlink.service"));
        assert!(is_interface("de.ts13.atomos.NetworkManager"));
        assert!(is_interface("io.systemd.a-b"));
        assert!(!is_interface("org"));
        assert!(!is_interface("org..x"));
        assert!(!is_interface("org.1x"));
        assert!(!is_interface("org.x-"));
        assert!(!is_interface("org.x_y"));
        assert!(is_member("GetInfo"));
        assert!(is_member("V2"));
        assert!(!is_member("getInfo"));
        assert!(!is_member(""));
        assert!(!is_member("Get-Info"));
        assert_eq!(
            split("org.varlink.service.GetInfo"),
            Some(("org.varlink.service", "GetInfo"))
        );
        assert_eq!(split("GetInfo"), None);
        assert_eq!(split("org.GetInfo"), None);
    }

    #[test]
    fn a_secret_call_reads_back_as_the_call_with_its_secret_escaped() {
        for secret in [
            "right",
            "",
            "quote \" and \\ and \u{1f} and \u{e9}\u{301}",
            "\u{10ffff}",
        ] {
            let frame = secret_call("io.example.Login.Answer", "answer", secret);
            let written = frame.expose_secret();
            assert_eq!(
                read(written).expect("a call"),
                Message::Call(Call::new(
                    "io.example.Login.Answer",
                    object(json!({"answer": secret}))
                )),
                "{secret:?}"
            );
        }
    }

    /// Requirement: a secret call's frame is made at its length and the
    /// NUL's, and never moves. Technique: partition -- bytes written as
    /// themselves, the two-byte escapes, the six-byte ones, and every byte
    /// below 0x80. Oracle: `atomos-json`'s own writing of the same string.
    #[test]
    fn a_secret_call_is_made_exactly_as_long_as_it_and_its_nul() {
        let every: String = (0_u8..0x80).map(char::from).collect();
        for secret in [
            "right".to_owned(),
            "\u{1}".repeat(1000),
            "\"\\\u{8}\t\n\u{c}\r".to_owned(),
            "\u{e9}\u{10ffff}".to_owned(),
            every,
        ] {
            let frame = secret_call("io.example.Login.Answer", "answer", &secret);
            let json = atomos_json::to_string(&secret).expect("a string");
            assert_eq!(super::escaped(&secret), json.len(), "{secret:?}");
            assert_eq!(frame.len(), 63 + json.len() - 2, "{secret:?}");
            assert_eq!(frame.capacity(), frame.len() + 1, "{secret:?}");
        }
    }
}
