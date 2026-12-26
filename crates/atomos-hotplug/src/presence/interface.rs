// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Hotplug.Presence` (its description is
//! `data/de.ts13.atomos.Hotplug.Presence.varlink`): what the relay tells
//! the service of logind (roadmap M4.176), the one writer of a call
//! ([`Told::call`]) and the one reader of what reaches the service
//! ([`read`], and [`called`] for a call already read) -- and the one
//! call of the sleep's unit, [`sleep`], which asks the service for the
//! round of the sleep before the machine sleeps.
//!
//! Every call is read into a closed, typed [`Called`], every value bounded,
//! before the service acts on it: a message is at most [`LONGEST`] bytes;
//! a seat's name and a session's class, type and state printable ASCII of
//! at most [`WORD`] bytes, never empty; a session's path an object path of
//! logind's sessions (the D-Bus Specification, "Valid Object Paths") of at
//! most [`PATH`] bytes -- the latch keeps a file named by it, so a path is
//! never `.`, `..` or anything with a `-`, which the latch writes a `/` as;
//! at most [`HEARD`] things heard, each with the one field its kind takes;
//! a count of signals lost at least one. A parameter the method does not
//! take, one missing, or one of another type refuses the call with
//! `org.varlink.service.InvalidParameter` naming it; a method the interface
//! does not have, with `MethodNotFound`, and one of another interface's
//! with `InterfaceNotFound`; a call that asks for more than one reply or
//! to upgrade the connection, with `MethodNotImplemented`, as each method
//! gives one reply and keeps Varlink.

use std::num::NonZeroU64;

use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::{Failure, Interface};
use serde_json::{Map, Value, json};

use super::{Heard, Session};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Hotplug", "Presence"),
    include_str!(concat!(
        "../../data/",
        atomos_namespace::reverse_domain!("Hotplug", "Presence"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its method that tells what logind says, the relay's.
pub const TELL: &str = concat!(
    atomos_namespace::reverse_domain!("Hotplug", "Presence"),
    ".Tell"
);

/// Its method that asks for the round of the sleep, the sleep's unit's.
pub const SLEEP: &str = concat!(
    atomos_namespace::reverse_domain!("Hotplug", "Presence"),
    ".Sleep"
);

/// What a call asks of the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    /// The relay's: what logind says.
    Tell(Told),
    /// The sleep's unit's: the machine goes to sleep now, every device
    /// decided by it before the answer.
    Sleep,
}

/// The call that asks the service for the round of the sleep.
#[must_use]
pub fn sleep() -> Call {
    Call::new(SLEEP, Map::new())
}

/// The directory of the service's runtime directory the socket is in,
/// below it, `/run` its root's: a directory of its own, so that the
/// relay's unit is shown it, and through it the socket the service binds
/// again at each start, and nothing else of what the service keeps.
pub const DIRECTORY: &str = "atomos-hotplug/relay";

/// The socket, below `/run`: the interface's name in [`DIRECTORY`].
pub const SOCKET: &str = concat!(
    "atomos-hotplug/relay/",
    atomos_namespace::reverse_domain!("Hotplug", "Presence")
);

/// The longest message the service reads, NUL not counted: [`HEARD`]
/// things heard, each with a session's path, and the state beside them.
pub const LONGEST: usize = 128 * 1024;

/// The most things heard one call tells.
pub const HEARD: usize = 256;

/// The longest seat's name, class, type or state, in bytes.
pub const WORD: usize = 64;

/// The longest session's path, in bytes.
pub const PATH: usize = 255;

/// The most signals one loss counts: Varlink's `int`, 64 bits signed.
pub const LOST: u64 = i64::MAX.unsigned_abs();

/// Where logind keeps its sessions' objects, with the `/` that ends it.
pub const SESSIONS: &str = "/org/freedesktop/login1/session/";

/// One call of the relay's: the seat's state in full, and what logind
/// said since the last call answered, in the order it said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// The seat.
    pub seat: String,
    /// Its active session; none where it has none.
    pub session: Option<Session>,
    /// Whether the machine is going to sleep.
    pub sleeping: bool,
    /// What logind said, in order.
    pub heard: Vec<Heard>,
}

impl Told {
    /// The call that tells it.
    #[must_use]
    pub fn call(&self) -> Call {
        let mut parameters = Map::new();
        parameters.insert("seat".to_owned(), json!(self.seat));
        if let Some(session) = &self.session {
            parameters.insert(
                "session".to_owned(),
                json!({
                    "path": session.path,
                    "class": session.class,
                    "type": session.kind,
                    "remote": session.remote,
                    "state": session.state,
                    "locked": session.locked,
                }),
            );
        }
        parameters.insert("sleeping".to_owned(), json!(self.sleeping));
        parameters.insert(
            "heard".to_owned(),
            Value::Array(self.heard.iter().map(said).collect()),
        );
        Call::new(TELL, parameters)
    }
}

/// One thing heard, as the interface says it.
fn said(heard: &Heard) -> Value {
    match heard {
        Heard::Lock(path) => json!({ "what": "lock", "session": path }),
        Heard::LockedHint(path, true) => json!({ "what": "locked", "session": path }),
        Heard::LockedHint(path, false) => json!({ "what": "unlocked", "session": path }),
        Heard::Sleep(true) => json!({ "what": "sleep" }),
        Heard::Sleep(false) => json!({ "what": "wake" }),
        // Varlink's int is 64 bits signed: a count beyond it is as many.
        Heard::Lost(count) => json!({ "what": "lost", "count": count.get().min(LOST) }),
    }
}

/// Why a message is no call the service takes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is no Varlink message.
    #[error("the message is no Varlink message")]
    Message(#[source] message::Error),
    /// It is a reply, where calls are answered.
    #[error("a reply came where calls are answered")]
    Reply,
    /// It is a call the service refuses.
    #[error("the call is refused: {0}")]
    Refused(Failure),
}

/// Read one message's bytes, its NUL taken off, into what it tells.
///
/// # Errors
///
/// [`Error`], as the message is no Varlink message, a reply, or a call the
/// service refuses.
pub fn read(input: &[u8]) -> Result<Called, Error> {
    match message::read(input).map_err(Error::Message)? {
        Message::Call(call) => called(&call).map_err(Error::Refused),
        Message::Reply(_) => Err(Error::Reply),
    }
}

/// What `call` tells.
///
/// # Errors
///
/// The [`Failure`] it is answered with.
pub fn called(call: &Call) -> Result<Called, Failure> {
    let Some((interface, method)) = message::split(&call.method) else {
        return Err(Failure::MethodNotFound(call.method.clone()));
    };
    match (interface, method) {
        (INTERFACE, "Tell" | "Sleep") if call.more || call.upgrade => {
            Err(Failure::MethodNotImplemented(call.method.clone()))
        }
        (INTERFACE, "Tell") => told(&call.parameters).map(Called::Tell),
        (INTERFACE, "Sleep") => only(&call.parameters, &[], "").map(|()| Called::Sleep),
        (INTERFACE, _) => Err(Failure::MethodNotFound(call.method.clone())),
        _ => Err(Failure::InterfaceNotFound(interface.to_owned())),
    }
}

/// The parameter `name` refused.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// Refuse a parameter of `fields` none of `taken` names, as `within`'s.
fn only(fields: &Map<String, Value>, taken: &[&str], within: &str) -> Result<(), Failure> {
    match fields.keys().find(|key| !taken.contains(&key.as_str())) {
        Some(key) => Err(invalid(&format!("{within}{key}"))),
        None => Ok(()),
    }
}

/// `Tell`'s parameters.
fn told(parameters: &Map<String, Value>) -> Result<Told, Failure> {
    only(parameters, &["seat", "session", "sleeping", "heard"], "")?;
    let seat = word(parameters.get("seat")).ok_or_else(|| invalid("seat"))?;
    let session = match parameters.get("session") {
        None | Some(Value::Null) => None,
        Some(Value::Object(fields)) => Some(session(fields)?),
        Some(_) => return Err(invalid("session")),
    };
    let sleeping = parameters
        .get("sleeping")
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid("sleeping"))?;
    let heard = parameters
        .get("heard")
        .and_then(Value::as_array)
        .filter(|heard| heard.len() <= HEARD)
        .ok_or_else(|| invalid("heard"))?
        .iter()
        .map(|each| {
            each.as_object()
                .ok_or_else(|| invalid("heard"))
                .and_then(heard)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Told {
        seat,
        session,
        sleeping,
        heard,
    })
}

/// A session's fields.
fn session(fields: &Map<String, Value>) -> Result<Session, Failure> {
    only(
        fields,
        &["path", "class", "type", "remote", "state", "locked"],
        "session.",
    )?;
    let text =
        |name: &str| word(fields.get(name)).ok_or_else(|| invalid(&format!("session.{name}")));
    let truth = |name: &str| {
        fields
            .get(name)
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid(&format!("session.{name}")))
    };
    Ok(Session {
        path: path(fields.get("path")).ok_or_else(|| invalid("session.path"))?,
        class: text("class")?,
        kind: text("type")?,
        remote: truth("remote")?,
        state: text("state")?,
        locked: truth("locked")?,
    })
}

/// One thing heard: its kind, and the one field the kind takes.
fn heard(fields: &Map<String, Value>) -> Result<Heard, Failure> {
    only(fields, &["what", "session", "count"], "heard.")?;
    let what = fields
        .get("what")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("heard.what"))?;
    let session = || {
        if fields.contains_key("count") {
            return Err(invalid("heard.count"));
        }
        path(fields.get("session")).ok_or_else(|| invalid("heard.session"))
    };
    let neither = || match ["session", "count"]
        .into_iter()
        .find(|name| fields.contains_key(*name))
    {
        Some(name) => Err(invalid(&format!("heard.{name}"))),
        None => Ok(()),
    };
    match what {
        "lock" => session().map(Heard::Lock),
        "locked" => session().map(|path| Heard::LockedHint(path, true)),
        "unlocked" => session().map(|path| Heard::LockedHint(path, false)),
        "sleep" => neither().map(|()| Heard::Sleep(true)),
        "wake" => neither().map(|()| Heard::Sleep(false)),
        "lost" => {
            if fields.contains_key("session") {
                return Err(invalid("heard.session"));
            }
            fields
                .get("count")
                .and_then(Value::as_u64)
                .filter(|count| *count <= LOST)
                .and_then(NonZeroU64::new)
                .map(Heard::Lost)
                .ok_or_else(|| invalid("heard.count"))
        }
        _ => Err(invalid("heard.what")),
    }
}

/// A word of at most [`WORD`] printable ASCII bytes, never empty.
fn word(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|word| {
            !word.is_empty()
                && word.len() <= WORD
                && word.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(str::to_owned)
}

/// A session's object path: below [`SESSIONS`], each element one or more
/// of `[A-Za-z0-9_]` (the D-Bus Specification, "Valid Object Paths"), at
/// most [`PATH`] bytes.
fn path(value: Option<&Value>) -> Option<String> {
    let path = value.and_then(Value::as_str)?;
    let below = path.strip_prefix(SESSIONS)?;
    let valid = path.len() <= PATH
        && below.split('/').all(|element| {
            !element.is_empty()
                && element
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
    valid.then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use atomos_varlink::service::Failure;
    use proptest::prelude::*;
    use serde_json::json;

    use super::{
        Called, DEFINITION, Error, HEARD, Heard, INTERFACE, LONGEST, LOST, PATH, SLEEP, Session,
        TELL, Told, WORD, called, read, sleep,
    };

    const SESSION: &str = "/org/freedesktop/login1/session/c1";

    fn session(locked: bool) -> Session {
        Session {
            path: SESSION.to_owned(),
            class: "user".to_owned(),
            kind: "wayland".to_owned(),
            remote: false,
            state: "active".to_owned(),
            locked,
        }
    }

    /// Every kind of thing heard, once.
    fn everything() -> Vec<Heard> {
        vec![
            Heard::Lock(SESSION.to_owned()),
            Heard::LockedHint(SESSION.to_owned(), true),
            Heard::LockedHint(SESSION.to_owned(), false),
            Heard::Sleep(true),
            Heard::Sleep(false),
            Heard::Lost(NonZeroU64::MIN),
        ]
    }

    /// `parameters` as a call's bytes, refused or read.
    fn refused(parameters: &serde_json::Value) -> Failure {
        let call = json!({ "method": TELL, "parameters": parameters }).to_string();
        match read(call.as_bytes()) {
            Err(Error::Refused(failure)) => failure,
            other => panic!("{parameters} not refused: {other:?}"),
        }
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: round trip over every
    /// partition of the state -- a session or none, each kind of thing
    /// heard. Oracle: the interface's description: what the relay's call
    /// says is what the service reads.
    #[test]
    fn what_the_relay_tells_is_what_the_service_reads() {
        for told in [
            Told {
                seat: "seat0".to_owned(),
                session: Some(session(true)),
                sleeping: true,
                heard: everything(),
            },
            Told {
                seat: "seat0".to_owned(),
                session: None,
                sleeping: false,
                heard: Vec::new(),
            },
        ] {
            let call = told.call();
            assert_eq!(call.method, TELL);
            assert_eq!(read(&call.json()[..]).expect("read"), Called::Tell(told));
        }
        assert_eq!(INTERFACE, "de.ts13.atomos.Hotplug.Presence");
        assert!(DEFINITION.description().contains("method Tell("));
    }

    /// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-132. Technique: round
    /// trip, and partition of its parameters -- none, one. Oracle: the
    /// interface's description: `Sleep` takes nothing, and a parameter it
    /// does not take is refused by its name.
    #[test]
    fn the_sleep_s_call_is_read_and_takes_nothing() {
        let call = sleep();
        assert_eq!(call.method, SLEEP);
        assert_eq!(read(&call.json()[..]).expect("read"), Called::Sleep);
        assert!(DEFINITION.description().contains("method Sleep() -> ()"));
        let given = json!({ "method": SLEEP, "parameters": { "seat": "seat0" } }).to_string();
        match read(given.as_bytes()) {
            Err(Error::Refused(failure)) => {
                assert_eq!(failure, Failure::InvalidParameter("seat".to_owned()));
            }
            other => panic!("{other:?}"),
        }
        let more = json!({ "method": SLEEP, "more": true }).to_string();
        match read(more.as_bytes()) {
            Err(Error::Refused(failure)) => {
                assert_eq!(failure, Failure::MethodNotImplemented(SLEEP.to_owned()));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: partition of what is no call
    /// the service takes -- another method, another interface, a reply, no
    /// message, a call asking for more replies or to upgrade. Oracle: the
    /// Varlink specification's errors of the service interface.
    #[test]
    fn what_is_no_tell_is_refused_by_the_service_interface_s_errors() {
        let base = || {
            json!({
                "method": TELL,
                "parameters": { "seat": "seat0", "sleeping": false, "heard": [] }
            })
        };
        let mut more = base();
        more["more"] = json!(true);
        let mut upgrade = base();
        upgrade["upgrade"] = json!(true);
        for (call, failure) in [
            (
                json!({ "method": "de.ts13.atomos.Hotplug.Presence.Ask" }),
                Failure::MethodNotFound("de.ts13.atomos.Hotplug.Presence.Ask".to_owned()),
            ),
            (
                json!({ "method": "de.ts13.atomos.Location.Uses" }),
                Failure::InterfaceNotFound("de.ts13.atomos.Location".to_owned()),
            ),
            (more, Failure::MethodNotImplemented(TELL.to_owned())),
            (upgrade, Failure::MethodNotImplemented(TELL.to_owned())),
        ] {
            let bytes = call.to_string();
            match read(bytes.as_bytes()) {
                Err(Error::Refused(refused)) => assert_eq!(refused, failure, "{call}"),
                other => panic!("{call}: {other:?}"),
            }
        }
        let tell = atomos_varlink::message::Call::new("Tell", serde_json::Map::new());
        assert_eq!(
            called(&tell),
            Err(Failure::MethodNotFound("Tell".to_owned()))
        );
        assert!(matches!(read(b"{\"parameters\":{}}"), Err(Error::Reply)));
        assert!(matches!(read(b"not json"), Err(Error::Message(_))));
    }

    /// A call's parameters telling `seat0`'s person's session, changed
    /// by `change`.
    fn told(change: impl FnOnce(&mut serde_json::Value)) -> serde_json::Value {
        let mut parameters = json!({
            "seat": "seat0",
            "session": {
                "path": SESSION, "class": "user", "type": "wayland",
                "remote": false, "state": "active", "locked": false
            },
            "sleeping": false,
            "heard": []
        });
        change(&mut parameters);
        parameters
    }

    /// Whether `parameters` are read, as a call's bytes.
    fn accepted(parameters: &serde_json::Value) -> bool {
        let call = json!({ "method": TELL, "parameters": parameters }).to_string();
        call.len() <= LONGEST && read(call.as_bytes()).is_ok()
    }

    /// Each of `cases` refused by the parameter it names.
    fn each_refused(cases: Vec<(serde_json::Value, &str)>) {
        for (parameters, named) in cases {
            assert_eq!(
                refused(&parameters),
                Failure::InvalidParameter(named.to_owned()),
                "{parameters}"
            );
        }
    }

    /// The longest path a session may have.
    fn deepest() -> String {
        format!("{SESSION}{}", "x".repeat(PATH - SESSION.len()))
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: boundary values -- each
    /// bound at its edge. Oracle: the interface's bounds: what is at a
    /// bound is read.
    #[test]
    fn each_parameter_at_its_bound_is_read() {
        let longest = "s".repeat(WORD);
        assert!(
            accepted(&told(|p| p["seat"] = json!(&longest))),
            "a seat of {WORD} bytes"
        );
        let deepest = deepest();
        assert!(
            accepted(&told(|p| p["session"]["path"] = json!(&deepest))),
            "a path of {PATH} bytes"
        );
        let most: Vec<serde_json::Value> = (0..HEARD).map(|_| json!({ "what": "sleep" })).collect();
        assert!(
            accepted(&told(|p| p["heard"] = json!(&most))),
            "{HEARD} heard"
        );
        let most = json!([{ "what": "lost", "count": LOST }]);
        assert!(
            accepted(&told(|p| p["heard"] = most.clone())),
            "a loss of {LOST}"
        );
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: boundary values one beyond
    /// each bound, and partition of the call's own parameters' wrong
    /// shapes. Oracle: the interface's bounds, each refusal naming the
    /// parameter.
    #[test]
    fn each_parameter_of_the_call_out_of_its_bounds_is_refused_by_its_name() {
        let over = "s".repeat(WORD + 1);
        let too_many: Vec<serde_json::Value> =
            (0..=HEARD).map(|_| json!({ "what": "sleep" })).collect();
        each_refused(vec![
            (told(|p| p["seat"] = json!(&over)), "seat"),
            (told(|p| p["seat"] = json!("")), "seat"),
            (told(|p| p["seat"] = json!("seat 0")), "seat"),
            (told(|p| p["seat"] = json!(0)), "seat"),
            (
                told(|p| {
                    if let Some(fields) = p.as_object_mut() {
                        fields.remove("seat");
                    }
                }),
                "seat",
            ),
            (told(|p| p["sleeping"] = json!("no")), "sleeping"),
            (told(|p| p["heard"] = json!({})), "heard"),
            (told(|p| p["heard"] = json!(&too_many)), "heard"),
            (told(|p| p["heard"] = json!([7])), "heard"),
            (told(|p| p["session"] = json!("c1")), "session"),
            (told(|p| p["other"] = json!(1)), "other"),
        ]);
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: boundary values one beyond
    /// each bound, and partition of the session's fields' wrong shapes --
    /// a path outside logind's sessions, empty, or with elements a file's
    /// name may not have. Oracle: the interface's bounds, each refusal
    /// naming the field.
    #[test]
    fn each_field_of_the_session_out_of_its_bounds_is_refused_by_its_name() {
        let over = "s".repeat(WORD + 1);
        let too_deep = format!("{}x", deepest());
        let mut cases: Vec<(serde_json::Value, &str)> = [
            too_deep.as_str(),
            "/org/freedesktop/login1/user/self",
            "/org/freedesktop/login1/session/",
            "/org/freedesktop/login1/session/c-1",
            "/org/freedesktop/login1/session/c1//x",
            "/org/freedesktop/login1/session/..",
        ]
        .into_iter()
        .map(|path| (told(|p| p["session"]["path"] = json!(path)), "session.path"))
        .collect();
        cases.extend([
            (told(|p| p["session"]["class"] = json!("")), "session.class"),
            (
                told(|p| p["session"]["type"] = json!(&over)),
                "session.type",
            ),
            (
                told(|p| p["session"]["state"] = json!(true)),
                "session.state",
            ),
            (
                told(|p| p["session"]["remote"] = json!("no")),
                "session.remote",
            ),
            (
                told(|p| p["session"]["locked"] = json!(0)),
                "session.locked",
            ),
            (
                told(|p| p["session"]["seat"] = json!("seat0")),
                "session.seat",
            ),
        ]);
        each_refused(cases);
    }

    /// Verifies: REQ-PERIPHERAL-132. Technique: partition of what is heard
    /// by its kind and the fields each kind takes, and boundary values of
    /// a loss's count. Oracle: the interface's description: a lock or a
    /// hint names its session, a loss counts at least one, and nothing
    /// else is taken; each refusal names the field.
    #[test]
    fn each_thing_heard_out_of_its_shape_is_refused_by_its_name() {
        let cases = [
            (json!({ "what": "lock" }), "heard.session"),
            (
                json!({ "what": "lock", "session": SESSION, "count": 1 }),
                "heard.count",
            ),
            (
                json!({ "what": "sleep", "session": SESSION }),
                "heard.session",
            ),
            (json!({ "what": "wake", "count": 1 }), "heard.count"),
            (json!({ "what": "lost" }), "heard.count"),
            (json!({ "what": "lost", "count": 0 }), "heard.count"),
            (json!({ "what": "lost", "count": -1 }), "heard.count"),
            (json!({ "what": "lost", "count": LOST + 1 }), "heard.count"),
            (
                json!({ "what": "lost", "count": 1, "session": SESSION }),
                "heard.session",
            ),
            (
                json!({ "what": "unlock", "session": SESSION }),
                "heard.what",
            ),
            (json!({ "session": SESSION }), "heard.what"),
            (json!({ "what": "sleep", "when": 1 }), "heard.when"),
        ];
        each_refused(
            cases
                .into_iter()
                .map(|(heard, named)| (told(|p| p["heard"] = json!([heard])), named))
                .collect(),
        );
    }

    fn heard_strategy() -> impl Strategy<Value = Heard> {
        let path = "[A-Za-z0-9_]{1,16}(/[A-Za-z0-9_]{1,8}){0,2}"
            .prop_map(|below| format!("/org/freedesktop/login1/session/{below}"));
        prop_oneof![
            path.clone().prop_map(Heard::Lock),
            (path, any::<bool>()).prop_map(|(path, locked)| Heard::LockedHint(path, locked)),
            any::<bool>().prop_map(Heard::Sleep),
            (1..=LOST)
                .prop_map(|count| Heard::Lost(NonZeroU64::new(count).unwrap_or(NonZeroU64::MIN))),
        ]
    }

    fn word_strategy() -> impl Strategy<Value = String> {
        "[!-~]{1,64}"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-132. Technique: property. Oracle:
        /// invariant -- every state the relay may tell, within the bounds,
        /// is read back as it was told, in at most the longest message.
        #[test]
        fn every_state_within_the_bounds_is_read_as_it_was_told(
            seat in word_strategy(),
            session in proptest::option::of((
                word_strategy(), word_strategy(), any::<bool>(), word_strategy(), any::<bool>(),
            )),
            sleeping in any::<bool>(),
            heard in proptest::collection::vec(heard_strategy(), 0..=HEARD),
        ) {
            let told = Told {
                seat,
                session: session.map(|(class, kind, remote, state, locked)| Session {
                    path: SESSION.to_owned(),
                    class,
                    kind,
                    remote,
                    state,
                    locked,
                }),
                sleeping,
                heard,
            };
            let bytes = told.call().json();
            prop_assert!(bytes.len() <= LONGEST, "{} bytes", bytes.len());
            prop_assert_eq!(read(&bytes).expect("read"), Called::Tell(told));
        }
    }
}
