// SPDX-License-Identifier: Apache-2.0

//! Whether the person's session is the one at its seat's screen: only then
//! does the policy take a sound card or a camera, or keep anything that
//! records open -- what WirePlumber's `module-logind` does for its devices
//! --, so that a session away from the screen records no room it is not
//! at; what it plays plays on (REQ-MEDIAPOLICY-23). logind gives the
//! person at the screen the cards' devices (`uaccess`) and takes them from
//! the others; the policy follows the same word.
//!
//! The person's session is logind's `Display` of the person's user, as
//! gnome-settings-daemon and atomos's session manager find it: the policy
//! runs in the person's session slice, outside the session's scope, so
//! `GetSessionByPID` of its own process names none. Its `Active` says
//! whether the seat shows it, and logind says each change of either as a
//! `PropertiesChanged` signal, which the policy believes only from the
//! unique name that holds logind's (`told`): any client of the system bus
//! may send a signal of that shape.
//!
//! Messages made and read here; the connection is the program's.

use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: ReverseDomainName = freedesktop("org.freedesktop.login1.Manager");

/// A user's interface.
pub const USER: ReverseDomainName = freedesktop("org.freedesktop.login1.User");

/// A session's interface.
pub const SESSION: ReverseDomainName = freedesktop("org.freedesktop.login1.Session");

/// The path logind names where there is no session.
const NO_SESSION: &str = "/";

/// `name`, one of freedesktop.org's: an interface of logind's.
const fn freedesktop(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::FreeDesktop, name)
}

/// The manager's `GetUser` of the person `uid`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn user(uid: u32) -> Result<Message, message::Error> {
    Message::method_call(MANAGER_PATH, "GetUser")?
        .with_interface(MANAGER)?
        .with_destination(LOGIND)?
        .with_body(vec![uid.into()])
}

/// The path of the person's graphical session, out of the user's `Display`
/// property's value, `(so)`: none where the person has none.
#[must_use]
pub fn display(value: &Value) -> Option<String> {
    let path = value.fields()?.get(1)?.object_path()?.to_string();
    (path != NO_SESSION).then_some(path)
}

/// The person's user's path, as logind answers `GetUser`: none where the
/// answer holds none.
#[must_use]
pub fn user_of(answer: &Message) -> Option<String> {
    answer
        .body()
        .ok()?
        .first()?
        .object_path()
        .map(ToString::to_string)
}

/// What logind says of the seat, as the policy hears it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// The person's session is shown at its seat, or not.
    Active(bool),
    /// The person's graphical session may be another: `Display` is to be
    /// read again.
    Display,
    /// logind's name changed hands: everything is to be read again, from
    /// the new holder, whose unique name this is (none: nobody holds it).
    Logind(Option<String>),
}

/// What the signal `signal` says, where `logind` is the unique name that
/// holds logind's, `user` the person's user's path and `session` the
/// person's session's: nothing for a signal of anyone else, or of another
/// user or session.
#[must_use]
pub fn told(
    signal: &Message,
    logind: Option<&str>,
    user: &str,
    session: Option<&str>,
) -> Option<Heard> {
    if signal.kind() != Kind::Signal {
        return None;
    }
    let sender = signal.sender().map(ToString::to_string);
    let path = signal.path().map(ToString::to_string);
    let member = signal.member().map(ToString::to_string);
    let (sender, path, member) = (sender.as_deref(), path.as_deref(), member.as_deref());
    let body = signal.body().ok()?;
    // Who holds logind's name is the bus's own word, and no other
    // sender's: anyone on the bus may send a signal to the policy.
    if member == Some("NameOwnerChanged") && path == Some(BUS_PATH) {
        if sender != Some(BUS.word()) {
            return None;
        }
        let fields: Vec<&str> = body.iter().filter_map(Value::string).collect();
        return match fields.as_slice() {
            [name, _, owner] if *name == LOGIND => Some(Heard::Logind(
                (!owner.is_empty()).then(|| (*owner).to_owned()),
            )),
            _ => None,
        };
    }
    if sender.is_none() || sender != logind || member != Some("PropertiesChanged") {
        return None;
    }
    let changed = body.get(1)?.array()?;
    let named = |wanted: &str| changed.entry(wanted).and_then(Value::variant);
    if path == Some(user) && named("Display").is_some() {
        return Some(Heard::Display);
    }
    if path.is_some() && path == session {
        return named("Active").and_then(Value::boolean).map(Heard::Active);
    }
    None
}

/// The rules the policy asks the bus for: the properties of logind's users
/// and sessions as they change, and who holds logind's name.
///
/// # Errors
///
/// None in practice: every name in them is fixed.
pub fn rules() -> Result<Vec<MatchRule>, matching::Error> {
    let signal = || MatchRule::new().kind(Kind::Signal);
    Ok(vec![
        signal()
            .sender(LOGIND)?
            .interface(PROPERTIES.word())?
            .member("PropertiesChanged")?
            .path_namespace(MANAGER_PATH)?,
        signal()
            .sender(BUS.word())?
            .interface(BUS.word())?
            .member("NameOwnerChanged")?
            .path(BUS_PATH)?
            .argument(0, LOGIND)?,
    ])
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{BUS, BUS_PATH, PROPERTIES};
    use atomos_dbus::value::{Array, Value};

    use super::{Heard, LOGIND, SESSION, USER, display, freedesktop, rules, told, user, user_of};

    /// The object path `path`.
    fn object(path: &str) -> Value {
        ObjectPath::read(path).expect("a path").into()
    }

    const LOGIND_UNIQUE: &str = ":1.7";
    const USER_PATH: &str = "/org/freedesktop/login1/user/_1000";
    const SESSION_PATH: &str = "/org/freedesktop/login1/session/_32";

    /// logind's `PropertiesChanged` of `interface` at `path` with
    /// `changed`, sent by `sender`.
    fn changed(
        sender: &str,
        path: &str,
        interface: &str,
        changed: Vec<(String, Value)>,
    ) -> Message {
        Message::signal(path, PROPERTIES, "PropertiesChanged")
            .expect("a signal's names")
            .with_sender(sender)
            .expect("a unique name")
            .with_body(vec![
                interface.into(),
                Array::variant_dictionary(changed).into(),
                Array::new(Type::String, Vec::new())
                    .expect("strings")
                    .into(),
            ])
            .expect("a body")
    }

    /// Verifies: REQ-MEDIAPOLICY-12, REQ-MEDIAPOLICY-1. Technique: partition, a
    /// signal of logind, of another sender, of another session. Oracle:
    /// specification.
    #[test]
    fn the_session_s_activity_is_heard_from_logind_alone() {
        let active = changed(
            LOGIND_UNIQUE,
            SESSION_PATH,
            SESSION.word(),
            vec![("Active".to_owned(), false.into())],
        );
        assert_eq!(
            told(&active, Some(LOGIND_UNIQUE), USER_PATH, Some(SESSION_PATH)),
            Some(Heard::Active(false))
        );
        assert_eq!(
            told(&active, Some(":1.99"), USER_PATH, Some(SESSION_PATH)),
            None,
            "a signal of logind's shape from anyone else"
        );
        assert_eq!(told(&active, None, USER_PATH, Some(SESSION_PATH)), None);
        assert_eq!(
            told(
                &active,
                Some(LOGIND_UNIQUE),
                USER_PATH,
                Some("/org/freedesktop/login1/session/_1")
            ),
            None,
            "another session's"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: state transition, the user's
    /// display changed. Oracle: specification.
    #[test]
    fn the_user_s_display_changed_asks_for_it_again() {
        let display = changed(
            LOGIND_UNIQUE,
            USER_PATH,
            USER.word(),
            vec![(
                "Display".to_owned(),
                Value::Struct(vec!["32".into(), object(SESSION_PATH)]),
            )],
        );
        assert_eq!(
            told(&display, Some(LOGIND_UNIQUE), USER_PATH, None),
            Some(Heard::Display)
        );
        let other = changed(
            LOGIND_UNIQUE,
            USER_PATH,
            USER.word(),
            vec![("State".to_owned(), "active".into())],
        );
        assert_eq!(told(&other, Some(LOGIND_UNIQUE), USER_PATH, None), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-12. Technique: state transition, logind's name
    /// owned anew and lost, said by the bus and forged by another sender.
    /// Oracle: specification.
    #[test]
    fn logind_s_name_changing_hands_is_heard() {
        let moved = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .expect("a signal's names")
            .with_sender(BUS.word())
            .expect("the bus's name")
            .with_body(vec![LOGIND.into(), LOGIND_UNIQUE.into(), ":1.8".into()])
            .expect("a body");
        assert_eq!(
            told(&moved, Some(LOGIND_UNIQUE), USER_PATH, None),
            Some(Heard::Logind(Some(":1.8".to_owned())))
        );
        let gone = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .expect("a signal's names")
            .with_sender(BUS.word())
            .expect("the bus's name")
            .with_body(vec![LOGIND.into(), LOGIND_UNIQUE.into(), "".into()])
            .expect("a body");
        assert_eq!(
            told(&gone, None, USER_PATH, None),
            Some(Heard::Logind(None))
        );
        let other = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .expect("a signal's names")
            .with_sender(BUS.word())
            .expect("the bus's name")
            .with_body(vec!["org.example".into(), "".into(), ":1.9".into()])
            .expect("a body");
        assert_eq!(told(&other, None, USER_PATH, None), None);
        // The same words from anyone but the bus, or from no sender, are
        // not believed.
        for sender in [Some(":1.666"), None] {
            let forged =
                Message::signal(BUS_PATH, BUS, "NameOwnerChanged").expect("a signal's names");
            let forged = match sender {
                Some(sender) => forged.with_sender(sender).expect("a unique name"),
                None => forged,
            }
            .with_body(vec![LOGIND.into(), "".into(), ":1.666".into()])
            .expect("a body");
            assert_eq!(
                told(&forged, Some(LOGIND_UNIQUE), USER_PATH, None),
                None,
                "{sender:?}"
            );
        }
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, a display, none, and
    /// a value of another type. Oracle: specification.
    #[test]
    fn the_display_is_read_out_of_its_pair_and_none_is_none() {
        let some = Value::Struct(vec!["32".into(), object(SESSION_PATH)]);
        assert_eq!(display(&some).as_deref(), Some(SESSION_PATH));
        let none = Value::Struct(vec!["".into(), object("/")]);
        assert_eq!(display(&none), None);
        assert_eq!(display(&Value::from(true)), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-1. Technique: partition, each call and rule.
    /// Oracle: specification, logind's interface.
    #[test]
    fn the_calls_and_rules_are_logind_s() {
        let call = user(1000).expect("fixed names");
        assert_eq!(
            call.member().map(ToString::to_string).as_deref(),
            Some("GetUser")
        );
        assert_eq!(
            call.destination().map(ToString::to_string).as_deref(),
            Some(LOGIND)
        );
        assert_eq!(rules().expect("fixed names").len(), 2);
        assert_eq!(user_of(&call), None, "a call holds no user");
        let answer = Message::signal(USER_PATH, PROPERTIES, "Answer")
            .expect("names")
            .with_body(vec![object(USER_PATH)])
            .expect("a body");
        assert_eq!(user_of(&answer).as_deref(), Some(USER_PATH));
        let empty = Message::signal(USER_PATH, PROPERTIES, "Answer").expect("names");
        assert_eq!(user_of(&empty), None, "an answer of nothing");
        let worded = empty.with_body(vec!["a word".into()]).expect("a body");
        assert_eq!(user_of(&worded), None, "an answer of no path");
        assert_eq!(
            freedesktop("org.freedesktop.login1.Seat").word(),
            "org.freedesktop.login1.Seat"
        );
        assert_eq!(
            told(&call, Some(LOGIND_UNIQUE), USER_PATH, Some(SESSION_PATH)),
            None,
            "a call is no signal"
        );
    }
}
