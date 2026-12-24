// SPDX-License-Identifier: GPL-3.0-or-later

//! What the settings daemon asks of logind and of systemd on the system
//! bus, and what it reads of their answers and signals (decision 0215):
//! messages made and read, no connection of their own.
//!
//! - **Its session** is the person's graphical one, as logind's record of
//!   the person names it (`DISPLAY=`, read by `atomos-peer`'s one reader of
//!   logind's state, `atomos_peer::logind::display_of`, as
//!   `sd_uid_get_display(3)` reads it) -- the daemon runs as a user
//!   service, outside the session's scope, so `GetSessionByPID` of its own
//!   process names none --, and its object the path logind gives a session
//!   of that ID ([`session_path`]).
//! - **The panel's brightness** is set through the session's
//!   `SetBrightness`, which logind lets the session's owner call and
//!   writes to the backlight's file as root; the daemon needs no write
//!   access of its own to sysfs.
//! - **The session idle and locked**: `SetIdleHint` and `Lock` of its own
//!   session, which logind lets its owner call; the compositor locks on the
//!   `Lock` signal that follows.
//! - **The machine suspended**: the manager's `Suspend`, not interactive,
//!   which polkit grants the active session's person (logind's
//!   `org.freedesktop.login1.suspend`).
//! - **Inhibitors** are logind's, as the kit's inhibit API takes them (the
//!   operations lane's decision 0209, not yet landed): whenever the manager announces that
//!   its `BlockInhibited` changed, `ListInhibitors` says who holds which --
//!   the `idle` the person's own, the `sleep` anyone's ([`held`]).
//! - **The lid** is the manager's `LidClosed`, announced as it changes,
//!   and `Docked`, read when it does; the machine's virtualisation is
//!   systemd's `Virtualization`.
//! - **Only logind is believed** ([`heard`]): a signal counts where the
//!   unique name that holds `org.freedesktop.login1` now broadcast it --
//!   the bus says who that is (`GetNameOwner`) and when it changes
//!   (`NameOwnerChanged`, [`owner_rule`]), and no other peer can send as
//!   it or as the bus. The match rules already name logind's well-known
//!   name, so a bus delivers no stranger's broadcast; the daemon checks the
//!   sender itself all the same, as it cannot see whether the broker
//!   honours a rule, nor who held the name a moment before.

use atomos_dbus::connection::PROPERTIES;
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::value::{Array, Value};

/// The bus's own name: the sender of its signals, which no peer can send
/// as.
pub const BUS: &str = "org.freedesktop.DBus";

/// The bus's object.
const BUS_PATH: &str = "/org/freedesktop/DBus";

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: &str = "org.freedesktop.login1.Manager";

/// A session's interface.
pub const SESSION: &str = "org.freedesktop.login1.Session";

/// systemd's name on the system bus.
pub const SYSTEMD: &str = "org.freedesktop.systemd1";

/// systemd's manager.
pub const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";

/// systemd's manager's interface.
pub const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// The path below which logind serves each session, by its ID.
pub const SESSIONS_PATH: &str = "/org/freedesktop/login1/session";

/// A call of `member` of `interface` on logind's object at `path`, with
/// `body`.
///
/// # Errors
///
/// [`message::Error`] where `path` breaks its grammar.
pub fn call(
    path: &str,
    interface: &str,
    member: &str,
    body: Vec<Value>,
) -> Result<Message, message::Error> {
    Message::method_call(path, member)?
        .with_interface(interface)?
        .with_destination(LOGIND)?
        .with_body(body)
}

/// The object logind serves session `id` at: [`SESSIONS_PATH`] and the
/// ID as sd-bus escapes a label (`sd_bus_path_encode(3)`, systemd 263's
/// `bus_label_escape()` in `src/basic/bus-label.c`): every byte but an
/// ASCII letter, and but a digit after the first byte, as `_` and two
/// lowercase hexadecimal digits; the empty ID as `_`.
#[must_use]
pub fn session_path(id: &str) -> String {
    if id.is_empty() {
        return format!("{SESSIONS_PATH}/_");
    }
    let label: String = id
        .bytes()
        .enumerate()
        .map(|(index, byte)| {
            if byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit()) {
                char::from(byte).to_string()
            } else {
                format!("_{byte:02x}")
            }
        })
        .collect();
    format!("{SESSIONS_PATH}/{label}")
}

/// The session's `SetBrightness` of the backlight `name` to `level`.
///
/// # Errors
///
/// [`message::Error`] where `session` breaks a path's grammar.
pub fn set_brightness(session: &str, name: &str, level: u32) -> Result<Message, message::Error> {
    call(
        session,
        SESSION,
        "SetBrightness",
        vec!["backlight".into(), name.into(), level.into()],
    )
}

/// The session's `SetIdleHint`.
///
/// # Errors
///
/// As [`set_brightness`].
pub fn set_idle_hint(session: &str, idle: bool) -> Result<Message, message::Error> {
    call(session, SESSION, "SetIdleHint", vec![idle.into()])
}

/// The session's `Lock`.
///
/// # Errors
///
/// As [`set_brightness`].
pub fn lock(session: &str) -> Result<Message, message::Error> {
    call(session, SESSION, "Lock", Vec::new())
}

/// The manager's `Suspend`, not interactive.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn suspend() -> Result<Message, message::Error> {
    call(MANAGER_PATH, MANAGER, "Suspend", vec![false.into()])
}

/// The match rules the daemon asks the system bus for: the manager's and
/// its session's properties as they change, and the manager's
/// `PrepareForSleep`.
///
/// # Errors
///
/// [`matching::Error`] where `session` breaks a path's grammar.
pub fn rules(session: &str) -> Result<Vec<MatchRule>, matching::Error> {
    let changed = |path: &str| {
        MatchRule::new()
            .kind(Kind::Signal)
            .sender(LOGIND)?
            .interface(PROPERTIES)?
            .member("PropertiesChanged")?
            .path(path)
    };
    Ok(vec![
        changed(MANAGER_PATH)?,
        changed(session)?,
        MatchRule::new()
            .kind(Kind::Signal)
            .sender(LOGIND)?
            .interface(MANAGER)?
            .member("PrepareForSleep")?
            .path(MANAGER_PATH)?,
    ])
}

/// The bus's `NameOwnerChanged` of logind's name: who holds it from now
/// on, followed.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn owner_rule() -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS)?
        .interface(BUS)?
        .member("NameOwnerChanged")?
        .path(BUS_PATH)?
        .argument(0, LOGIND)
}

/// Whom a message on the system bus comes from, as the daemon heeds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// A broadcast of logind's: from the unique name that holds its name.
    Logind,
    /// The bus's word that logind's name is held by this unique name from
    /// now on, or by nobody.
    Owner(Option<String>),
    /// Anything else, which is never believed: a call, a signal sent to the
    /// daemon alone, or one from another sender.
    Other,
}

/// Whom `message` comes from, where `logind` is the unique name that
/// holds logind's name -- `None` while nobody does.
#[must_use]
pub fn heard(message: &Message, logind: Option<&str>) -> Heard {
    if message.kind() != Kind::Signal || message.destination().is_some() {
        return Heard::Other;
    }
    let sender = message.sender().map(|sender| -> &str { sender });
    let member = message.member().map(|member| -> &str { member });
    let body = message.body().unwrap_or_default();
    let named = body.first().and_then(Value::string);
    match (sender, member, named) {
        // Only the bus sends as the bus.
        (Some(BUS), Some("NameOwnerChanged"), Some(LOGIND)) => Heard::Owner(
            body.get(2)
                .and_then(Value::string)
                .filter(|owner| !owner.is_empty())
                .map(str::to_owned),
        ),
        (Some(sender), _, _) if Some(sender) == logind => Heard::Logind,
        _ => Heard::Other,
    }
}

/// The manager's `ListInhibitors`: every inhibitor, with who holds it.
///
/// # Errors
///
/// As [`suspend`].
pub fn list_inhibitors() -> Result<Message, message::Error> {
    call(MANAGER_PATH, MANAGER, "ListInhibitors", Vec::new())
}

/// What `inhibitors` -- `ListInhibitors`' answer, `a(ssssuu)`: what, who,
/// why, mode, uid and pid of each -- hold back for the person `uid`:
/// `idle`, by a block inhibitor of the person's own, and `sleep`, by a
/// block inhibitor of anyone's.
///
/// The idle is the person's: logind lets any process take an `idle`
/// inhibitor (polkit's `inhibit-block-idle` is `allow_any`), so another
/// person's login, or a service, would otherwise keep this session from
/// ever locking -- GNOME, too, honours only its own session's. A suspend
/// held back is the machine's, whoever holds it: it is not this person's
/// to override.
#[must_use]
pub fn held(inhibitors: &Value, uid: u32) -> (bool, bool) {
    let mut held = (false, false);
    for inhibitor in inhibitors.array().map_or_default(Array::items) {
        let Some([what, _, _, mode, holder, _]) = inhibitor.fields() else {
            continue;
        };
        if mode.string() != Some("block") {
            continue;
        }
        let words = what.string().unwrap_or_default();
        let names = |word: &str| words.split(':').any(|named| named == word);
        held.0 |= names("idle") && holder.uint32() == Some(uid);
        held.1 |= names("sleep");
    }
    held
}

/// What a signal of logind's tells the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// What block inhibitors hold back changed: who holds which is asked
    /// anew ([`held`]).
    Inhibitors,
    /// The lid closed, or opened.
    Lid(bool),
    /// The session became the active one, or stopped being it.
    Active(bool),
    /// The session was locked, or unlocked.
    Locked(bool),
    /// The machine is about to sleep, or woke.
    Sleeping(bool),
}

/// What `signal`, from logind, tells the daemon whose session is at
/// `session`: each property it knows that changed, in the order they came.
#[must_use]
pub fn told(signal: &Message, session: &str) -> Vec<Told> {
    let path = signal.path().map(|path| -> &str { path });
    let member = signal.member().map(|member| -> &str { member });
    let Ok(body) = signal.body() else {
        return Vec::new();
    };
    match (member, path) {
        (Some("PrepareForSleep"), Some(MANAGER_PATH)) => body
            .first()
            .and_then(Value::boolean)
            .map(Told::Sleeping)
            .into_iter()
            .collect(),
        (Some("PropertiesChanged"), Some(path)) => {
            let Some(changed) = body.get(1).and_then(Value::array) else {
                return Vec::new();
            };
            changed
                .items()
                .iter()
                .filter_map(|entry| {
                    let Value::DictEntry(entry) = entry else {
                        return None;
                    };
                    let name = entry.0.string()?;
                    let value = entry.1.variant()?;
                    property(path, session, name, value)
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// What the property `name` of the object at `path` being `value` tells.
fn property(path: &str, session: &str, name: &str, value: &Value) -> Option<Told> {
    match (path == MANAGER_PATH, path == session, name) {
        (true, _, "BlockInhibited") => value.string().map(|_| Told::Inhibitors),
        (true, _, "LidClosed") => value.boolean().map(Told::Lid),
        (_, true, "Active") => value.boolean().map(Told::Active),
        (_, true, "LockedHint") => value.boolean().map(Told::Locked),
        _ => None,
    }
}

/// Whether systemd's `Virtualization` property says the machine is
/// virtual: any word but the empty one bare metal has (or `none`, as
/// `systemd-detect-virt` prints it) -- a hypervisor's or a container's, as
/// GNOME reads it: a container suspends no machine of its own either.
#[must_use]
pub fn virtual_machine(word: &str) -> bool {
    !word.is_empty() && word != "none"
}

#[cfg(test)]
mod tests {
    //! The calls made, and what logind's signals tell, against the shapes
    //! logind's own introspection gives them (systemd 257).

    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{
        BUS, Heard, LOGIND, MANAGER_PATH, Told, heard, held, list_inhibitors, lock, owner_rule,
        rules, session_path, set_brightness, set_idle_hint, suspend, told, virtual_machine,
    };

    /// The session the tests' signals are about.
    const SESSION: &str = "/org/freedesktop/login1/session/_32";

    /// A `PropertiesChanged` from `path` with `changed`.
    fn changed(path: &str, changed: Vec<(&str, Value)>) -> Message {
        let entries = changed
            .into_iter()
            .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
            .collect();
        Message::signal(path, "org.freedesktop.DBus.Properties", "PropertiesChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    "org.freedesktop.login1.Manager".into(),
                    Array::dictionary(Type::String, Type::Variant, entries)
                        .expect("a dictionary")
                        .into(),
                    Array::new(Type::String, Vec::new())
                        .expect("an array")
                        .into(),
                ])
            })
            .expect("a signal")
    }

    #[test]
    fn the_calls_name_logind_s_objects_and_arguments() {
        let cases = [
            (
                set_brightness(SESSION, "intel_backlight", 900),
                SESSION,
                "SetBrightness",
                "ssu",
            ),
            (set_idle_hint(SESSION, true), SESSION, "SetIdleHint", "b"),
            (lock(SESSION), SESSION, "Lock", ""),
            (suspend(), MANAGER_PATH, "Suspend", "b"),
            (list_inhibitors(), MANAGER_PATH, "ListInhibitors", ""),
        ];
        for (call, path, member, signature) in cases {
            let call = call.expect("a call");
            assert_eq!(call.kind(), Kind::MethodCall);
            assert_eq!(call.path().map(|path| -> &str { path }), Some(path));
            assert_eq!(call.member().map(|member| -> &str { member }), Some(member));
            assert_eq!(
                call.destination().map(|name| -> &str { name }),
                Some("org.freedesktop.login1")
            );
            assert_eq!(call.signature().to_string(), signature);
        }
        assert_eq!(
            set_brightness(SESSION, "intel_backlight", 900)
                .expect("a call")
                .body()
                .expect("its body"),
            [
                Value::from("backlight"),
                "intel_backlight".into(),
                900_u32.into()
            ]
        );
        assert!(lock("no path").is_err());
    }

    // Requirement: the daemon's session object is the one logind serves
    // for the person's display session (roadmap M22.71; archreview-r17
    // R17-21). Technique: equivalence classes of an ID's bytes; oracle:
    // sd-bus's `bus_label_escape()` (systemd 263, src/basic/bus-label.c)
    // and logind's own paths, as `busctl` lists them.
    #[test]
    fn a_session_s_object_is_its_id_escaped_as_sd_bus_escapes_a_label() {
        assert_eq!(session_path("c1"), "/org/freedesktop/login1/session/c1");
        assert_eq!(session_path("1"), "/org/freedesktop/login1/session/_31");
        assert_eq!(session_path("12"), "/org/freedesktop/login1/session/_312");
        assert_eq!(session_path(""), "/org/freedesktop/login1/session/_");
        assert_eq!(
            session_path("a-b.c"),
            "/org/freedesktop/login1/session/a_2db_2ec"
        );
        // Each is a path D-Bus takes.
        for id in ["c1", "1", "", "a-b.c", "\u{e9}"] {
            assert!(
                atomos_dbus::names::ObjectPath::read(&session_path(id)).is_ok(),
                "{id:?}"
            );
        }
        assert_eq!(
            session_path("\u{e9}"),
            "/org/freedesktop/login1/session/_c3_a9"
        );
    }

    /// `ListInhibitors`' answer of `inhibitors`: what, mode and uid each.
    fn listed(inhibitors: &[(&str, &str, u32)]) -> Value {
        let element = Type::Struct(vec![
            Type::String,
            Type::String,
            Type::String,
            Type::String,
            Type::Uint32,
            Type::Uint32,
        ]);
        let items = inhibitors
            .iter()
            .map(|(what, mode, uid)| {
                Value::Struct(vec![
                    (*what).into(),
                    "who".into(),
                    "why".into(),
                    (*mode).into(),
                    (*uid).into(),
                    7_u32.into(),
                ])
            })
            .collect();
        Array::new(element, items).expect("an array").into()
    }

    #[test]
    fn the_idle_held_is_the_person_s_and_the_sleep_anyone_s() {
        assert_eq!(held(&listed(&[]), 1000), (false, false));
        assert_eq!(
            held(&listed(&[("idle:sleep", "block", 1000)]), 1000),
            (true, true)
        );
        // Another person's or a service's idle inhibitor holds nothing of
        // this session back; their sleep inhibitor holds the machine's.
        assert_eq!(held(&listed(&[("idle", "block", 0)]), 1000), (false, false));
        assert_eq!(
            held(&listed(&[("idle:sleep", "block", 1001)]), 1000),
            (false, true)
        );
        assert_eq!(
            held(&listed(&[("shutdown:sleep", "block", 0)]), 1000),
            (false, true)
        );
        // A delay holds nothing back; a word is whole.
        assert_eq!(
            held(&listed(&[("idle:sleep", "delay", 1000)]), 1000),
            (false, false)
        );
        assert_eq!(
            held(&listed(&[("idler:sleepy", "block", 1000)]), 1000),
            (false, false)
        );
        // An answer of another shape holds nothing back.
        assert_eq!(held(&Value::from("idle"), 1000), (false, false));
        let short = Array::new(
            Type::Struct(vec![Type::String, Type::String]),
            vec![Value::Struct(vec!["idle".into(), "block".into()])],
        )
        .expect("an array");
        assert_eq!(held(&short.into(), 1000), (false, false));
    }

    #[test]
    fn a_properties_change_tells_each_property_the_daemon_follows() {
        let signal = changed(
            MANAGER_PATH,
            vec![
                ("BlockInhibited", "idle:sleep".into()),
                ("LidClosed", true.into()),
                ("Docked", true.into()),
                ("BlockInhibited", 7_u32.into()),
            ],
        );
        assert_eq!(told(&signal, SESSION), [Told::Inhibitors, Told::Lid(true)]);
        let signal = changed(
            SESSION,
            vec![
                ("Active", false.into()),
                ("LockedHint", true.into()),
                ("LidClosed", false.into()),
            ],
        );
        assert_eq!(
            told(&signal, SESSION),
            [Told::Active(false), Told::Locked(true)]
        );
        let other = changed(
            "/org/freedesktop/login1/session/_33",
            vec![("Active", true.into())],
        );
        assert_eq!(told(&other, SESSION), []);
    }

    #[test]
    fn prepare_for_sleep_tells_the_sleep_and_the_wake() {
        let signal = |body: Vec<Value>| {
            Message::signal(
                MANAGER_PATH,
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
            )
            .and_then(|signal| signal.with_body(body))
            .expect("a signal")
        };
        assert_eq!(
            told(&signal(vec![true.into()]), SESSION),
            [Told::Sleeping(true)]
        );
        assert_eq!(
            told(&signal(vec![false.into()]), SESSION),
            [Told::Sleeping(false)]
        );
        assert_eq!(told(&signal(vec!["yes".into()]), SESSION), []);
        let other = Message::signal(MANAGER_PATH, "org.freedesktop.login1.Manager", "SessionNew")
            .and_then(|signal| signal.with_body(vec!["c2".into()]))
            .expect("a signal");
        assert_eq!(told(&other, SESSION), []);
        let malformed = Message::signal(
            MANAGER_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .and_then(|signal| signal.with_body(vec!["x".into()]))
        .expect("a signal");
        assert_eq!(told(&malformed, SESSION), []);
        let entry_less = Message::signal(
            MANAGER_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .and_then(|signal| {
            signal.with_body(vec![
                "x".into(),
                Array::new(Type::String, vec!["LidClosed".into()])
                    .expect("an array")
                    .into(),
            ])
        })
        .expect("a signal");
        assert_eq!(told(&entry_less, SESSION), []);
        // A body that does not read: the string's terminating NUL, the
        // body's last byte, made a letter.
        let mut bytes = signal(vec!["x".into()])
            .encode(std::num::NonZeroU32::MIN)
            .expect("encoded");
        let last = bytes.len() - 1;
        bytes[last] = b'x';
        let broken = Message::read(&bytes).expect("the header reads");
        assert!(broken.body().is_err());
        assert_eq!(told(&broken, SESSION), []);
    }

    #[test]
    fn the_rules_follow_the_manager_the_session_and_the_sleep() {
        let rules: Vec<String> = rules(SESSION)
            .expect("rules")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(rules.len(), 3);
        assert!(
            rules[0].contains("path='/org/freedesktop/login1'"),
            "{}",
            rules[0]
        );
        assert!(rules[1].contains(SESSION), "{}", rules[1]);
        assert!(
            rules[2].contains("member='PrepareForSleep'"),
            "{}",
            rules[2]
        );
        assert!(super::rules("bad path").is_err());
        assert_eq!(
            owner_rule().expect("a rule").to_string(),
            "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/freedesktop/DBus',arg0='org.freedesktop.login1'"
        );
    }

    /// The bus's `NameOwnerChanged` of `name`, from `old` to `new`, as
    /// `sender` sent it.
    fn owner_changed(sender: &str, name: &str, old: &str, new: &str) -> Message {
        Message::signal("/org/freedesktop/DBus", BUS, "NameOwnerChanged")
            .and_then(|signal| signal.with_sender(sender))
            .and_then(|signal| signal.with_body(vec![name.into(), old.into(), new.into()]))
            .expect("a signal")
    }

    #[test]
    fn only_the_holder_of_logind_s_name_is_heard_and_the_bus_says_who_it_is() {
        let lid = || changed(MANAGER_PATH, vec![("LidClosed", true.into())]);
        let from = |sender: &str| lid().with_sender(sender).expect("a sender");
        // logind's broadcast, from the name that holds logind's name.
        assert_eq!(heard(&from(":1.4"), Some(":1.4")), Heard::Logind);
        // The same words from anybody else, from nobody, or while nobody
        // holds logind's name: not heard.
        assert_eq!(heard(&from(":1.9"), Some(":1.4")), Heard::Other);
        assert_eq!(heard(&lid(), Some(":1.4")), Heard::Other);
        assert_eq!(heard(&from(":1.4"), None), Heard::Other);
        // logind's own, sent to the daemon alone, or no signal at all.
        let addressed = from(":1.4").with_destination(":1.7").expect("addressed");
        assert_eq!(heard(&addressed, Some(":1.4")), Heard::Other);
        let call = Message::method_call(MANAGER_PATH, "LidClosed")
            .and_then(|call| call.with_sender(":1.4"))
            .expect("a call");
        assert_eq!(call.kind(), Kind::MethodCall);
        assert_eq!(heard(&call, Some(":1.4")), Heard::Other);
        // The bus's word that logind's name moved, or is let go of.
        assert_eq!(
            heard(&owner_changed(BUS, LOGIND, ":1.4", ":1.12"), Some(":1.4")),
            Heard::Owner(Some(":1.12".to_owned()))
        );
        assert_eq!(
            heard(&owner_changed(BUS, LOGIND, ":1.4", ""), Some(":1.4")),
            Heard::Owner(None)
        );
        // Of another name, or said by a peer that is not the bus: not heard.
        assert_eq!(
            heard(
                &owner_changed(BUS, "org.example.Other", "", ":1.9"),
                Some(":1.4")
            ),
            Heard::Other
        );
        assert_eq!(
            heard(&owner_changed(":1.9", LOGIND, ":1.4", ":1.9"), Some(":1.4")),
            Heard::Other
        );
    }

    #[test]
    fn a_hypervisor_or_a_container_is_virtual_and_bare_metal_is_not() {
        for machine in [
            "kvm",
            "qemu",
            "microsoft",
            "vmware",
            "oracle",
            "lxc",
            "systemd-nspawn",
        ] {
            assert!(virtual_machine(machine), "{machine}");
        }
        for not in ["", "none"] {
            assert!(!virtual_machine(not), "{not}");
        }
    }
}
