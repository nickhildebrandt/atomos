// SPDX-License-Identifier: GPL-3.0-or-later

//! logind and systemd played on the test's system bus, as systemd 257
//! answers: the person's user and graphical session, the properties the
//! daemon reads, the calls it makes -- `SetBrightness` written to the
//! backlight's file, as logind writes it -- and the signals the test has
//! them send.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use atomos_dbus::connection::QUEUED_BYTES;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use super::bus::Bus;
use super::peer::{Peer, Reply};

/// The person's user, as logind names it.
pub(crate) const USER: &str = "/org/freedesktop/login1/user/_1000";

/// The person's graphical session, as logind names it.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/c1";

/// logind's manager.
pub(crate) const MANAGER: &str = "/org/freedesktop/login1";

/// The error a refusal is.
pub(crate) const DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// What the played logind and systemd say.
#[derive(Clone)]
pub(crate) struct Said {
    /// The user's `Display`: the session's path, or `/` for none.
    pub(crate) display: &'static str,
    /// systemd's `Virtualization`; `None` refuses it.
    pub(crate) virtualisation: Option<&'static str>,
    /// The manager's block inhibitors, as `ListInhibitors` lists them:
    /// what each holds back, and whose it is.
    pub(crate) inhibitors: Arc<Mutex<Vec<(String, u32)>>>,
    /// The manager's `Docked`.
    pub(crate) docked: Arc<AtomicBool>,
    /// The manager's `LidClosed`.
    pub(crate) lid_closed: Arc<AtomicBool>,
    /// Whether `LidClosed` is answered with a string, not a boolean.
    pub(crate) lid_garbled: bool,
    /// The session's `Active`.
    pub(crate) active: bool,
    /// The session's `LockedHint`.
    pub(crate) locked: bool,
    /// The members and properties refused.
    pub(crate) refused: Vec<&'static str>,
    /// Where `SetBrightness` writes, as the kernel lists backlights.
    pub(crate) backlights: PathBuf,
    /// What is lost when the next `SetBrightness` is answered behind a
    /// flood -- a unicast signal to the caller as large as all it keeps
    /// while its call waits, then the change announced, let go behind it,
    /// and then the answer --; `None` answers it at once.
    pub(crate) lost: Arc<Mutex<Option<Lost>>>,
    /// Whether every property is refused from now on.
    pub(crate) unreadable: Arc<AtomicBool>,
}

/// What changes while a flood loses its announcement.
#[derive(Clone, Copy)]
pub(crate) enum Lost {
    /// The inhibitors released: `BlockInhibited`.
    Inhibitors,
    /// The lid closed: `LidClosed`.
    Lid,
    /// The lid closed, and logind's properties refused from then on.
    Unreadable,
}

impl Said {
    /// A laptop's: its person's session active and unlocked, nothing
    /// inhibited, no virtual machine; its backlights' place set where the
    /// machine is laid out.
    pub(crate) fn laptop() -> Self {
        Self {
            display: SESSION,
            virtualisation: Some(""),
            inhibitors: Arc::new(Mutex::new(vec![(
                "handle-power-key:handle-lid-switch".to_owned(),
                0,
            )])),
            docked: Arc::new(AtomicBool::new(false)),
            lid_closed: Arc::new(AtomicBool::new(false)),
            lid_garbled: false,
            active: true,
            locked: false,
            refused: Vec::new(),
            backlights: PathBuf::new(),
            lost: Arc::new(Mutex::new(None)),
            unreadable: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// A path as a value.
pub(crate) fn path(text: &str) -> Value {
    Value::ObjectPath(ObjectPath::read(text).expect("a path"))
}

/// logind and systemd, played on `bus`, saying `said`.
pub(crate) fn start(bus: &Bus, said: Said) -> Peer {
    Peer::start(
        bus,
        &[
            ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1"),
            ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1"),
        ],
        Box::new(move |call: &Message| answer(&said, call)),
    )
}

/// What logind or systemd answers `call`.
fn answer(said: &Said, call: &Message) -> Reply {
    let member = call.member().map_or_default(ToString::to_string);
    let body = call.body().map_or_default(<[Value]>::to_vec);
    // A property is refused by its name, as a method is.
    let property = body
        .get(1)
        .and_then(Value::string)
        .filter(|_| member == "Get");
    // Ordering: Relaxed -- only the flag's own value is read; it is stored on this
    // thread, and publishes no other data.
    if said.refused.contains(&member.as_str())
        || property.is_some_and(|name| said.refused.contains(&name))
        || (property.is_some() && said.unreadable.load(Ordering::Relaxed))
    {
        return Reply::Refused(DENIED);
    }
    let variant = |value: Value| Reply::Values(vec![Value::Variant(Box::new(value))]);
    match member.as_str() {
        "GetUser" => Reply::Values(vec![path(USER)]),
        "Get" => match body.get(1).and_then(Value::string).unwrap_or_default() {
            "Display" => variant(Value::Struct(vec!["c1".into(), path(said.display)])),
            // Ordering: Relaxed -- only the flag's own value is read; the test's store
            // reaches this thread before by its start or the signal channel.
            "Docked" => variant(said.docked.load(Ordering::Relaxed).into()),
            "LidClosed" if said.lid_garbled => variant("closed".into()),
            // Ordering: Relaxed -- only the flag's own value is read; the stores reach this
            // thread before by its start, the signal channel or its own program order.
            "LidClosed" => variant(said.lid_closed.load(Ordering::Relaxed).into()),
            "Active" => variant(said.active.into()),
            "LockedHint" => variant(said.locked.into()),
            "Virtualization" => said
                .virtualisation
                .map_or(Reply::Refused(DENIED), |word| variant(word.into())),
            other => panic!("no property {other} is played"),
        },
        "ListInhibitors" => {
            let element = Type::Struct(vec![
                Type::String,
                Type::String,
                Type::String,
                Type::String,
                Type::Uint32,
                Type::Uint32,
            ]);
            let listed = said
                .inhibitors
                .lock()
                .expect("the inhibitors")
                .iter()
                .map(|(what, uid)| {
                    Value::Struct(vec![
                        what.as_str().into(),
                        "a test".into(),
                        "held by the test".into(),
                        "block".into(),
                        (*uid).into(),
                        1_u32.into(),
                    ])
                })
                .collect();
            Reply::Values(vec![Array::new(element, listed).expect("an array").into()])
        }
        "SetBrightness" => {
            let name = body.get(1).and_then(Value::string).expect("a backlight");
            let level = body.get(2).and_then(Value::uint32).expect("a level");
            // Written whole at once, as the kernel's attribute is: a test
            // reading the level never sees it half written.
            let place = said.backlights.join(name);
            std::fs::write(place.join("brightness.new"), format!("{level}\n"))
                .expect("the backlight's level");
            std::fs::rename(place.join("brightness.new"), place.join("brightness"))
                .expect("the backlight's level");
            if let Some(lost) = said.lost.lock().expect("the loss").take() {
                let announced = match lost {
                    Lost::Inhibitors => {
                        said.inhibitors.lock().expect("the inhibitors").clear();
                        manager_changed("BlockInhibited", "".into())
                    }
                    Lost::Lid | Lost::Unreadable => {
                        // Ordering: Relaxed -- the flags are read back on this same thread,
                        // and publish no other data.
                        said.lid_closed.store(true, Ordering::Relaxed);
                        said.unreadable
                            .store(matches!(lost, Lost::Unreadable), Ordering::Relaxed);
                        manager_changed("LidClosed", true.into())
                    }
                };
                let caller = call.sender().map(ToString::to_string).expect("a caller");
                // The first message queued is kept whatever its size;
                // whatever comes behind it, while the call waits, is let go.
                let flood = Message::signal(MANAGER, "org.example.Flood", "Flood")
                    .and_then(|signal| signal.with_destination(&caller))
                    .and_then(|signal| signal.with_body(vec!["x".repeat(QUEUED_BYTES).into()]))
                    .expect("a signal");
                return Reply::After(vec![flood, announced], Vec::new());
            }
            Reply::Values(Vec::new())
        }
        _ => Reply::Values(Vec::new()),
    }
}

/// logind's `PropertiesChanged` of the object at `path`'s `interface`.
pub(crate) fn changed(path: &str, interface: &str, changed: Vec<(&str, Value)>) -> Message {
    let entries = changed
        .into_iter()
        .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
        .collect();
    Message::signal(path, "org.freedesktop.DBus.Properties", "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                interface.into(),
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

/// logind's manager's `PropertiesChanged` of `name` to `value`.
pub(crate) fn manager_changed(name: &str, value: Value) -> Message {
    changed(
        MANAGER,
        "org.freedesktop.login1.Manager",
        vec![(name, value)],
    )
}

/// logind's session's `PropertiesChanged` of `name` to `value`.
pub(crate) fn session_changed(name: &str, value: Value) -> Message {
    changed(
        SESSION,
        "org.freedesktop.login1.Session",
        vec![(name, value)],
    )
}

/// logind's `PrepareForSleep`: about to sleep, or woken.
pub(crate) fn prepare_for_sleep(sleeping: bool) -> Message {
    Message::signal(MANAGER, "org.freedesktop.login1.Manager", "PrepareForSleep")
        .and_then(|signal| signal.with_body(vec![sleeping.into()]))
        .expect("a signal")
}
