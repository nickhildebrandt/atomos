// SPDX-License-Identifier: GPL-3.0-or-later

//! logind and systemd played on the test's system bus: logind by
//! atomos-testkit-bus' stand-in (`atomos_testkit_bus::logind`), which answers as
//! systemd 257's does -- `SetBrightness` written to the backlight's file,
//! as logind writes it -- over the person's user and graphical session;
//! systemd's `Virtualization` by a service of its own. And the signals the
//! test has logind send, and the losses it has logind cause.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use atomos_dbus::connection::QUEUED_BYTES;
use atomos_dbus::message::{Flags, Message};
use atomos_dbus::specified::{ACCESS_DENIED, BUS};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit_bus::bus::{Service, answer, refusal};
use atomos_testkit_bus::logind::{
    self as stand_in, Departure, Inhibitor, Logind, MANAGER as MANAGER_INTERFACE, PATH,
    SESSION as SESSION_INTERFACE, Session, State,
};

use super::bus::Bus;

/// The name systemd's manager owns, which its stand-in takes.
const SYSTEMD: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1");

/// The person's graphical session, as logind names it.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/c1";

/// What logind and systemd say at the start.
#[derive(Clone)]
pub(crate) struct Said {
    /// The machine as logind keeps it.
    pub(crate) logind: State,
    /// systemd's `Virtualization`; `None` refuses it.
    pub(crate) virtualisation: Option<&'static str>,
    /// Whether `LidClosed` is answered with a string, not a boolean.
    pub(crate) lid_garbled: bool,
    /// logind's methods and properties the test refuses, by name: a
    /// departure from logind, for what logind refuses no caller --
    /// `ListInhibitors`, a property read. What logind refuses by itself is
    /// the state's to say: a user not logged in, another's session, what
    /// polkit denies.
    pub(crate) refused: Vec<&'static str>,
}

impl Said {
    /// A laptop's: its person's session `c1` active and unlocked on
    /// `seat0`, the person's display, the power key and the lid held back
    /// by logind's own handling, no virtual machine.
    pub(crate) fn laptop() -> Self {
        Self::laptop_of(super::machine::UID)
    }

    /// [`Said::laptop`], its person `uid`.
    pub(crate) fn laptop_of(uid: u32) -> Self {
        let mut logind = State::of(Session::graphical("c1", uid));
        logind.inhibitors = vec![Inhibitor::block("handle-power-key:handle-lid-switch", 0)];
        Self {
            logind,
            virtualisation: Some(""),
            lid_garbled: false,
            refused: Vec::new(),
        }
    }
}

/// What is lost when the next `SetBrightness` is answered behind a flood
/// -- a unicast signal to the caller as large as all it keeps while its
/// call waits, then the change announced, let go behind it, and then the
/// answer.
#[derive(Clone, Copy)]
pub(crate) enum Lost {
    /// The inhibitors released: `BlockInhibited`.
    Inhibitors,
    /// The lid closed: `LidClosed`.
    Lid,
    /// The lid closed, and logind's properties refused from then on.
    Unreadable,
    /// logind gone from the bus: its name given up, the bus's
    /// `NameOwnerChanged` of it let go.
    Name,
}

/// The loss the next `SetBrightness` causes, where one is to come.
pub(crate) type Losses = Arc<Mutex<Option<Lost>>>;

/// logind played on `bus` as `said` says it, the next loss of `losses`
/// caused by the next `SetBrightness`.
pub(crate) fn logind(bus: &Bus, said: &Said, losses: &Losses) -> Logind {
    let losses = Arc::clone(losses);
    let (lid_garbled, refused) = (said.lid_garbled, said.refused.clone());
    let unreadable = AtomicBool::new(false);
    Logind::faulty(bus, said.logind.clone(), move |call, state| {
        departed(call, state, lid_garbled, &refused, &losses, &unreadable)
    })
}

/// systemd played on `bus`: its `Virtualization` as `said` says it.
pub(crate) fn systemd(bus: &Bus, said: &Said) -> Service {
    let virtualisation = said.virtualisation;
    Service::start(bus, &[SYSTEMD], move |call| {
        vec![virtualisation.map_or_else(
            || refusal(call, ACCESS_DENIED, "refused by the test"),
            |word| answer(call, vec![Value::Variant(Box::new(word.into()))]),
        )]
    })
}

/// Where logind departs from its answer to `call`: a member or property
/// the test refuses, a lid said as no boolean, every property refused once
/// unreadable, and the loss to come at `SetBrightness`.
fn departed(
    call: &Message,
    state: &mut State,
    lid_garbled: bool,
    refused: &[&str],
    losses: &Losses,
    unreadable: &AtomicBool,
) -> Option<Departure> {
    let member = call.member().map_or_default(ToString::to_string);
    let property = (member == "Get")
        .then(|| {
            call.body()
                .ok()
                .and_then(|body| body.get(1)?.string().map(ToOwned::to_owned))
        })
        .flatten();
    // A property is refused by its name, as a method is.
    if refused.contains(&member.as_str())
        || property
            .as_deref()
            .is_some_and(|name| refused.contains(&name))
    {
        return Some(Departure::Instead(vec![refusal(
            call,
            ACCESS_DENIED,
            "refused by the test",
        )]));
    }
    if member == "Get" {
        // Ordering: Relaxed -- only the flag's own value is read; it publishes no other data,
        // and the played logind's channel carries the store to this thread.
        if unreadable.load(Ordering::Relaxed) {
            return Some(Departure::Instead(vec![refusal(
                call,
                ACCESS_DENIED,
                "refused by the test",
            )]));
        }
        if lid_garbled && property.as_deref() == Some("LidClosed") {
            return Some(Departure::Instead(vec![answer(
                call,
                vec![Value::Variant(Box::new("closed".into()))],
            )]));
        }
        return None;
    }
    if member != "SetBrightness" {
        return None;
    }
    let lost = losses.lock().expect("the loss").take()?;
    let announced = match lost {
        Lost::Inhibitors => {
            state.inhibitors.clear();
            manager_changed("BlockInhibited", "".into())
        }
        Lost::Lid | Lost::Unreadable => {
            state.lid_closed = true;
            // Ordering: Relaxed -- only the flag's own value is read back; it publishes no
            // other data.
            unreadable.store(matches!(lost, Lost::Unreadable), Ordering::Relaxed);
            manager_changed("LidClosed", true.into())
        }
        // Asked of the bus behind the flood, unanswered: the bus's word of
        // it comes behind the flood too.
        Lost::Name => Message::method_call("/org/freedesktop/DBus", "ReleaseName")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination("org.freedesktop.DBus"))
            .and_then(|call| call.with_body(vec!["org.freedesktop.login1".into()]))
            .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
            .expect("a call"),
    };
    let caller = call.sender().map(ToString::to_string).expect("a caller");
    // The first message queued is kept whatever its size; whatever comes
    // behind it, while the call waits, is let go.
    let flood = Message::signal(PATH, atomos_namespace::name!("Test", "Flood"), "Flood")
        .and_then(|signal| signal.with_destination(&caller))
        .and_then(|signal| signal.with_body(vec!["x".repeat(QUEUED_BYTES).into()]))
        .expect("a signal");
    Some(Departure::Before(vec![flood, announced]))
}

/// logind's manager's `PropertiesChanged` of `name` to `value`.
pub(crate) fn manager_changed(name: &str, value: Value) -> Message {
    stand_in::properties_changed(PATH, MANAGER_INTERFACE, vec![(name, value)], &[])
}

/// logind's session's `PropertiesChanged` of `name` to `value`.
pub(crate) fn session_changed(name: &str, value: Value) -> Message {
    stand_in::properties_changed(SESSION, SESSION_INTERFACE, vec![(name, value)], &[])
}

/// logind's `PrepareForSleep`: about to sleep, or woken.
pub(crate) fn prepare_for_sleep(sleeping: bool) -> Message {
    stand_in::prepare_for_sleep(sleeping)
}
