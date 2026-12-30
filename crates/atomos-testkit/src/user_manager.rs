// SPDX-License-Identifier: Apache-2.0

//! A person's service manager as a test plays it, for the programs that ask
//! hers on her session bus by its anchoring (`atomos_systemd_client::anchor`,
//! attack-r19-1): the system's manager of a test's own on a system bus of
//! the test's own ([`SystemManager`]), which names a process -- the test's
//! own, unless the test names another -- as the main process of the
//! person's `user@<uid>.service`; so a connection of the test's process
//! that holds systemd's name on a session bus is her manager, and one of
//! another process an impostor. And a manager anchored with no bus at all
//! ([`anchored`]), for a test of what a program asks of one.
//!
//! **The oracle.** The system's manager answers the two questions the
//! anchoring asks it as systemd 257's manager answers them
//! (`org.freedesktop.systemd1(5)`): `GetUnit` of the person's unit with its
//! object, at its name escaped, or `org.freedesktop.systemd1.NoSuchUnit`
//! where the test unloaded it; and `org.freedesktop.DBus.Properties.Get` of
//! `MainPID` with the number the test names. Every other call is refused as
//! sd-bus refuses an unknown member, so that a program that asks more of
//! the system's manager than the anchoring fails here first.

use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, UNKNOWN_METHOD};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::process::{PidfdFlags, getuid, pidfd_open};
use atomos_syscall_process::process::Pid;
use atomos_systemd_client::anchor::{Anchoring, Bus as Asked, Next, UserInstance};
use atomos_systemd_client::unit::UnitPath;

use crate::bus::{Bus, Configuration};
use crate::timeout::Timeout;

/// systemd's name on the bus, as `org.freedesktop.systemd1(5)` gives it.
pub const SYSTEMD: &str = "org.freedesktop.systemd1";

/// systemd's error for a unit it has not loaded.
const NO_SUCH_UNIT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.NoSuchUnit");

/// The person's unit of the test's own user, `user@<uid>.service`.
#[must_use]
pub fn person_s_unit() -> String {
    format!("user@{}.service", getuid().as_raw())
}

/// The system's manager of a test's own, on a system bus of the test's own,
/// on a thread until the bus goes: it names [`SystemManager::names`]'s
/// process the person's manager.
#[derive(Debug)]
pub struct SystemManager {
    /// The bus of its own, kept while it plays, where it has one.
    _bus: Option<Bus>,
    address: String,
    main: Arc<AtomicU32>,
    loaded: Arc<AtomicBool>,
}

impl SystemManager {
    /// The system's manager on a system bus of its own, named after
    /// `topic`, naming the test's own process the person's manager.
    ///
    /// # Panics
    ///
    /// Where the bus cannot be made or the name taken.
    #[must_use]
    pub fn played(topic: &str) -> Self {
        Self::on(Bus::configured(topic, system_bus()))
    }

    /// The system's manager on `bus`, a system bus whose policy lets the
    /// test's user own systemd's name ([`system_bus`]).
    ///
    /// # Panics
    ///
    /// Where the name cannot be taken.
    #[must_use]
    pub fn on(bus: Bus) -> Self {
        let (connection, address) = (bus.connect(), bus.address().to_owned());
        Self::serving(connection, address, Some(bus))
    }

    /// The system's manager on the system bus at `address`, which another
    /// keeps -- a harness's ([`system_bus`]'s policy) -- naming the test's
    /// own process the person's manager.
    ///
    /// # Panics
    ///
    /// Where the bus cannot be connected to or the name taken.
    #[must_use]
    pub fn at(address: &str) -> Self {
        let connection = Connection::open(address, Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("the system bus: {}", atomos_error::said(&error)));
        Self::serving(connection, address.to_owned(), None)
    }

    /// The system's manager answering on `connection`, to the bus at
    /// `address` -- `bus`, where it keeps one --, on a thread until the
    /// bus goes.
    fn serving(mut connection: Connection, address: String, bus: Option<Bus>) -> Self {
        let taken = connection
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                4,
                Timeout::Answer.duration(),
            )
            .unwrap_or_else(|error| panic!("systemd's name: {}", atomos_error::said(&error)));
        assert_eq!(taken, 1, "systemd's name taken on the system bus");
        let main = Arc::new(AtomicU32::new(std::process::id()));
        let loaded = Arc::new(AtomicBool::new(true));
        let (named, unit) = (Arc::clone(&main), Arc::clone(&loaded));
        std::thread::spawn(move || {
            // The bus gone with its test ends the manager too.
            while let Ok(received) = connection.receive(Timeout::Answer.duration()) {
                let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                    continue;
                };
                let answer = answered(
                    &call,
                    named.load(Ordering::SeqCst),
                    unit.load(Ordering::SeqCst),
                );
                // A send that fails is the bus gone, which the next
                // receive ends on.
                let _ = connection.send(&answer, Timeout::Answer.duration());
            }
        });
        Self {
            _bus: bus,
            address,
            main,
            loaded,
        }
    }

    /// The system bus's address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// From now on, `main` named `user@<uid>.service`'s main process: 0
    /// for none, another process's number for a program that took
    /// systemd's name on the session bus.
    pub fn names(&self, main: u32) {
        self.main.store(main, Ordering::SeqCst);
    }

    /// From now on, `user@<uid>.service` loaded or not.
    pub fn loads(&self, loaded: bool) {
        self.loaded.store(loaded, Ordering::SeqCst);
    }
}

/// A system bus whose policy lets the test's user own systemd's name, and
/// anybody call it, as systemd's policy file does for root.
#[must_use]
pub fn system_bus() -> Configuration {
    Configuration::system().owning(SYSTEMD)
}

/// The system's manager's answer to `call`, `main` the person's manager's
/// process, her unit `loaded` or not.
fn answered(call: &Message, main: u32, loaded: bool) -> Message {
    let person = person_s_unit();
    let member = call.member().map(ToString::to_string);
    let body = call.body().unwrap_or(&[]);
    let unit = UnitPath::of(&person);
    match (member.as_deref(), body) {
        (Some("GetUnit"), [Value::String(name)]) if *name == person && loaded => {
            Message::method_return(call).and_then(|answer| {
                let path = ObjectPath::read(unit.as_ref()).expect("a unit's object");
                answer.with_body(vec![Value::ObjectPath(path)])
            })
        }
        (Some("GetUnit"), [Value::String(name)]) => {
            Message::error(call, NO_SUCH_UNIT, &format!("Unit {name} not loaded."))
        }
        (Some("Get"), [Value::String(_), Value::String(property)])
            if property == "MainPID" && call.path().is_some_and(|path| *path == unit.as_ref()) =>
        {
            Message::method_return(call).and_then(|answer| {
                answer.with_body(vec![Value::Variant(Box::new(Value::Uint32(main)))])
            })
        }
        _ => Message::error(call, UNKNOWN_METHOD, "Unknown method or interface."),
    }
    .expect("an answer")
}

/// A pidfd of this process.
///
/// # Panics
///
/// Where the kernel opens none.
#[must_use]
pub fn own_pidfd() -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(std::process::id()).expect("a number")).expect("not 0");
    pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd of this process")
}

/// The person's manager anchored as `holder`, a unique name, with no bus:
/// the session's bus said to name `holder` the holder of systemd's name and
/// the test's process its process, and the system's manager the test's
/// process `user@<uid>.service`'s main process -- for a test of what a
/// program asks of the manager once anchored.
///
/// # Panics
///
/// Where `holder` is no unique name, or the anchoring refuses.
#[must_use]
pub fn anchored(holder: &str) -> UserInstance {
    let (mut anchoring, mut question) = Anchoring::begin().expect("begun");
    loop {
        let bytes = question.message().encode(NonZeroU32::MIN).expect("encoded");
        let asked = Message::read(&bytes).expect("read");
        let answer = match question.bus() {
            Asked::Session => told_by_the_bus(&asked, holder),
            Asked::System => answered(&asked, std::process::id(), true).with_sender(":1.0"),
        };
        let answer: Result<Message, connection::Error> = Ok(answer.expect("a sender"));
        match anchoring.answered(answer).expect("anchored") {
            Next::Ask(going, asking) => (anchoring, question) = (going, asking),
            Next::Anchored(manager) => return manager,
        }
    }
}

/// The session's bus's answer to `asked`: `holder` holds systemd's name,
/// and is this process, of the test's user.
fn told_by_the_bus(asked: &Message, holder: &str) -> Result<Message, atomos_dbus::message::Error> {
    let answer = Message::method_return(asked)?.with_sender(BUS.word())?;
    if asked
        .member()
        .is_some_and(|member| *member == "GetNameOwner")
    {
        return answer.with_body(vec![holder.into()]);
    }
    let entries = vec![
        (
            "UnixUserID".into(),
            Value::Variant(Box::new(Value::Uint32(getuid().as_raw()))),
        ),
        (
            "ProcessFD".into(),
            Value::Variant(Box::new(Value::UnixFd(0))),
        ),
    ];
    let told = Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}");
    Ok(answer
        .with_body(vec![told.into()])?
        .with_fds(vec![own_pidfd()]))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_dbus::connection::{Connection, Error};
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::UNKNOWN_METHOD;
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_systemd_client::anchor;

    use super::{SYSTEMD, SystemManager, anchored, system_bus};
    use crate::bus::{Bus, Configuration};
    use crate::timeout::Timeout;

    /// The answer's bound.
    fn within() -> Duration {
        Timeout::Answer.duration()
    }

    /// Verifies: the played system's manager answers the anchoring as
    /// systemd's does -- the test's process named, her unit loaded or not,
    /// another number named -- so that a holder of systemd's name of the
    /// test's process is her manager, and nobody else. Technique: decision
    /// table (named, loaded). Oracle: `org.freedesktop.systemd1(5)` and the
    /// anchoring's verdicts.
    #[test]
    fn the_anchoring_over_the_played_manager_names_the_test_s_holder_alone() {
        let session = Bus::start("user-manager-session");
        let mut holder = Connection::open(session.address(), within()).expect("a holder");
        let taken = holder
            .request_name(
                const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                4,
                within(),
            )
            .expect("asked for the name");
        assert_eq!(taken, 1);
        let system = SystemManager::played("user-manager-system");
        let mut asking = Connection::open(session.address(), within()).expect("a session");
        let mut system_bus = Connection::open(system.address(), within()).expect("its bus");
        let manager = anchor::anchored(&mut asking, &mut system_bus, within()).expect("anchored");
        assert_eq!(manager.name(), holder.unique_name().to_string());
        for (main, loaded, word) in [
            (0, true, "manager-stopped"),
            (std::process::id(), false, "manager-unloaded"),
            (1, true, "impostor"),
        ] {
            system.names(main);
            system.loads(loaded);
            let refused =
                anchor::anchored(&mut asking, &mut system_bus, within()).expect_err("refused");
            assert_eq!(refused.word(), word, "{}", atomos_error::said(&refused));
        }
    }

    /// Verifies: a manager played on a system bus another keeps refuses
    /// what the anchoring does not ask, as sd-bus refuses an unknown
    /// member. Technique: error guessing. Oracle: the D-Bus
    /// specification's `UnknownMethod`.
    #[test]
    fn a_manager_played_on_a_kept_bus_refuses_every_other_call() {
        let bus = Bus::configured("user-manager-kept", system_bus());
        let system = SystemManager::at(bus.address());
        let mut asking = Connection::open(system.address(), within()).expect("its bus");
        let call = Message::method_call("/org/freedesktop/systemd1", "Reload")
            .and_then(|call| {
                call.with_interface(ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.systemd1.Manager",
                ))
            })
            .and_then(|call| call.with_destination(SYSTEMD))
            .expect("a call");
        let refused = asking.call(&call, within()).expect_err("refused");
        let unknown = matches!(
            &refused,
            Error::Refused { name, .. } if name == UNKNOWN_METHOD.word()
        );
        assert!(unknown, "{refused:?}");
    }

    /// Verifies: a manager anchored with no bus is the holder named.
    /// Technique: partition. Oracle: the anchoring's verdict.
    #[test]
    fn a_manager_anchored_with_no_bus_is_the_holder_named() {
        assert_eq!(anchored(":1.7").name(), ":1.7");
    }

    #[test]
    #[should_panic(expected = "the system bus: ")]
    fn a_system_bus_that_cannot_be_reached_fails_the_test_saying_why() {
        let _ = SystemManager::at("unix:path=/nonexistent/system_bus_socket");
    }

    #[test]
    #[should_panic(expected = "systemd's name: ")]
    fn a_system_bus_that_refuses_systemd_s_name_fails_the_test_saying_why() {
        let _ = SystemManager::on(Bus::configured(
            "user-manager-refused",
            Configuration::system(),
        ));
    }
}
