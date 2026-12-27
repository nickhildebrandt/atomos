// SPDX-License-Identifier: Apache-2.0

//! What a broker is made with, its [`Options`], and which bus it serves,
//! its options compiled for it: the one constructor the launcher and a bus
//! a test runs in its own process both make a broker's options with
//! (roadmap M22.37), so that a test's bus is the bus of its kind an image
//! runs -- its policy compiled by the same code, never written a second
//! time in a test.
//!
//! What each bus is given before its files are compiled into its policy
//! ([`crate::policy`]):
//!
//! | | the system bus | a person's session bus |
//! |---|---|---|
//! | who may monitor it (the coordinator's P2) | the superuser alone | nobody |
//! | its policy's defaults ([`Policy::of`]) | `dbus-daemon`'s `system.conf`'s | `session.conf`'s |
//! | each connection's budget | [`Limits::system`] | [`Limits::session`] |
//! | the names it may start (activation) | none, until 07-busimages1 | none; the launcher's compiled from the image's service files |
//!
//! A test image's buses let anybody monitor them, for `dbus-monitor`
//! (P2): [`Options::monitored`], which the launcher's `--monitored` and the
//! testkit's monitored bus both ask for.

use std::collections::BTreeSet;

use atomos_dbus::authentication::Guid;

use super::Limits;
use crate::policy::Policy;

/// Who may watch every message on the bus (`BecomeMonitor`): the
/// coordinator's P2 of 2026-12-20 -- nobody on a session bus, the
/// superuser alone on the system bus of a release image, and a test
/// image's buses open to `dbus-monitor`. Watching a bus sees every secret
/// sent over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Monitoring {
    /// Nobody: a session bus, and the default.
    #[default]
    Refused,
    /// The superuser alone: the system bus of a release image.
    Superuser,
    /// Anybody connected: a test image's buses.
    Permitted,
}

/// What a broker is made with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The bus's GUID, said to each client it authenticates and by
    /// `GetId`.
    pub guid: Guid,
    /// The machine's ID, 32 hexadecimal digits, which
    /// `org.freedesktop.DBus.Peer.GetMachineId` says; the broker reads no
    /// file, so whoever starts it hands the ID in.
    pub machine_id: Option<String>,
    /// Who may monitor the bus.
    pub monitoring: Monitoring,
    /// Who may own which name, and send and receive which message.
    pub policy: Policy,
    /// What each connection may hold of the bus.
    pub limits: Limits,
    /// The well-known names the bus may start ("Message Bus Starting
    /// Services (Activation)" of the D-Bus Specification): those whose
    /// service file the launcher compiled. A message to one nobody owns
    /// waits for its owner, and whoever drives the broker starts it
    /// ([`super::Broker::activations_asked`]).
    pub activatable: BTreeSet<String>,
    /// The bus's own user and process, which its credentials say.
    pub own_uid: u32,
    /// The bus's own process.
    pub own_pid: u32,
}

/// Which bus a broker serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The machine's system bus.
    System,
    /// A person's session bus.
    Session,
}

impl Scope {
    /// The word the launcher is told it by: `system` or `session`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Session => "session",
        }
    }

    /// The scope `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        [Self::System, Self::Session]
            .into_iter()
            .find(|scope| scope.word() == word)
    }
}

/// What one bus is, beyond its policy: what tells it from any other
/// instance of its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Its GUID, drawn at random when it starts.
    pub guid: Guid,
    /// The machine's ID, 32 hexadecimal digits, where it is known.
    pub machine_id: Option<String>,
    /// The broker's own user.
    pub own_uid: u32,
    /// The broker's own process.
    pub own_pid: u32,
}

impl Options {
    /// The options of the bus `scope` names, as an image runs it, for the
    /// bus `instance`, its policy `policy` -- compiled for the bus
    /// ([`crate::policy::compile`]), or its defaults alone ([`Policy::of`]).
    #[must_use]
    pub fn of(scope: Scope, instance: Instance, policy: Policy) -> Self {
        let (monitoring, limits) = match scope {
            Scope::System => (Monitoring::Superuser, Limits::system()),
            Scope::Session => (Monitoring::Refused, Limits::session()),
        };
        Self {
            guid: instance.guid,
            machine_id: instance.machine_id,
            monitoring,
            policy,
            limits,
            activatable: BTreeSet::new(),
            own_uid: instance.own_uid,
            own_pid: instance.own_pid,
        }
    }

    /// The same, monitored by anybody: a test image's bus (P2).
    #[must_use]
    pub fn monitored(mut self) -> Self {
        self.monitoring = Monitoring::Permitted;
        self
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::authentication::Guid;

    use super::{Instance, Scope};
    use crate::broker::{Limits, Monitoring, Options};
    use crate::policy::Policy;

    /// An instance of the tests'.
    fn instance() -> Instance {
        Instance {
            guid: Guid::new([7; 16]),
            machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            own_uid: 102,
            own_pid: 9,
        }
    }

    /// Requirement: each bus's options are P2's and decision 0240's for its
    /// kind. Technique: decision table, by scope. Oracle: the module's
    /// table.
    #[test]
    fn each_bus_is_given_what_p2_and_decision_0240_say_of_its_kind() {
        let system = Options::of(Scope::System, instance(), Policy::of(Scope::System));
        assert_eq!(system.monitoring, Monitoring::Superuser);
        assert_eq!(system.policy, Policy::of(Scope::System));
        assert_eq!(system.limits, Limits::system());
        let session = Options::of(Scope::Session, instance(), Policy::of(Scope::Session));
        assert_eq!(session.monitoring, Monitoring::Refused);
        assert_eq!(session.policy, Policy::of(Scope::Session));
        assert_eq!(session.limits, Limits::session());
        // Neither starts a name of itself: the launcher compiles them.
        assert!(system.activatable.is_empty() && session.activatable.is_empty());
        // What tells the instance is kept whole.
        assert_eq!(session.guid, Guid::new([7; 16]));
        assert_eq!(
            session.machine_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!((session.own_uid, session.own_pid), (102, 9));
    }

    /// Requirement: a test image's bus is monitored by anybody, and only
    /// that changes (P2). Technique: partition, by scope. Oracle: P2.
    #[test]
    fn a_test_image_s_bus_is_monitored_by_anybody_and_nothing_else_changes() {
        for scope in [Scope::System, Scope::Session] {
            let plain = Options::of(scope, instance(), Policy::of(scope));
            let monitored = plain.clone().monitored();
            assert_eq!(monitored.monitoring, Monitoring::Permitted);
            assert_eq!(
                Options {
                    monitoring: plain.monitoring,
                    ..monitored
                },
                plain
            );
        }
    }

    /// Requirement: a scope is told by its one word. Technique: partition,
    /// the words and others. Oracle: the launcher's usage.
    #[test]
    fn a_scope_is_named_by_its_word_and_no_other() {
        for scope in [Scope::System, Scope::Session] {
            assert_eq!(Scope::of(scope.word()), Some(scope));
        }
        assert_eq!(Scope::of("System"), None);
        assert_eq!(Scope::of("user"), None);
        assert_eq!(Scope::of(""), None);
    }
}
