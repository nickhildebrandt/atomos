// SPDX-License-Identifier: Apache-2.0

//! The bus's policy: which bus of its kind ([`Scope`]), and who may own
//! which well-known name (`RequestName`), in the form its launcher hands
//! the broker (decision 0240).
//!
//! A library both sides share, not a protocol between two running
//! programs: the bus judges by it, and what compiles it -- the launcher
//! now, the image's build and the modules with the compiler of
//! `dbus-daemon`'s files (roadmap M22.37) -- links it, never the bus's
//! program. So it holds nothing of the bus's running -- no socket, no
//! wait, no process (§5d rule 4).
//!
//! The broker reads no file, as it starts no process: its launcher compiles
//! the image's configuration -- Debian's `<allow own="..."/>` under a
//! `<policy user="...">`, and the names an image's units and apps declare
//! -- into an [`Ownership`] and hands it in with the bus's other
//! `Options`, as it hands in who may monitor the bus.
//!
//! **Names, each with its users.** A name the policy lists may be owned
//! only by the users listed with it, on every bus: a name an image's unit
//! declares is that unit's user's alone, and squatting on it ends there.
//! A name the policy does not list follows [`Unlisted`]: refused on the
//! system bus, as `dbus-daemon`'s `system.conf` refuses every name nobody
//! is allowed (`<deny own="*"/>`), and permitted on a person's session bus,
//! whose names are the person's own. The superuser is no exception: Debian
//! allows `root` its names one by one, as it allows any other user.
//!
//! The form is the one the policies in use need: on a Debian 13 host, the
//! system bus's 30 files that allow a name allow 36, every one an exact
//! name to a `user=` -- none to a group, none by prefix and none to every
//! user (measurement 0171). Groups, prefixes and the identity of a unit
//! come with the launcher's compiler, where a policy needs them (M22.37).
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//!
//! use atomos_bus_policy::{Ownership, Scope, Unlisted};
//!
//! // The system bus's: a service's user alone owns its name, and a name
//! // nobody is granted is refused.
//! assert_eq!(Scope::of("system"), Some(Scope::System));
//! let ownership = Ownership {
//!     unlisted: Unlisted::Refused,
//!     grants: BTreeMap::from([(
//!         "de.ts13.atomos.Example".to_owned(),
//!         BTreeSet::from([101]),
//!     )]),
//! };
//! assert!(ownership.permits("de.ts13.atomos.Example", 101));
//! assert!(!ownership.permits("de.ts13.atomos.Example", 1000));
//! assert!(!ownership.permits("de.ts13.atomos.Other", 101));
//! ```

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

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

/// What becomes of a request for a name the policy does not list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Unlisted {
    /// Refused: the system bus, and the default.
    #[default]
    Refused,
    /// Permitted to every connection: a person's session bus.
    Permitted,
}

/// Who may own which well-known name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ownership {
    /// What becomes of a name `grants` does not list.
    pub unlisted: Unlisted,
    /// The names listed, each with the users that may own it, and only
    /// they, whatever `unlisted` says.
    pub grants: BTreeMap<String, BTreeSet<u32>>,
}

impl Ownership {
    /// Whether the user `uid` may own `name`, or wait in its queue.
    #[must_use]
    pub fn permits(&self, name: &str, uid: u32) -> bool {
        self.grants
            .get(name)
            .map_or(self.unlisted == Unlisted::Permitted, |users| {
                users.contains(&uid)
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{Ownership, Unlisted};

    /// A policy that lets `uid` alone own `name`, and treats the rest as
    /// `unlisted` says.
    fn granting(name: &str, uid: u32, unlisted: Unlisted) -> Ownership {
        Ownership {
            unlisted,
            grants: BTreeMap::from([(name.to_owned(), BTreeSet::from([uid]))]),
        }
    }

    #[test]
    fn a_listed_name_is_its_users_alone_on_every_bus() {
        for unlisted in [Unlisted::Refused, Unlisted::Permitted] {
            let policy = granting("org.freedesktop.NetworkManager", 0, unlisted);
            assert!(policy.permits("org.freedesktop.NetworkManager", 0));
            assert!(!policy.permits("org.freedesktop.NetworkManager", 1000));
        }
    }

    #[test]
    fn an_unlisted_name_is_refused_unless_the_bus_permits_it() {
        assert_eq!(Ownership::default().unlisted, Unlisted::Refused);
        assert!(!Ownership::default().permits("org.example.Any", 0));
        let session = granting("org.gnome.Shell", 1000, Unlisted::Permitted);
        assert!(session.permits("org.example.Any", 1001));
    }
}
