// SPDX-License-Identifier: Apache-2.0

//! Who may own which well-known name (`RequestName`): the bus's ownership
//! policy, in the form its launcher hands it (decision 0240).
//!
//! The broker reads no file, as it starts no process: its launcher compiles
//! the image's configuration -- Debian's `<allow own="..."/>` under a
//! `<policy user="...">`, and the names an image's units and apps declare
//! -- into an [`Ownership`] and hands it in with the bus's other
//! [`Options`](super::Options), as it hands in who may monitor the bus.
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

use std::collections::{BTreeMap, BTreeSet};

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

    /// Verifies: REQ-PERM-110. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_listed_name_is_its_users_alone_on_every_bus() {
        for unlisted in [Unlisted::Refused, Unlisted::Permitted] {
            let policy = granting("org.freedesktop.NetworkManager", 0, unlisted);
            assert!(policy.permits("org.freedesktop.NetworkManager", 0));
            assert!(!policy.permits("org.freedesktop.NetworkManager", 1000));
        }
    }

    /// Verifies: REQ-PERM-111. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_unlisted_name_is_refused_unless_the_bus_permits_it() {
        assert_eq!(Ownership::default().unlisted, Unlisted::Refused);
        assert!(!Ownership::default().permits("org.example.Any", 0));
        let session = granting("org.gnome.Shell", 1000, Unlisted::Permitted);
        assert!(session.permits("org.example.Any", 1001));
    }
}
