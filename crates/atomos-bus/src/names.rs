// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/name.c`; `dbus`: `bus/services.c`, `bus/bus.c`,
//! `bus/dispatch.c`; the semantics of a name's queue read and rewritten, no line translated, a
//! replacement made in one update as `dbus-broker` makes it.
//!
//! The well-known names of a bus and who holds them: `RequestName`,
//! `ReleaseName` and each name's queue ("Message Bus Names" and
//! `org.freedesktop.DBus.RequestName` of the D-Bus Specification 0.43).
//!
//! A name has a queue of the connections that asked for it, the first its
//! primary owner, the one a message to the name goes to. A request carries
//! three flags: `ALLOW_REPLACEMENT` (the asker lets a later asker take the
//! name), `REPLACE_EXISTING` (the asker takes it from an owner that lets
//! it) and `DO_NOT_QUEUE` (the asker would rather not wait in the queue).
//!
//! The replacement follows `dbus-broker`'s reading (`name.c`,
//! `name_ownership_update`), which says in one place what `dbus-daemon`
//! (`services.c`) spreads over three: the asker moves to the front, from
//! wherever it waited, and the owner it replaced waits second -- or leaves
//! the queue, where it asked not to wait. Where `dbus-daemon` keeps a
//! queued asker's place and swaps the first two, an asker that waited
//! third would see the second take the name it asked for; here the asker
//! is the one that gets it, as the spec says.
//!
//! Every change of a name's primary owner is said as a [`Change`], which
//! the bus turns into its `NameOwnerChanged`, `NameLost` and `NameAcquired`
//! signals, in that order.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bitflags::bitflags;

use crate::broker::PeerId;

bitflags! {
    /// What a request for a name asks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Flags: u32 {
        /// A later request may take the name from this one.
        const ALLOW_REPLACEMENT = 0x1;
        /// This request takes the name from an owner that allows it.
        const REPLACE_EXISTING = 0x2;
        /// This request does not wait in the queue.
        const DO_NOT_QUEUE = 0x4;
    }
}

/// What `RequestName` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Requested {
    /// The asker owns the name now, `1`.
    PrimaryOwner,
    /// The asker waits in the name's queue, `2`.
    InQueue,
    /// Another owns the name and the asker does not wait, `3`.
    Exists,
    /// The asker owned the name already, `4`.
    AlreadyOwner,
}

impl Requested {
    /// Its number on the wire.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::PrimaryOwner => 1,
            Self::InQueue => 2,
            Self::Exists => 3,
            Self::AlreadyOwner => 4,
        }
    }
}

/// What `ReleaseName` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Released {
    /// The asker owned the name or waited for it, and no longer does, `1`.
    Released,
    /// Nobody owns the name, `2`.
    NonExistent,
    /// Others own it or wait for it, the asker not, `3`.
    NotOwner,
}

impl Released {
    /// Its number on the wire.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Released => 1,
            Self::NonExistent => 2,
            Self::NotOwner => 3,
        }
    }
}

/// A name's primary owner changed: from `old` to `new`, either none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Change {
    /// The name.
    pub name: String,
    /// Who owned it.
    pub old: Option<PeerId>,
    /// Who owns it now.
    pub new: Option<PeerId>,
}

/// One connection's place in a name's queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ownership {
    peer: PeerId,
    flags: Flags,
}

/// The bus's well-known names, each with its queue.
#[derive(Debug, Default)]
pub struct Registry {
    names: BTreeMap<String, VecDeque<Ownership>>,
    /// The names each connection owns or waits for.
    held: BTreeMap<PeerId, BTreeSet<String>>,
}

impl Registry {
    /// No name owned.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `peer`'s request for `name` with `flags`: the answer, and the change
    /// of owner it made.
    pub fn request(
        &mut self,
        peer: PeerId,
        name: &str,
        flags: Flags,
    ) -> (Requested, Option<Change>) {
        let asker = Ownership { peer, flags };
        let queue = self.names.entry(name.to_owned()).or_default();
        let Some(&primary) = queue.front() else {
            queue.push_back(asker);
            hold(&mut self.held, peer, name);
            return (Requested::PrimaryOwner, Some(change(name, None, peer)));
        };
        if primary.peer == peer {
            queue[0].flags = flags;
            return (Requested::AlreadyOwner, None);
        }
        let place = queue.iter().position(|waiting| waiting.peer == peer);
        if flags.contains(Flags::REPLACE_EXISTING)
            && primary.flags.contains(Flags::ALLOW_REPLACEMENT)
        {
            if let Some(place) = place {
                queue.remove(place);
            }
            if primary.flags.contains(Flags::DO_NOT_QUEUE) {
                queue.pop_front();
                unhold(&mut self.held, primary.peer, name);
            }
            queue.push_front(asker);
            hold(&mut self.held, peer, name);
            return (
                Requested::PrimaryOwner,
                Some(Change {
                    name: name.to_owned(),
                    old: Some(primary.peer),
                    new: Some(peer),
                }),
            );
        }
        if flags.contains(Flags::DO_NOT_QUEUE) {
            if let Some(place) = place {
                queue.remove(place);
                unhold(&mut self.held, peer, name);
            }
            return (Requested::Exists, None);
        }
        if let Some(place) = place {
            queue[place].flags = flags;
        } else {
            queue.push_back(asker);
            hold(&mut self.held, peer, name);
        }
        (Requested::InQueue, None)
    }

    /// `peer`'s release of `name`: the answer, and the change of owner it
    /// made.
    pub fn release(&mut self, peer: PeerId, name: &str) -> (Released, Option<Change>) {
        let Some(queue) = self.names.get_mut(name) else {
            return (Released::NonExistent, None);
        };
        let Some(place) = queue.iter().position(|waiting| waiting.peer == peer) else {
            return (Released::NotOwner, None);
        };
        queue.remove(place);
        let next = queue.front().map(|next| next.peer);
        if queue.is_empty() {
            self.names.remove(name);
        }
        unhold(&mut self.held, peer, name);
        let changed = (place == 0).then(|| Change {
            name: name.to_owned(),
            old: Some(peer),
            new: next,
        });
        (Released::Released, changed)
    }

    /// Every name `peer` owns or waits for released, as its disconnect
    /// releases them: the changes of owner, in the names' order.
    pub fn release_all(&mut self, peer: PeerId) -> Vec<Change> {
        let held = self.held.get(&peer).cloned().unwrap_or_default();
        held.iter()
            .filter_map(|name| self.release(peer, name).1)
            .collect()
    }

    /// The primary owner of `name`.
    #[must_use]
    pub fn owner(&self, name: &str) -> Option<PeerId> {
        self.names
            .get(name)
            .and_then(VecDeque::front)
            .map(|first| first.peer)
    }

    /// The queue of `name`, its primary owner first.
    pub fn queue(&self, name: &str) -> impl Iterator<Item = PeerId> + '_ {
        self.names
            .get(name)
            .into_iter()
            .flatten()
            .map(|waiting| waiting.peer)
    }

    /// Every name somebody owns, in order.
    pub fn owned(&self) -> impl Iterator<Item = &str> {
        self.names.keys().map(String::as_str)
    }

    /// The names `peer` is the primary owner of, in order.
    pub fn owned_by(&self, peer: PeerId) -> impl Iterator<Item = &str> {
        self.held
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(move |name| self.owner(name) == Some(peer))
            .map(String::as_str)
    }

    /// The names `peer` owns or waits for, in order: what the policy's
    /// `send_destination` and `receive_sender` match a connection by
    /// (dbus-daemon(1)).
    pub fn held(&self, peer: PeerId) -> impl Iterator<Item = &str> {
        self.held
            .get(&peer)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// How many names `peer` owns or waits for: what its budget of names
    /// holds.
    #[must_use]
    pub fn held_by(&self, peer: PeerId) -> usize {
        self.held.get(&peer).map_or(0, BTreeSet::len)
    }

    /// Whether `peer` owns `name` or waits for it already: a request that
    /// holds nothing new.
    #[must_use]
    pub fn holds(&self, peer: PeerId, name: &str) -> bool {
        self.held
            .get(&peer)
            .is_some_and(|names| names.contains(name))
    }
}

/// `name` noted as one `peer` holds.
fn hold(held: &mut BTreeMap<PeerId, BTreeSet<String>>, peer: PeerId, name: &str) {
    held.entry(peer).or_default().insert(name.to_owned());
}

/// `name` no longer noted as one `peer` holds.
fn unhold(held: &mut BTreeMap<PeerId, BTreeSet<String>>, peer: PeerId, name: &str) {
    let emptied = held.get_mut(&peer).is_some_and(|names| {
        names.remove(name);
        names.is_empty()
    });
    if emptied {
        held.remove(&peer);
    }
}

/// The change of `name` from `old` to `new`.
fn change(name: &str, old: Option<PeerId>, new: PeerId) -> Change {
    Change {
        name: name.to_owned(),
        old,
        new: Some(new),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
    use proptest::sample::select;

    use super::{Change, Flags, Registry, Released, Requested};
    use crate::broker::PeerId;

    /// The peer `number`.
    const fn peer(number: u64) -> PeerId {
        PeerId::new(number)
    }

    /// The change of `name` from `old` to `new`.
    fn changed(name: &str, old: Option<u64>, new: Option<u64>) -> Change {
        Change {
            name: name.to_owned(),
            old: old.map(peer),
            new: new.map(peer),
        }
    }

    #[test]
    fn the_first_asker_owns_a_name_and_the_next_waits() {
        let mut names = Registry::new();
        assert_eq!(
            names.request(peer(1), "a.b", Flags::empty()),
            (Requested::PrimaryOwner, Some(changed("a.b", None, Some(1))))
        );
        assert_eq!(
            names.request(peer(1), "a.b", Flags::ALLOW_REPLACEMENT),
            (Requested::AlreadyOwner, None)
        );
        assert_eq!(
            names.request(peer(2), "a.b", Flags::empty()),
            (Requested::InQueue, None)
        );
        // Asked again, it keeps its place.
        assert_eq!(
            names.request(peer(2), "a.b", Flags::ALLOW_REPLACEMENT),
            (Requested::InQueue, None)
        );
        assert_eq!(
            names.request(peer(3), "a.b", Flags::DO_NOT_QUEUE),
            (Requested::Exists, None)
        );
        assert_eq!(names.owner("a.b"), Some(peer(1)));
        assert_eq!(names.queue("a.b").collect::<Vec<_>>(), [peer(1), peer(2)]);
        assert_eq!(names.held_by(peer(3)), 0);
        // A waiter asking not to wait leaves the queue.
        assert_eq!(
            names.request(peer(2), "a.b", Flags::DO_NOT_QUEUE),
            (Requested::Exists, None)
        );
        assert_eq!(names.queue("a.b").collect::<Vec<_>>(), [peer(1)]);
        assert_eq!(names.held_by(peer(2)), 0);
    }

    #[test]
    fn a_replacement_takes_the_name_only_where_the_owner_allows_it() {
        let mut names = Registry::new();
        names.request(peer(1), "a.b", Flags::empty());
        // Not allowed: the asker waits, or with DO_NOT_QUEUE does not.
        assert_eq!(
            names.request(peer(2), "a.b", Flags::REPLACE_EXISTING),
            (Requested::InQueue, None)
        );
        assert_eq!(
            names.request(
                peer(3),
                "a.b",
                Flags::REPLACE_EXISTING | Flags::DO_NOT_QUEUE
            ),
            (Requested::Exists, None)
        );
        names.request(peer(1), "a.b", Flags::ALLOW_REPLACEMENT);
        // Allowed: the asker that waited third takes it, from its place, and
        // the owner waits second.
        names.request(peer(4), "a.b", Flags::empty());
        assert_eq!(
            names.request(peer(4), "a.b", Flags::REPLACE_EXISTING),
            (
                Requested::PrimaryOwner,
                Some(changed("a.b", Some(1), Some(4)))
            )
        );
        assert_eq!(
            names.queue("a.b").collect::<Vec<_>>(),
            [peer(4), peer(1), peer(2)]
        );
        // An owner that asked not to wait leaves the queue when replaced.
        names.request(
            peer(4),
            "a.b",
            Flags::ALLOW_REPLACEMENT | Flags::DO_NOT_QUEUE,
        );
        assert_eq!(
            names.request(
                peer(5),
                "a.b",
                Flags::REPLACE_EXISTING | Flags::DO_NOT_QUEUE
            ),
            (
                Requested::PrimaryOwner,
                Some(changed("a.b", Some(4), Some(5)))
            )
        );
        assert_eq!(
            names.queue("a.b").collect::<Vec<_>>(),
            [peer(5), peer(1), peer(2)]
        );
        assert_eq!(names.held_by(peer(4)), 0);
    }

    #[test]
    fn a_release_hands_the_name_to_the_next_in_its_queue() {
        let mut names = Registry::new();
        assert_eq!(names.release(peer(1), "a.b"), (Released::NonExistent, None));
        names.request(peer(1), "a.b", Flags::empty());
        names.request(peer(2), "a.b", Flags::empty());
        names.request(peer(3), "a.b", Flags::empty());
        assert_eq!(names.release(peer(4), "a.b"), (Released::NotOwner, None));
        // A waiter leaves without a change of owner.
        assert_eq!(names.release(peer(3), "a.b"), (Released::Released, None));
        assert_eq!(
            names.release(peer(1), "a.b"),
            (Released::Released, Some(changed("a.b", Some(1), Some(2))))
        );
        assert_eq!(
            names.release(peer(2), "a.b"),
            (Released::Released, Some(changed("a.b", Some(2), None)))
        );
        assert_eq!(names.owner("a.b"), None);
        assert_eq!(names.owned().count(), 0);
    }

    #[test]
    fn a_disconnect_releases_every_name_owned_or_waited_for() {
        let mut names = Registry::new();
        names.request(peer(1), "a.b", Flags::empty());
        names.request(peer(1), "c.d", Flags::empty());
        names.request(peer(2), "c.d", Flags::empty());
        names.request(peer(2), "e.f", Flags::empty());
        names.request(peer(1), "e.f", Flags::empty());
        assert_eq!(names.owned_by(peer(1)).collect::<Vec<_>>(), ["a.b", "c.d"]);
        assert_eq!(names.held_by(peer(1)), 3);
        assert_eq!(
            names.release_all(peer(1)),
            [
                changed("a.b", Some(1), None),
                changed("c.d", Some(1), Some(2)),
            ]
        );
        assert_eq!(names.owned().collect::<Vec<_>>(), ["c.d", "e.f"]);
        assert_eq!(names.held_by(peer(1)), 0);
        assert_eq!(names.release_all(peer(9)), []);
    }

    #[test]
    fn each_answer_has_the_spec_s_number() {
        assert_eq!(
            [
                Requested::PrimaryOwner,
                Requested::InQueue,
                Requested::Exists,
                Requested::AlreadyOwner,
            ]
            .map(Requested::code),
            [1, 2, 3, 4]
        );
        assert_eq!(
            [
                Released::Released,
                Released::NonExistent,
                Released::NotOwner
            ]
            .map(Released::code),
            [1, 2, 3]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_requests_and_releases_keep_each_queue_whole(
            steps in proptest::collection::vec(
                (1_u64..5, select(vec!["a.b", "c.d"]), 0_u32..8, proptest::bool::ANY),
                0..60,
            ),
        ) {
            let mut names = Registry::new();
            for (number, name, bits, request) in steps {
                let before = names.owner(name);
                let (owner_changed, after_change) = if request {
                    let (answer, change) =
                        names.request(peer(number), name, Flags::from_bits_truncate(bits));
                    // The asker owns the name exactly where it was told so.
                    prop_assert_eq!(
                        names.owner(name) == Some(peer(number)),
                        matches!(answer, Requested::PrimaryOwner | Requested::AlreadyOwner)
                    );
                    (change.is_some(), change)
                } else {
                    let (_, change) = names.release(peer(number), name);
                    (change.is_some(), change)
                };
                // A change is said exactly where the owner changed, and says
                // it truly.
                prop_assert_eq!(owner_changed, names.owner(name) != before);
                if let Some(change) = after_change {
                    prop_assert_eq!(change.old, before);
                    prop_assert_eq!(change.new, names.owner(name));
                }
                // No connection waits twice, and what each holds is what the
                // queues say.
                for each in ["a.b", "c.d"] {
                    let queue: Vec<PeerId> = names.queue(each).collect();
                    let mut unique = queue.clone();
                    unique.sort_unstable();
                    unique.dedup();
                    prop_assert_eq!(unique.len(), queue.len());
                }
                for number in 1..5 {
                    let held = ["a.b", "c.d"]
                        .iter()
                        .filter(|each| names.queue(each).any(|waiting| waiting == peer(number)))
                        .count();
                    prop_assert_eq!(names.held_by(peer(number)), held);
                }
                prop_assert!(names.owned().all(|each| names.owner(each).is_some()));
            }
        }
    }
}
