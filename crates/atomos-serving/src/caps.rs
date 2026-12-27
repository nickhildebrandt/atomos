// SPDX-License-Identifier: Apache-2.0

//! How many connections a service holds at once, in all and of one user:
//! its caps, typed configuration each service gives as data, and the
//! census that holds it to them.
//!
//! A connection over a cap is closed as it is accepted, as systemd closes
//! one past `MaxConnections=` and `MaxConnectionsPerSource=`
//! (systemd.socket(5)) and dbus-daemon one past its users' limits: the
//! listening socket is never paused for it, so that a person who holds
//! many cannot keep another's first connection waiting in the backlog.
//! The per-user cap is what keeps one user from the rest (CONTRIBUTING
//! §12: a single client never triggers a limit for everybody else); the
//! total is the service's own bound on what it holds. A service may keep
//! a reserve past the total for the callers its own rule admits -- power
//! keeps one for the person in front of the machine, whom nobody else's
//! connections may keep from its power -- each still held to the per-user
//! cap.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::rc::Rc;

use atomos_peer::User;

/// How many connections a service holds at once: in all, and of one user,
/// each at least one; and a reserve past the total, none unless the
/// service keeps one. A per-user cap above all that may be held is all
/// that may be held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    total: NonZeroU32,
    per_user: NonZeroU32,
    reserve: u32,
}

impl Caps {
    /// At most `total` connections at once, and `per_user` of one user's.
    #[must_use]
    pub const fn new(total: NonZeroU32, per_user: NonZeroU32) -> Self {
        Self {
            total,
            per_user,
            reserve: 0,
        }
    }

    /// `reserve` connections past the total besides, held only for the
    /// callers the service's rule admits
    /// ([`Serving::reserved_for`](crate::Serving::reserved_for)).
    #[must_use]
    pub const fn with_reserve(self, reserve: u32) -> Self {
        Self { reserve, ..self }
    }
}

/// Which cap a connection would have passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Full {
    /// The service holds its most connections.
    #[error("the service holds its most connections, {0}")]
    Total(NonZeroU32),
    /// The user holds their most connections.
    #[error("the user holds their most connections, {0}")]
    User(NonZeroU32),
}

/// The connections a service holds, counted in all and per user, held to
/// its [`Caps`]. A connection admitted holds a [`Place`] in it, which it
/// gives back as it is dropped -- however the connection ends.
#[derive(Debug, Clone)]
pub(crate) struct Census {
    caps: Caps,
    held: Rc<RefCell<Held>>,
}

/// What the census counts.
#[derive(Debug, Default)]
struct Held {
    total: u32,
    /// Each user's, by their user ID; a user holding none has no entry.
    users: BTreeMap<u32, u32>,
}

impl Census {
    /// A census held to `caps`, counting nothing yet.
    pub(crate) fn new(caps: Caps) -> Self {
        Self {
            caps,
            held: Rc::new(RefCell::new(Held::default())),
        }
    }

    /// A place for a connection of `user`, where neither cap is reached
    /// -- or, the total reached, where the reserve is not and `reserved`
    /// says the service's rule admits its caller.
    ///
    /// # Errors
    ///
    /// [`Full`]: the cap that is reached, the total first.
    pub(crate) fn admit(&self, user: User, reserved: impl FnOnce() -> bool) -> Result<Place, Full> {
        self.admit_uid(user.uid(), reserved)
    }

    /// [`admit`](Self::admit), for the user of ID `uid`.
    fn admit_uid(&self, uid: u32, reserved: impl FnOnce() -> bool) -> Result<Place, Full> {
        let mut held = self.held.borrow_mut();
        let total = self.caps.total.get();
        if held.total >= total
            && !(held.total < total.saturating_add(self.caps.reserve) && reserved())
        {
            return Err(Full::Total(self.caps.total));
        }
        // All that may be held is at least the total, which is above nought.
        let per_user = self
            .caps
            .per_user
            .min(self.caps.total.saturating_add(self.caps.reserve));
        let users = held.users.entry(uid).or_default();
        if *users >= per_user.get() {
            return Err(Full::User(per_user));
        }
        *users += 1;
        held.total += 1;
        Ok(Place {
            held: Rc::clone(&self.held),
            uid,
        })
    }
}

/// A connection's place among those its service holds under its
/// [`Caps`], given back as it is dropped.
#[derive(Debug)]
pub struct Place {
    held: Rc<RefCell<Held>>,
    /// The ID of the user whose connection holds it.
    uid: u32,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self.held.borrow_mut();
        held.total = held.total.saturating_sub(1);
        // A place's user is counted from its admission to its end.
        let users = held.users.entry(self.uid).or_default();
        *users = users.saturating_sub(1);
        if *users == 0 {
            held.users.remove(&self.uid);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::*;

    use super::{Caps, Census, Full};

    /// A cap of `count`.
    fn cap(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a cap above nought")
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_user_at_their_cap_is_refused_while_another_is_admitted_up_to_the_total() {
        let census = Census::new(Caps::new(cap(3), cap(2)));
        let first = census.admit_uid(1000, || false).expect("the first of 1000");
        let _second = census
            .admit_uid(1000, || false)
            .expect("the second of 1000");
        assert_eq!(
            census.admit_uid(1000, || false).err(),
            Some(Full::User(cap(2)))
        );
        // Another user is not held to the first one's count.
        let _other = census.admit_uid(1001, || false).expect("the first of 1001");
        assert_eq!(census.held.borrow().total, 3);
        // The total reached refuses everyone, and is said first.
        assert_eq!(
            census.admit_uid(1002, || false).err(),
            Some(Full::Total(cap(3)))
        );
        assert_eq!(
            census.admit_uid(1000, || false).err(),
            Some(Full::Total(cap(3)))
        );
        // A connection that ends gives its place back.
        drop(first);
        assert_eq!(census.held.borrow().total, 2);
        let _again = census.admit_uid(1000, || false).expect("1000 again");
        assert_eq!(
            Full::User(cap(2)).to_string(),
            "the user holds their most connections, 2"
        );
        assert_eq!(
            Full::Total(cap(3)).to_string(),
            "the service holds its most connections, 3"
        );
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_per_user_cap_above_the_total_is_the_total() {
        let census = Census::new(Caps::new(cap(4), cap(9)));
        let held: Vec<_> = (0..4)
            .map(|_| census.admit_uid(1000, || false).expect("held"))
            .collect();
        assert_eq!(
            census.admit_uid(1000, || true).err(),
            Some(Full::Total(cap(4)))
        );
        drop(held);
        // With a reserve, it is all that may be held.
        let census = Census::new(Caps::new(cap(2), cap(9)).with_reserve(1));
        let _held: Vec<_> = (0..3)
            .map(|_| census.admit_uid(1000, || true).expect("held"))
            .collect();
        assert_eq!(
            census.admit_uid(1000, || true).err(),
            Some(Full::Total(cap(2)))
        );
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    ///
    /// Past the total, the reserve holds only whom the service's rule
    /// admits -- its rule asked only there -- each still within the
    /// per-user cap, and no more than the reserve.
    #[test]
    fn the_reserve_past_the_total_holds_only_whom_the_rule_admits() {
        let census = Census::new(Caps::new(cap(1), cap(1)).with_reserve(2));
        let _first = census
            .admit_uid(1000, || panic!("the rule asked below the total"))
            .expect("the first");
        assert_eq!(
            census.admit_uid(1001, || false).err(),
            Some(Full::Total(cap(1)))
        );
        let _reserved = census.admit_uid(0, || true).expect("the first reserved");
        // The per-user cap holds in the reserve too.
        assert_eq!(census.admit_uid(0, || true).err(), Some(Full::User(cap(1))));
        let _last = census.admit_uid(2, || true).expect("the second reserved");
        // The reserve full, the rule admits nobody more.
        assert_eq!(
            census.admit_uid(3, || true).err(),
            Some(Full::Total(cap(1)))
        );
        assert_eq!(census.held.borrow().total, 3);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SERVING-3. Technique: property. Oracle: specification.
        ///
        /// Over any order of admissions and ends, the census never holds
        /// more than the total nor more than the per-user cap of one user,
        /// refuses exactly where a cap is reached, and counts what a model
        /// of the places held counts.
        #[test]
        fn the_census_holds_its_caps_and_counts_what_is_held(
            total in 1..8_u32,
            per_user in 1..8_u32,
            steps in proptest::collection::vec((any::<bool>(), 0..4_u32), 0..64),
        ) {
            let caps = Caps::new(cap(total), cap(per_user));
            let census = Census::new(caps);
            let mut places = Vec::new();
            for (admit, uid) in steps {
                if admit {
                    let users = u32::try_from(places.iter().filter(|(held, _)| *held == uid).count())
                        .expect("a count");
                    let all = u32::try_from(places.len()).expect("a count");
                    match census.admit_uid(uid, || false) {
                        Ok(place) => {
                            prop_assert!(all < caps.total.get());
                            prop_assert!(users < caps.per_user.get());
                            places.push((uid, place));
                        }
                        Err(Full::Total(_)) => prop_assert_eq!(all, caps.total.get()),
                        Err(Full::User(_)) => {
                            prop_assert!(all < caps.total.get());
                            prop_assert_eq!(users, caps.per_user.get());
                        }
                    }
                } else if let Some(index) = places.iter().position(|(held, _)| *held == uid) {
                    places.swap_remove(index);
                }
                prop_assert_eq!(census.held.borrow().total, u32::try_from(places.len()).expect("a count"));
            }
            drop(places);
            prop_assert_eq!(census.held.borrow().total, 0);
            prop_assert!(census.held.borrow().users.is_empty());
        }
    }
}
