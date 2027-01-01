// SPDX-License-Identifier: Apache-2.0

//! Who a connection acts for, and the one rule by which whatever the bus
//! shares out -- a receiver's outbox among its senders, the bus's
//! descriptors among its users -- is shared (decision 0240, amended
//! 2026-12-26; research `dbus-broker.md` §4.4).
//!
//! **A principal is a path:** a user, the unit of the system's service
//! manager whose own group holds the connection's process
//! ([`crate::identity`]; none where its group is no unit's own), and the
//! connection itself ([`Principal`], a connection's own from
//! `Peer::principal`). A room is shared level by level along it
//! ([`super::outbox::Shares`], which an outbox's senders' budget is held
//! in, and whatever else the bus shares out among those who fill it): among
//! the users holding of it, then among the units within the asker's user,
//! then among the connections within its unit -- so that one user's many
//! connections together hold one user's share, and one unit's many
//! connections one unit's share of it. Every app of a person runs as the
//! person's user, so a share by user alone would leave the shell to a
//! flooding app of the same person: the unit is the level that tells them
//! apart.
//!
//! **Among principals the rule is `dbus-broker`'s** (`user_charge_check`,
//! decision 0240): of what the level may hold, `room`, with `n` members
//! holding of it, the asker counted in, a member may hold at most
//! `(room - others) / (n + 1)` once its claim is added, where `others` is
//! what the other members hold ([`share`]). A lone member gets half, each
//! further one a share of what is left, and no number of members takes it
//! all: the `+ 1` is the room kept for the next to come. So it is among
//! users, and among the units within a user.
//!
//! **Among one unit's connections the share is divided evenly,** with no
//! room kept for one to come: `(room - others) / n` ([`divided`]). A
//! unit's connections are one program's, one principal's; what one of
//! them may keep from another is that program's own business, as it is
//! the program's to order what it sends. Keeping room for one to come at
//! that level too would halve what every connection may send a reader
//! once more: a lone sender would hold an eighth of a reader's budget,
//! 1 MiB of 8 -- below twice the most a desktop's session bus queued for
//! any connection (530 141 bytes, measurement 0171) -- where it holds a
//! quarter, 2 MiB, so.
//!
//! The most a member may hold is the room of the level below it, and a
//! claim must fit at every level: a user or a unit may hold more than its
//! share already -- others came after it took it, or it took one frame of
//! any length where nothing of the senders' waited -- and is held to its
//! share before anything below it.
//!
//! **Where the identity says no unit,** a connection is a place of its own
//! at the unit's level ([`Place::Alone`]): what cannot be told apart is
//! not made one -- a person's apps run under the person's own service
//! manager today, in no unit of the system's, and counted as one place
//! the first to flood a reader would leave the others nothing of it. The
//! user's level still bounds them all together (decision 0240, amended
//! 2026-12-26: the review of block busquotas, finding 1).

use std::rc::Rc;

use super::PeerId;

/// Who a connection acts for: its user, its place within the user and
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Principal {
    /// Its user (`SO_PEERCRED`).
    pub(super) user: u32,
    /// Where it stands within its user.
    pub(super) place: Place,
    /// The connection.
    pub(super) connection: PeerId,
}

/// Where a connection stands within its user, the level between the user
/// and the connection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Place {
    /// The unit whose own group holds its process, as its identity was
    /// settled, shared with the unit's other connections.
    Unit(Rc<str>),
    /// The connection alone, where its identity names no unit.
    Alone(PeerId),
}

impl Place {
    /// The place of `connection`, of `unit` where its identity names one.
    pub(super) fn of(unit: Option<&Rc<str>>, connection: PeerId) -> Self {
        unit.map_or(Self::Alone(connection), |unit| Self::Unit(Rc::clone(unit)))
    }
}

/// The most a principal of a level may hold once its claim is added: of
/// `room`, what the `others` of the level leave, shared among the level's
/// `members` -- the asker counted in -- and one to come.
pub(super) const fn share(room: usize, others: usize, members: usize) -> usize {
    room.saturating_sub(others) / members.saturating_add(1)
}

/// The most a connection of a unit may hold once its claim is added: of
/// the unit's `room`, what its `others` leave, divided evenly among its
/// `members` -- the asker counted in.
pub(super) const fn divided(room: usize, others: usize, members: usize) -> usize {
    room.saturating_sub(others) / if members == 0 { 1 } else { members }
}

#[cfg(test)]
mod tests {
    use super::{divided, share};

    /// Requirement: each level's share is `dbus-broker`'s,
    /// `(n + 1) * (h + c) - h <= left` (decision 0240): the most a member
    /// may hold is what the others leave, shared among the members and
    /// one to come. Technique: boundary -- each share at its last byte --,
    /// and exhaustive over small rooms. Oracle: decision 0240's formula,
    /// worked by hand, and solved by trying each total.
    #[test]
    fn a_principal_s_share_is_what_the_others_leave_among_its_members_and_one_to_come() {
        // A lone member: half of the room.
        assert_eq!(share(1000, 0, 1), 500);
        // A second, the first holding 400: a third of what is left.
        assert_eq!(share(1000, 400, 2), 200);
        // Whatever the room: the most `h + c` for which `dbus-broker`'s
        // `(n + 1) * (h + c) - h <= left` holds, `left` what all members
        // left of `room`, found by trying each.
        for room in 0..40_usize {
            for others in 0..=room {
                for members in 1..5_usize {
                    let most = (0..=room)
                        .filter(|total| (members + 1) * total <= room - others)
                        .max();
                    assert_eq!(Some(share(room, others, members)), most);
                }
            }
        }
        // Others holding more than the room leave nothing.
        assert_eq!(share(1000, 1001, 2), 0);
        // No overflow at the ends.
        assert_eq!(share(usize::MAX, 0, usize::MAX), 1);
        assert_eq!(share(usize::MAX, 0, 0), usize::MAX);
    }

    /// Requirement: a unit's share is divided evenly among its connections,
    /// with no room kept for one to come (decision 0240, amended
    /// 2026-12-26). Technique: boundary. Oracle: `(room - others) / n`.
    #[test]
    fn a_unit_s_share_is_divided_evenly_among_its_connections() {
        // A lone connection: the whole of its unit's.
        assert_eq!(divided(1000, 0, 1), 1000);
        // A second, the first holding 400: half of what is left.
        assert_eq!(divided(1000, 400, 2), 300);
        assert_eq!(divided(1000, 1001, 2), 0);
        // Never a division by nought.
        assert_eq!(divided(1000, 0, 0), 1000);
    }

    /// How the bus holds each place -- a unit, or a connection of no unit
    /// -- to its own reserve and its part of the pool, on a broker
    /// (decision 0240, amended 2026-12-29).
    mod places {
        use atomos_peer::unit::Placement;
        use atomos_syscall::net::MAX_DESCRIPTORS;
        use atomos_testkit::descriptors::room_for;

        use crate::broker::tests::{Bus, asking_with_fds, call_with_fds, first_text, member};
        use crate::broker::{Broker, CONNECTION_DESCRIPTORS, Peer, PeerId};
        use crate::identity::Identity;

        /// The descriptors that came from `peer` that no message took yet;
        /// `None` for a connection that is gone.
        fn waiting(broker: &Broker, peer: PeerId) -> Option<usize> {
            broker.peers.get(&peer).map(Peer::waiting_fds)
        }

        /// Verifies: REQ-BUS-114. Technique: state transition -- the holder
        /// taken and never let go, the unit's part spent, the holder gone.
        /// Oracle: the property; the share's rule, worked by hand -- a pool of
        /// 3 200: the user's share 1 600, the unit's 800, its connection's own
        /// doing's 400, one read and no second.
        ///
        /// Whatever a unit does, every other unit of its user -- and each
        /// connection of no unit, a place of its own -- can always have one
        /// more message with its descriptors read: an app whose connection
        /// holds its unit's reserve with a message it never finishes, its other
        /// connection filling its part of the pool with another, stalls its own
        /// unit alone, and its user's other app's message whose descriptors
        /// came in one read is read whole; once the holder leaves, its unit is
        /// read again (decision 0240, amended 2026-12-29). The breaker of the
        /// review of block busreadshare's finding 2.
        #[test]
        fn an_app_that_never_finishes_stalls_its_own_unit_and_its_user_s_other_apps_are_read() {
            room_for(700);
            let reserve = CONNECTION_DESCRIPTORS;
            let mut bus = Bus::sharing(4 * reserve + 5 + 3200);
            let taker = bus.join(1001);
            let holder = bus.join_in(1000, "app-a.service");
            let sibling = bus.join_in(1000, "app-a.service");
            let other_app = bus.join_in(1000, "app-b.service");
            let unplaced = bus.join(1000);
            // The holder sends a message's descriptors and never the rest.
            let (call, fds) = call_with_fds(&taker.unique_name(), "Never", MAX_DESCRIPTORS, 64);
            assert_eq!(bus.broker.receive(holder, &call[..16], fds), Ok(()));
            // Its sibling fills its part of the pool with another, and is read no
            // further: its unit stalls.
            assert!(bus.broker.admits_read(sibling));
            let (other, fds) = call_with_fds(&taker.unique_name(), "Never", MAX_DESCRIPTORS, 64);
            assert_eq!(bus.broker.receive(sibling, &other[..16], fds), Ok(()));
            assert!(!bus.broker.admits_read(sibling));
            assert_eq!(
                [holder, sibling, PeerId::new(999)].map(|peer| waiting(&bus.broker, peer)),
                [Some(MAX_DESCRIPTORS), Some(MAX_DESCRIPTORS), None]
            );
            // The user's other app, and its program of no unit: each read, a
            // message whose descriptors came in one read read whole.
            for peer in [other_app, unplaced] {
                assert!(bus.broker.admits_read(peer));
                let (call, fds) = call_with_fds(&taker.unique_name(), "Whole", 32, 0);
                assert_eq!(bus.broker.receive(peer, &call, fds), Ok(()));
                let arrived = bus.take(taker);
                assert_eq!(member(&arrived[0]), "Whole");
                assert_eq!(arrived[0].fds().len(), 32);
                assert!(bus.broker.admits_read(peer));
            }
            assert_eq!(
                bus.broker.descriptors_of(1000),
                4 + 3 * reserve + MAX_DESCRIPTORS
            );
            // The holder gone: its unit is read again.
            bus.broker.hang_up(holder);
            assert!(bus.broker.admits_read(sibling));
        }

        /// Verifies: REQ-BUS-113, REQ-BUS-114. Technique: boundary -- each
        /// share at its last descriptor and one past it. Oracle: the share's
        /// rule, worked by hand -- a pool of 2 400: the user's share 1 200, the
        /// flooded unit's 600, its first connection's whole, the user's doing
        /// 300 of it; its sibling's then a half of what the first left, 150,
        /// and 75 of that.
        ///
        /// A unit that floods another unit of its own user with calls carrying
        /// descriptors that unit never reads is held to the receiving
        /// connection's part of the pool by its user's doing -- that
        /// connection's and its sibling's, each at its last descriptor -- and
        /// told so, while the flooded unit's message whose descriptors came in
        /// one read is read whole within its reserve (decision 0240, amended
        /// 2026-12-29).
        #[test]
        fn a_unit_flooding_another_unit_of_its_user_is_held_to_its_part() {
            room_for(700);
            let reserve = CONNECTION_DESCRIPTORS;
            let mut bus = Bus::sharing(2 * reserve + 3 + 2400);
            // An outbox's budget beyond the pool's, so that the pool is the bound
            // met.
            let mut options = bus.broker.options().clone();
            options.limits.outbox_fds = 4096;
            bus.broker.configure(options);
            let flooder = bus.join_in(1000, "flooder.service");
            let victim = bus.join_in(1000, "victim.service");
            let sibling = bus.join_in(1000, "victim.service");
            let full = "the sender's share of the descriptors the destination's user may \
                        hold is full: the destination's connections have not read what was \
                        sent them";
            let flood = |bus: &mut Bus, target: PeerId, count: usize| {
                bus.send(
                    flooder,
                    asking_with_fds(&target.unique_name(), "Flood", count),
                )
                .expect("sent");
                bus.take(flooder).iter().map(first_text).collect::<Vec<_>>()
            };
            for _ in 0..6 {
                assert_eq!(flood(&mut bus, victim, 50), Vec::<String>::new());
            }
            assert_eq!(flood(&mut bus, victim, 1), [full]);
            assert_eq!(flood(&mut bus, sibling, 76), [full]);
            assert_eq!(flood(&mut bus, sibling, 75), Vec::<String>::new());
            assert_eq!(flood(&mut bus, sibling, 1), [full]);
            assert_eq!(bus.broker.descriptors_of(1000), 3 + 2 * reserve + 375);
            // The victim unit's message whose descriptors came in one read: read
            // whole, within its reserve.
            assert!(bus.broker.admits_read(victim));
            let (call, fds) = call_with_fds(&flooder.unique_name(), "Whole", 32, 0);
            assert_eq!(bus.broker.receive(victim, &call, fds), Ok(()));
            let arrived = bus.take(flooder);
            assert_eq!(member(&arrived[0]), "Whole");
            assert_eq!(arrived[0].fds().len(), 32);
        }

        /// Verifies: REQ-BUS-114. Technique: state transition -- descriptors
        /// taken before the connection is judged, then judged as of a unit
        /// whose holder holds its reserve. Oracle: the rule, worked by hand.
        ///
        /// A connection that takes descriptors before it is judged holds them
        /// in its own place's reserve, a place of its own; judged as of a unit,
        /// that reserve let go, what waits in it is charged to its part of the
        /// pool where another connection of its unit is the unit's holder
        /// (decision 0240, amended 2026-12-29).
        #[test]
        fn descriptors_taken_before_a_connection_is_judged_move_with_it_to_its_unit() {
            room_for(700);
            let reserve = CONNECTION_DESCRIPTORS;
            let mut bus = Bus::sharing(4 * reserve + 4 + 4000);
            let taker = bus.join(1001);
            let holder = bus.join_in(1000, "app-a.service");
            let (call, fds) = call_with_fds(&taker.unique_name(), "Never", 8, 64);
            assert_eq!(bus.broker.receive(holder, &call[..16], fds), Ok(()));
            // Held at its first message, it takes descriptors: its own place's.
            let late = bus.held(1000);
            let (call, fds) = call_with_fds(&taker.unique_name(), "Never", 5, 64);
            assert_eq!(bus.broker.receive(late, &call[..16], fds), Ok(()));
            assert_eq!(bus.broker.descriptors_of(1000), 2 + 2 * reserve);
            // Judged as of the holder's unit: its reserve let go, the five charged
            // to the pool.
            let unit = Some(Placement {
                slices: vec!["system.slice".to_owned()],
                unit: "app-a.service".to_owned(),
            });
            bus.broker.identify(late, Ok(Identity { unit }));
            assert_eq!(waiting(&bus.broker, late), Some(5));
            assert_eq!(bus.broker.descriptors_of(1000), 2 + reserve + 5);
            assert_eq!(bus.broker.descriptors_held(), 3 + 8 + 5);
        }
    }
}
