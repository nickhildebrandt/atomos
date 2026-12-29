// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/user.c`; the fair share of `user_charge_check` read and
//! rewritten, no line translated, applied level by level along a principal of user, unit and
//! connection, which is atomos's own.
//!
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
}
