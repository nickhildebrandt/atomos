// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/user.c`; its `user_charge` reckoning read and rewritten, no line
//! translated, the budgets, their numbers and the end of a reader that leaves the bus's own
//! messages unread atomos's own.
//!
//! What each connection may hold of the bus: its budget (decision 0240).
//!
//! A connection's outbox, match rules, pending replies and owned names each
//! have a budget, counted per connection, so that what one connection
//! holds counts against no other's (CONTRIBUTING §12, "Everything has a
//! rate limit"). Over budget, the bus answers the sender with
//! `org.freedesktop.DBus.Error.LimitsExceeded` where the sender asked for
//! what would go over -- a rule, a name, one call too many waiting, a call
//! beyond its share of its callee's outbox -- as `dbus-broker` does.
//!
//! **An outbox is shared out** ([`crate::broker::Outbox`]): what a
//! connection is sent unasked is charged to its sender, each sender held
//! to a fair share; the replies to its own calls, and the bus's own
//! messages, each have the budget besides. So no sender's messages, nor
//! any number of senders', end a connection: a reader is ended only where
//! it takes nothing of an outbox over its budget for [`Limits::stall`], or
//! leaves a whole budget of the bus's own messages unread -- about 30 000
//! `NameOwnerChanged`, which a reader that pauses while others make the bus
//! say that much, taking and giving back names, can reach before its
//! patience is up, as `dbus-broker` ends it at its quota. The bus never drops a
//! message somebody waits for and goes on as if it had been delivered: a
//! reply with no room is answered by the bus's `LimitsExceeded` in its
//! place, and a client that leaves the bus's own unread is ended -- one
//! that missed a `NameOwnerChanged` would go on with a wrong picture of
//! the bus, where a client whose connection ends knows it.
//!
//! **Shared out by principal** (decision 0240, amended 2026-12-26;
//! research `dbus-broker.md` §4.4): a receiver's senders' budget is divided
//! by user, then by unit within a user, then by connection within a unit,
//! so that one user's many connections together hold one user's share
//! ([`crate::broker::Outbox`]); each user may hold at most
//! [`Limits::connections`] connections at once, and a reserve of the
//! descriptors the bus may hold for its reads and a fair share of the rest,
//! the bus keeping a reserve of its own
//! ([`crate::broker::RESERVED_DESCRIPTORS`], [`crate::broker::CONNECTION_DESCRIPTORS`]).
//!
//! **The numbers** sit high on purpose, so that nothing in ordinary use
//! meets them, and each is said with its reason below. They were held to a
//! desktop's session bus measured over ten days (measurement 0171), to the
//! connections each user held on a desktop's two buses (measurement 0171's
//! addendum of 2026-12-26), and to the two references: `dbus-daemon`'s
//! system bus and `dbus-broker`'s launcher. The system bus's
//! ([`Limits::default`]) and the session bus's ([`Limits::session`]) differ
//! where the session bus's clients hold more -- match rules, and the
//! connections of its one user -- and in the longest message each takes.

use std::time::Duration;

use atomos_dbus::connection::REPLY_TIMEOUT;

/// The longest match rule a connection may add, in bytes of its text:
/// `dbus-daemon`'s `DBUS_MAXIMUM_MATCH_RULE_LENGTH`, which it refuses
/// longer ones by with `LimitsExceeded` as the bus does, and four times
/// the longest rule measured on a desktop's session bus, 269 bytes. With
/// [`Limits::match_rules`] it bounds the memory a connection's rules hold.
pub const LONGEST_MATCH_RULE: usize = 1024;

/// What each connection may hold of the bus. A record: the launcher may set
/// other numbers for a bus of its own, a test lowers them to reach them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The bytes that may wait in a connection's outbox, each frame
    /// counted with its place in the queue: for its senders together, for
    /// the replies to its calls, and for the bus's own messages, each. Where
    /// nothing of one of them waits, a frame of it is taken whatever its
    /// length, so that a message as long as a message may be still reaches
    /// a reader that drains.
    pub outbox_bytes: usize,
    /// The descriptors that may wait in a connection's outbox, the bus's
    /// own until they are written, shared out as its bytes are.
    pub outbox_fds: usize,
    /// The match rules a connection may hold, each counted as often as it
    /// was added.
    pub match_rules: usize,
    /// The calls a connection may wait for replies to at once.
    pub pending_replies: usize,
    /// The well-known names a connection may own or wait for at once.
    pub names: usize,
    /// How long a connection may take nothing of an outbox over its budget
    /// before the bus ends it.
    pub stall: Duration,
    /// The connections one user may hold on the bus at once: one more is
    /// refused as it is accepted, before its `Hello`.
    pub connections: usize,
    /// The longest message the bus takes, in bytes, its header and body
    /// together: a connection that sends a longer one is ended, as
    /// `dbus-daemon` ends it (`max_message_size`), and a message its
    /// sender's name, written in, makes longer is refused.
    pub longest_message: usize,
}

impl Limits {
    /// The bytes that may wait for a connection: 8 MiB, the figure per
    /// connection `dbus-broker`'s launcher starts from (it charges 64 times
    /// as much to each user), and 15 times the most that waited for any
    /// connection on a desktop's session bus in ten days, 530 141 bytes
    /// for its shell. `dbus-daemon`'s system bus allows 127 MiB, 16 times
    /// as much, which lets a few hundred stalled readers hold tens of
    /// gigabytes.
    pub const OUTBOX_BYTES: usize = 8 * 1024 * 1024;

    /// The descriptors that may wait for a connection: 64, as both
    /// references allow (`max_outgoing_unix_fds`), and 21 times the most
    /// that waited on the session bus measured, 3.
    pub const OUTBOX_FDS: usize = 64;

    /// The match rules a connection may hold: 512, `dbus-daemon`'s system
    /// bus, and 2.4 times the most any connection held on the session bus
    /// measured, 209 for its shell -- where `dbus-broker`'s 256 would leave
    /// it 1.2 times.
    pub const MATCH_RULES: usize = 512;

    /// The calls a connection may wait for at once, on either bus: 1 024,
    /// eight times `dbus-daemon`'s system bus (128), which its services have
    /// lived with for years, for the session bus's clients that call many
    /// services at once. A waiting call costs the bus about a hundred
    /// bytes, so the budget holds a connection to about 100 KiB of them.
    /// `dbus-daemon` keeps no peak of them, so the session bus was watched
    /// as a monitor for 15 minutes (measurement 0171): no caller waited for
    /// more than 2 at once, an idle desktop's floor, which sizes no budget
    /// below this one.
    pub const PENDING_REPLIES: usize = 1024;

    /// The names a connection may own or wait for: 512, `dbus-daemon`'s
    /// system bus, and 27 times the most any connection held on the session
    /// bus measured, 19 for its shell.
    pub const NAMES: usize = 512;

    /// How long a connection may take nothing of an outbox over its budget:
    /// 25 s, how long libdbus, GDBus and sd-bus wait for a reply by default
    /// ([`REPLY_TIMEOUT`]). A client that reads nothing for as long has
    /// given up on every call it made; one that reads anything in that time
    /// is waited for again.
    pub const STALL: Duration = REPLY_TIMEOUT;

    /// The match rules a connection may hold on a session bus: 4 096, 19.6
    /// times the most any connection held on the session bus measured, 209
    /// for its shell, the room the other budgets have (15 to 27 times).
    /// `dbus-daemon`'s `session.conf` allows 50 000; a rule of at most
    /// [`LONGEST_MATCH_RULE`] bytes, kept twice by the match index, holds
    /// the bus to 8 MiB of them for a connection, as its outbox may.
    pub const SESSION_MATCH_RULES: usize = 4096;

    /// The connections one user may hold on a system bus: 256,
    /// `dbus-daemon`'s system bus (`max_connections_per_user`), and 4.2
    /// times the most one user held on a desktop's system bus, 61 for the
    /// person at its seat beside root's 20 (measurement 0171's addendum).
    /// `dbus-broker`'s 64 would leave that person 1.05 times. Each
    /// connection costs the bus two descriptors -- its socket and its
    /// process's pidfd -- so the cap holds a user to 512 of them before
    /// what its connections pass.
    pub const CONNECTIONS: usize = 256;

    /// The connections one user may hold on a session bus: 2 048, 21.8
    /// times the 94 a desktop's person held on theirs (measurement 0171's
    /// addendum; 97 in its ten days), the room the other budgets have (15
    /// to 27 times), and `dbus-daemon`'s bound of a whole bus's connections
    /// (`max_completed_connections`). A session bus serves one person, so
    /// its cap is all but the bus's; `dbus-daemon`'s `session.conf` allows
    /// 100 000.
    pub const SESSION_CONNECTIONS: usize = 2048;

    /// The longest message a system bus takes: 32 MiB, `dbus-daemon`'s
    /// system bus (`max_message_size`), which every client of a system bus
    /// has been built against for as long as it has existed, and 63 times
    /// the longest message on a desktop's session bus in ten days -- no
    /// message there was longer than the 530 141 bytes the most queued
    /// for or from one connection (measurement 0171). It bounds what one
    /// connection makes the bus gather and keep beyond its budgets to a
    /// quarter of the spec's (decision 0240, "What it leaves").
    pub const LONGEST_MESSAGE: usize = 32 << 20;

    /// The longest message a session bus takes: the spec's 128 MiB
    /// ([`LONGEST_MESSAGE`](atomos_dbus::marshalling::LONGEST_MESSAGE)), as
    /// `dbus-daemon`'s `session.conf` and `dbus-broker` take on a session
    /// bus: a person's programs may send each other what the spec allows,
    /// and nothing measured says which of them relies on it.
    pub const SESSION_LONGEST_MESSAGE: usize = atomos_dbus::marshalling::LONGEST_MESSAGE;

    /// The budgets of a system bus, which its services share with every
    /// user's programs.
    #[must_use]
    pub const fn system() -> Self {
        Self {
            outbox_bytes: Self::OUTBOX_BYTES,
            outbox_fds: Self::OUTBOX_FDS,
            match_rules: Self::MATCH_RULES,
            pending_replies: Self::PENDING_REPLIES,
            names: Self::NAMES,
            stall: Self::STALL,
            connections: Self::CONNECTIONS,
            longest_message: Self::LONGEST_MESSAGE,
        }
    }

    /// The budgets of a session bus, one user's own: more match rules and
    /// connections than a system bus's, for a desktop shell and its
    /// programs, and the spec's longest message, which the launcher
    /// chooses for a session bus.
    #[must_use]
    pub const fn session() -> Self {
        Self {
            match_rules: Self::SESSION_MATCH_RULES,
            connections: Self::SESSION_CONNECTIONS,
            longest_message: Self::SESSION_LONGEST_MESSAGE,
            ..Self::system()
        }
    }
}

impl Default for Limits {
    /// A system bus's, the stricter: [`Limits::system`].
    fn default() -> Self {
        Self::system()
    }
}

/// What a connection holds of the bus, against its [`Limits`]: what
/// `dbus-daemon`'s `GetConnectionStats` tells, and what the tests hold the
/// budgets to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Usage {
    /// The bytes waiting in its outbox, each frame counted with its place.
    pub outbox_bytes: usize,
    /// The descriptors waiting in its outbox.
    pub outbox_fds: usize,
    /// The frames waiting in its outbox.
    pub outbox_frames: usize,
    /// Its match rules, each counted as often as it was added.
    pub match_rules: usize,
    /// The calls it waits for replies to.
    pub pending_replies: usize,
    /// The well-known names it owns or waits for.
    pub names: usize,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{LONGEST_MATCH_RULE, Limits};

    #[test]
    fn the_default_budgets_are_the_derived_numbers() {
        let limits = Limits::default();
        assert_eq!(limits.outbox_bytes, 8 << 20);
        assert_eq!(limits.outbox_fds, 64);
        assert_eq!(limits.match_rules, 512);
        assert_eq!(limits.pending_replies, 1024);
        assert_eq!(limits.names, 512);
        assert_eq!(limits.stall, Duration::from_secs(25));
        assert_eq!(limits.stall, super::REPLY_TIMEOUT);
        assert_eq!(LONGEST_MATCH_RULE, 1024);
        assert_eq!(limits.connections, 256);
        assert_eq!(limits.longest_message, 32 << 20);
        // Above what a desktop's session bus was measured to hold.
        assert!(limits.outbox_bytes > 15 * 530_141);
        assert!(limits.match_rules > 2 * 209);
        assert!(limits.names > 19 && limits.outbox_fds > 3);
        // Above the connections a desktop's person held on its system bus,
        // and the longest message measured.
        assert!(limits.connections > 4 * 61);
        assert!(limits.longest_message > 63 * 530_141);
        assert_eq!(limits, Limits::system());
    }

    /// Requirement: a session bus holds more rules and connections, takes
    /// the spec's longest message, and is alike in the rest (decision 0240,
    /// amended 2026-12-26). Technique: partition, by bus. Oracle: the
    /// derivations above and the spec's 128 MiB.
    #[test]
    fn a_session_bus_holds_more_rules_and_connections_and_the_rest_alike() {
        let session = Limits::session();
        assert_eq!(session.match_rules, 4096);
        assert_eq!(session.connections, 2048);
        assert_eq!(session.longest_message, 128 << 20);
        // The room every other budget has over the session bus measured.
        assert!(session.match_rules >= 15 * 209 && session.match_rules <= 27 * 209);
        assert!(session.connections >= 15 * 94 && session.connections <= 27 * 94);
        assert_eq!(
            Limits {
                match_rules: 512,
                connections: 256,
                longest_message: 32 << 20,
                ..session
            },
            Limits::system()
        );
    }
}
