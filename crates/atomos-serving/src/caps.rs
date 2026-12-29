// SPDX-License-Identifier: Apache-2.0

//! How many connections a service holds at once, in all and of one
//! source: its caps, typed configuration each service gives as data, which
//! its [`Census`](crate::Census) holds it to.
//!
//! A connection over a cap is closed as it is accepted, as systemd closes
//! one past `MaxConnections=` and `MaxConnectionsPerSource=`
//! (systemd.socket(5)) and dbus-daemon one past its users' limits: the
//! listening socket is never paused for it, so that a person who holds
//! many cannot keep another's first connection waiting in the backlog.
//! The per-source cap is what keeps one user or one peer from the rest (CONTRIBUTING
//! §12: a single client never triggers a limit for everybody else); the
//! total is the service's own bound on what it holds. A service may keep
//! a reserve past the total for the callers its own rule admits -- power
//! keeps one for the person in front of the machine, whom nobody else's
//! connections may keep from its power -- each still held to the
//! per-source cap.

use std::num::NonZeroU32;

/// How many connections a service holds at once: in all, and of one
/// source -- a user of a Unix socket, an address of a TCP peer --, each at
/// least one; and a reserve past the total, none unless the service keeps
/// one. A per-source cap above all that may be held is all that may be
/// held. A drive whose threads each bound what they hold counts no total
/// ([`Caps::per_source`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub(crate) total: Option<NonZeroU32>,
    per_source: NonZeroU32,
    pub(crate) reserve: u32,
}

impl Caps {
    /// At most `total` connections at once, and `per_source` of one
    /// source's.
    #[must_use]
    pub const fn new(total: NonZeroU32, per_source: NonZeroU32) -> Self {
        Self {
            total: Some(total),
            per_source,
            reserve: 0,
        }
    }

    /// At most `per_source` connections of one source's at once, and no
    /// total: the drive bounds what it holds itself, as each of
    /// atomos-reactor's threads does, so that no count is shared by every
    /// admission of every thread.
    #[must_use]
    pub const fn per_source(per_source: NonZeroU32) -> Self {
        Self {
            total: None,
            per_source,
            reserve: 0,
        }
    }

    /// `reserve` connections past the total besides, held only for the
    /// callers the service's rule admits
    /// ([`Serving::reserved_for`](crate::Serving::reserved_for)); none
    /// where there is no total.
    #[must_use]
    pub const fn with_reserve(self, reserve: u32) -> Self {
        Self { reserve, ..self }
    }

    /// The cap of one source: its own, or all that may be held where that
    /// is less.
    pub(crate) fn source_cap(&self) -> NonZeroU32 {
        self.total.map_or(self.per_source, |total| {
            self.per_source.min(total.saturating_add(self.reserve))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::Caps;

    /// A cap of `count`.
    fn cap(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a cap above nought")
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_source_s_cap_is_at_most_all_that_may_be_held() {
        assert_eq!(Caps::new(cap(4), cap(2)).source_cap(), cap(2));
        assert_eq!(Caps::new(cap(4), cap(9)).source_cap(), cap(4));
        assert_eq!(
            Caps::new(cap(4), cap(9)).with_reserve(2).source_cap(),
            cap(6)
        );
        assert_eq!(Caps::per_source(cap(9)).source_cap(), cap(9));
        assert_eq!(
            Caps::per_source(cap(9)).with_reserve(2).source_cap(),
            cap(9)
        );
    }
}
