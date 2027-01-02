// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/rs/server_impl/mod.rs`, `src/server_api.rs`,
//! `src/types/server.rs`; restructured into one module of the names of what a
//! server holds.
//!
//! The names of what a server holds: an object of a client, a client, a
//! global; and why an id names nothing, and why a client went.
//!
//! Each carries a serial beside its number, so that a number used again --
//! an object id a client frees and takes anew, a client's slot after it
//! went -- never names its predecessor's successor.

use std::cmp::Ordering;
use std::fmt;

use wayland_backend::protocol::{ANONYMOUS_INTERFACE, Interface, ProtocolError, same_interface};

/// An object of a client, as the server names it.
#[derive(Clone)]
pub struct ObjectId {
    /// Its id on the wire; 0 for the null object.
    pub(crate) protocol_id: u32,
    /// Which object of that id it is.
    pub(crate) serial: u32,
    /// The client it is of.
    pub(crate) client: ClientId,
    /// Its interface.
    pub(crate) interface: &'static Interface,
}

impl ObjectId {
    /// The null object: no object of any client.
    #[must_use]
    pub fn null() -> Self {
        Self {
            protocol_id: 0,
            serial: 0,
            client: ClientId {
                index: 0,
                serial: 0,
            },
            interface: &ANONYMOUS_INTERFACE,
        }
    }

    /// Whether this is the null object.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        self.protocol_id == 0
    }

    /// Its interface.
    #[must_use]
    pub const fn interface(&self) -> &'static Interface {
        self.interface
    }

    /// Whether `other` is of the same client: never for the null object,
    /// which is of no client (wayland-rs 22e57a5, after 0.3.17, where two
    /// null objects counted as one client's).
    #[must_use]
    pub fn same_client_as(&self, other: &Self) -> bool {
        !self.is_null() && !other.is_null() && self.client == other.client
    }

    /// Its id on the wire.
    #[must_use]
    pub const fn protocol_id(&self) -> u32 {
        self.protocol_id
    }
}

impl PartialEq for ObjectId {
    fn eq(&self, other: &Self) -> bool {
        self.protocol_id == other.protocol_id
            && self.serial == other.serial
            && self.client == other.client
            && same_interface(self.interface, other.interface)
    }
}

impl Eq for ObjectId {}

/// By its client, then its id on the wire, which object of that id it is,
/// and its interface's name: an order the same in every run that makes the
/// same objects, and one that holds two equal exactly where `==` does.
impl Ord for ObjectId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.client
            .cmp(&other.client)
            .then(self.protocol_id.cmp(&other.protocol_id))
            .then(self.serial.cmp(&other.serial))
            .then_with(|| self.interface.name.cmp(other.interface.name))
    }
}

impl PartialOrd for ObjectId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::hash::Hash for ObjectId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.protocol_id.hash(state);
        self.serial.hash(state);
        self.client.hash(state);
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}@{}[{}]",
            self.interface.name, self.protocol_id, self.client.index
        )
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ObjectId({self}, {})", self.serial)
    }
}

/// A client of a display, ordered by its slot, then by which client of
/// that slot it is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId {
    /// Its slot among the display's clients.
    pub(crate) index: u32,
    /// Which client of that slot it is.
    pub(crate) serial: u32,
}

/// A global of a display.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GlobalId {
    /// Its name in `wl_registry`: the next of the registry's count, never
    /// another global's.
    pub(crate) name: u32,
    /// Which global of that name it is.
    pub(crate) serial: u32,
}

atomos_error::error! {
    /// An id that names nothing: an object destroyed, of a client gone, or of
    /// another interface; a client or a global gone.
    #[error("the id names no object, client or global the display holds")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InvalidId;
}

atomos_error::error! {
    /// Why an event was not sent.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unsent {
        /// The object is none the display holds, or the event or its
        /// arguments are not its interface's ([`InvalidId`]).
        #[error("the object is gone, or the event or its arguments are not of its interface")]
        Invalid,
        /// The event is newer than its object, whose client cannot parse it: a
        /// fault of the handler's, which a test build stops at
        /// ([`crate::Handle::send_event`]).
        #[error(
            "{interface}#{id}.{event}: the event is of version {since}, the object of version {version}"
        )]
        Newer {
            /// The object's interface.
            interface: &'static str,
            /// The object's id.
            id: u32,
            /// The event.
            event: &'static str,
            /// The event's version.
            since: u32,
            /// The object's.
            version: u32,
        },
    }
}

impl From<InvalidId> for Unsent {
    fn from(InvalidId: InvalidId) -> Self {
        Self::Invalid
    }
}

impl From<Unsent> for InvalidId {
    fn from(_: Unsent) -> Self {
        Self
    }
}

/// Why a client was disconnected.
#[derive(Debug, Clone)]
pub enum DisconnectReason {
    /// Its connection ended, or the server ended it without a word.
    ConnectionClosed,
    /// It read too little of what it was told: the events queued for it
    /// came past [`crate::bounds::OUTGOING_BYTES`] or
    /// [`crate::bounds::OUTGOING_DESCRIPTORS`], and it was ended without a
    /// word, which it would not read.
    Backlogged,
    /// It was told `wl_display.error`: what it was told.
    ProtocolError(ProtocolError),
}

#[cfg(test)]
mod tests {
    use wayland_backend::protocol::Interface;

    use super::{ClientId, GlobalId, ObjectId};

    static SURFACE: Interface = Interface {
        name: "wl_surface",
        version: 6,
        requests: &[],
        events: &[],
        c_ptr: None,
    };

    fn object(client: u32, protocol_id: u32) -> ObjectId {
        ObjectId {
            protocol_id,
            serial: 1,
            client: ClientId {
                index: client,
                serial: 1,
            },
            interface: &SURFACE,
        }
    }

    /// Verifies: R22.32. Technique: partition -- two objects of one client,
    /// of two clients, one null and two nulls (wayland-rs 22e57a5, taken
    /// into the adopted backend). Oracle: specification -- the null object
    /// is of no client.
    #[test]
    fn the_null_object_is_of_no_client_and_two_of_one_client_are() {
        assert!(object(1, 3).same_client_as(&object(1, 4)));
        assert!(!object(1, 3).same_client_as(&object(2, 3)));
        assert!(!ObjectId::null().same_client_as(&object(0, 3)));
        assert!(!object(0, 3).same_client_as(&ObjectId::null()));
        assert!(!ObjectId::null().same_client_as(&ObjectId::null()));
    }

    /// Verifies: R22.32. Technique: partition. Oracle: specification -- an
    /// object is named by its id, its serial, its client and its interface.
    #[test]
    fn an_object_is_equal_to_itself_alone_and_says_where_it_is() {
        let surface = object(2, 7);
        assert_eq!(surface, object(2, 7));
        assert_ne!(surface, object(2, 8));
        assert_ne!(surface, object(3, 7));
        assert_eq!(surface.to_string(), "wl_surface@7[2]");
        assert_eq!(format!("{surface:?}"), "ObjectId(wl_surface@7[2], 1)");
        assert_eq!(surface.protocol_id(), 7);
        assert_eq!(surface.interface().name, "wl_surface");
        assert!(ObjectId::null().is_null());
        assert!(!surface.is_null());
    }

    /// Verifies: R22.32. Technique: partition -- of one client and of
    /// two, of one id and of two. Oracle: specification -- objects ordered
    /// by their client, then their id, and equal where `==` holds.
    #[test]
    fn objects_are_ordered_by_their_client_then_their_id() {
        assert!(object(1, 3) < object(1, 4));
        assert!(object(1, 9) < object(2, 1));
        assert_eq!(object(2, 7).cmp(&object(2, 7)), std::cmp::Ordering::Equal);
        assert_eq!(
            object(2, 7).partial_cmp(&object(1, 7)),
            Some(std::cmp::Ordering::Greater)
        );
        let client = |index| ClientId { index, serial: 1 };
        assert!(client(0) < client(1));
    }

    /// What every id is: said for the log, compared, hashed, cloned, and
    /// sent and shared between threads.
    const fn an_id<T: std::fmt::Debug + Clone + Eq + std::hash::Hash + Send + Sync>() {}

    /// What an object's id is besides: said to a person.
    const fn said_to_a_person<T: std::fmt::Display>() {}

    /// Verifies: R22.32. Technique: compile-time check. Oracle:
    /// wayland-backend 0.3.17's `tests/rs_sys_impls.rs` `server::test_impls`
    /// (its ids' traits): an id that lacks one fails to compile here.
    #[test]
    fn every_id_is_said_compared_hashed_cloned_and_goes_between_threads() {
        const {
            an_id::<ObjectId>();
            an_id::<ClientId>();
            an_id::<GlobalId>();
            said_to_a_person::<ObjectId>();
        }
    }
}
