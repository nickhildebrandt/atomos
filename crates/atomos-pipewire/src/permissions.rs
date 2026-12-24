// SPDX-License-Identifier: Apache-2.0

//! A client's permissions on the daemon's objects (`pipewire/permission.h`,
//! the daemon's `doc/dox/internals/access.dox`): for each object, what the
//! client may do with it, and a default for every object it names no
//! permission for.
//!
//! An object a client has no `R` on is invisible to it: the daemon tells
//! it of no such global, and takes back one it told it of. A client with
//! no `R` on the core is suspended, its messages unread, until another
//! client grants it -- which is how an access agent holds a client its
//! socket left without permissions until it has judged it.

use std::collections::BTreeMap;

bitflags::bitflags! {
    /// What a client may do with an object.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Permissions: u32 {
        /// `PW_PERM_R`: the object can be seen, and its events received.
        const READ = 0o400;
        /// `PW_PERM_W`: methods that change the object can be called.
        const WRITE = 0o200;
        /// `PW_PERM_X`: methods can be called on the object.
        const EXECUTE = 0o100;
        /// `PW_PERM_M`: the object can be the subject of metadata.
        const METADATA = 0o010;
        /// `PW_PERM_L`: a node can be linked to it where the client could
        /// see the one and not the other.
        const LINK = 0o020;
    }
}

impl Permissions {
    /// `PW_PERM_ALL`: what an unrestricted client is given on every object.
    pub const ALL: Self = Self::READ
        .union(Self::WRITE)
        .union(Self::EXECUTE)
        .union(Self::METADATA);
}

/// The object a permission is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// Every object the client has no permission of its own for
    /// (`PW_ID_ANY`).
    Default,
    /// The global of this id.
    Global(u32),
}

/// `PW_ID_ANY`: the id the protocol names [`Target::Default`] by.
pub(crate) const ANY: u32 = u32::MAX;

/// `PW_PERM_INVALID`: what the daemon's list holds for an object it keeps
/// no permission of its own for.
pub(crate) const INVALID: u32 = u32::MAX;

impl Target {
    /// The id the protocol names it by.
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::Default => ANY,
            Self::Global(id) => id,
        }
    }

    /// The target the protocol's `id` names.
    #[must_use]
    pub const fn of(id: u32) -> Self {
        if id == ANY {
            Self::Default
        } else {
            Self::Global(id)
        }
    }
}

/// One permission: a target, and what it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Permission {
    /// The object.
    pub target: Target,
    /// What the client may do with it.
    pub permissions: Permissions,
}

/// What the daemon keeps of a client's permissions, read back
/// (`Client::GetPermissions`): its default, and each object it holds a
/// permission of its own for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    /// The default, for every object not among `objects`.
    pub default: Option<Permissions>,
    /// Each object's own.
    pub objects: BTreeMap<u32, Permissions>,
}

impl Held {
    /// What the client may do with the global `id`: its own permission, or
    /// the default where it holds none.
    #[must_use]
    pub fn on(&self, id: u32) -> Permissions {
        self.objects
            .get(&id)
            .copied()
            .or(self.default)
            .unwrap_or_else(Permissions::empty)
    }

    /// The entries of one `Client::Permissions` event taken in: an entry
    /// the daemon holds as invalid -- no permission of its own -- passed
    /// over, every bit the protocol does not define kept as it came.
    pub(crate) fn take(&mut self, entries: &[(u32, u32)]) {
        for &(id, bits) in entries {
            if bits == INVALID {
                continue;
            }
            let permissions = Permissions::from_bits_retain(bits);
            match Target::of(id) {
                Target::Default => self.default = Some(permissions),
                Target::Global(global) => {
                    self.objects.insert(global, permissions);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ANY, Held, INVALID, Permissions, Target};

    /// Verifies: REQ-PIPEWIRE-6. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_permission_is_the_bit_permission_h_gives_it() {
        assert_eq!(Permissions::READ.bits(), 0o400);
        assert_eq!(Permissions::WRITE.bits(), 0o200);
        assert_eq!(Permissions::EXECUTE.bits(), 0o100);
        assert_eq!(Permissions::METADATA.bits(), 0o010);
        assert_eq!(Permissions::LINK.bits(), 0o020);
        assert_eq!(Permissions::ALL.bits(), 0o710);
    }

    /// Verifies: REQ-PIPEWIRE-6. Technique: boundary. Oracle: specification.
    #[test]
    fn the_default_is_named_by_pw_id_any_and_every_other_id_is_its_global() {
        assert_eq!(Target::Default.id(), u32::MAX);
        assert_eq!(Target::of(ANY), Target::Default);
        for id in [0, 1, u32::MAX - 1] {
            assert_eq!(Target::of(id), Target::Global(id));
            assert_eq!(Target::Global(id).id(), id);
        }
    }

    /// Verifies: REQ-PIPEWIRE-6. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_object_s_permission_is_its_own_else_the_default_else_none() {
        let mut held = Held::default();
        assert_eq!(held.on(5), Permissions::empty());
        held.take(&[
            (ANY, Permissions::READ.bits()),
            (5, (Permissions::READ | Permissions::EXECUTE).bits()),
            (6, INVALID),
            (7, 0),
            (8, 0o1000 | 0o400),
        ]);
        assert_eq!(held.default, Some(Permissions::READ));
        assert_eq!(held.on(5), Permissions::READ | Permissions::EXECUTE);
        assert_eq!(
            held.on(6),
            Permissions::READ,
            "an invalid entry is the default's"
        );
        assert_eq!(held.on(7), Permissions::empty());
        assert_eq!(
            held.on(8).bits(),
            0o1400,
            "a bit the protocol does not define is kept as it came"
        );
        assert_eq!(held.objects.len(), 3);
    }
}
