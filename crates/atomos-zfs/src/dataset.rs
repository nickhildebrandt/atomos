// SPDX-License-Identifier: Apache-2.0

//! A dataset, open (`zfs_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its
//! native properties, the room a root dataset's pool has, and each set.

use atomos_zfs_model::state::Room;

use crate::raw::{self, ffi};
use crate::{Error, Zfs, c_string};

/// A filesystem, open.
#[derive(Debug)]
pub struct Dataset<'a> {
    /// The libraries it was opened by.
    zfs: &'a Zfs,
    /// Its handle.
    handle: raw::DatasetHandle<'a>,
    /// Its name.
    name: String,
}

/// A native property atomos reads (`zfs_prop_t`, `<sys/fs/zfs.h>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Property {
    /// `keystatus`: `available` or `unavailable`, `ZFS_PROP_KEYSTATUS`.
    KeyStatus,
    /// `used`, in bytes, each reservation within it counted whole,
    /// `ZFS_PROP_USED`.
    Used,
    /// `available`, in bytes, ZFS's own reserve left out,
    /// `ZFS_PROP_AVAILABLE`.
    Available,
    /// `mountpoint`, `ZFS_PROP_MOUNTPOINT`.
    Mountpoint,
    /// `canmount`, `ZFS_PROP_CANMOUNT`.
    CanMount,
    /// `compression`, `ZFS_PROP_COMPRESSION`.
    Compression,
    /// `atime`, `ZFS_PROP_ATIME`.
    Atime,
    /// `xattr`, `ZFS_PROP_XATTR`.
    Xattr,
}

impl Property {
    /// Its number, `zfs_prop_t`'s.
    fn number(self) -> ffi::zfs_prop_t {
        match self {
            Self::KeyStatus => ffi::ZFS_PROP_KEYSTATUS,
            Self::Used => ffi::ZFS_PROP_USED,
            Self::Available => ffi::ZFS_PROP_AVAILABLE,
            Self::Mountpoint => ffi::ZFS_PROP_MOUNTPOINT,
            Self::CanMount => ffi::ZFS_PROP_CANMOUNT,
            Self::Compression => ffi::ZFS_PROP_COMPRESSION,
            Self::Atime => ffi::ZFS_PROP_ATIME,
            Self::Xattr => ffi::ZFS_PROP_XATTR,
        }
    }

    /// The one named `name` as `zfs set` names it, of those atomos reads;
    /// none for another.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "keystatus" => Self::KeyStatus,
            "used" => Self::Used,
            "available" => Self::Available,
            "mountpoint" => Self::Mountpoint,
            "canmount" => Self::CanMount,
            "compression" => Self::Compression,
            "atime" => Self::Atime,
            "xattr" => Self::Xattr,
            _ => return None,
        })
    }
}

impl<'a> Dataset<'a> {
    /// The dataset `name`, open as `handle`.
    pub(crate) fn new(zfs: &'a Zfs, handle: raw::DatasetHandle<'a>, name: &str) -> Self {
        Self {
            zfs,
            handle,
            name: name.to_owned(),
        }
    }

    /// The property `property`, as its exact text, bytes as a number
    /// (`zfs_prop_get()` with `literal`, `<libzfs.h>`); none where the
    /// dataset has no such property.
    #[doc(alias = "zfs_prop_get")]
    #[must_use]
    pub fn property(&self, property: Property) -> Option<String> {
        self.handle.property(property.number())
    }

    /// The room of its pool its datasets may fill, read of it as the
    /// pool's root dataset: its `used` and `available`
    /// ([`Property::Used`], [`Property::Available`]); none where either
    /// cannot be read as a number.
    #[doc(alias = "zfs_prop_get")]
    #[must_use]
    pub fn room(&self) -> Option<Room> {
        let bytes = |property| self.property(property)?.parse().ok();
        Some(Room {
            used: bytes(Property::Used)?,
            available: bytes(Property::Available)?,
        })
    }

    /// Its property `name` -- native or a user's -- set to `value`
    /// (`zfs_prop_set()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`], with libzfs's reason -- `EZFS_NOSPC` for a
    /// reservation the pool has no room for; [`Error::Nul`].
    #[doc(alias = "zfs_prop_set")]
    pub fn set(&self, name: &str, value: &str) -> Result<(), Error> {
        match self.handle.set(&c_string(name)?, &c_string(value)?) {
            0 => Ok(()),
            _ => Err(self
                .zfs
                .refused(format!("setting {name} of {} to {value}", self.name))),
        }
    }

    /// Its property `name` set to `value` where it says otherwise, read
    /// first where atomos reads it ([`Property::named`]); whether it was
    /// set. A property that mounts -- `mountpoint`, `canmount` -- set again
    /// to what it is would have ZFS unmount and mount again what of the
    /// dataset is mounted, which it refuses in a mount namespace of a
    /// unit's own (`EZFS_PERM`): an import run again with its pool's
    /// datasets mounted sets nothing that already holds.
    ///
    /// # Errors
    ///
    /// As [`Dataset::set`].
    #[doc(alias = "zfs_prop_set")]
    pub fn set_where_otherwise(&self, name: &str, value: &str) -> Result<bool, Error> {
        if Property::named(name)
            .and_then(|property| self.property(property))
            .is_some_and(|said| said == value)
        {
            return Ok(false);
        }
        self.set(name, value).map(|()| true)
    }
}

#[cfg(test)]
mod tests {
    use super::Property;

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning
    /// over the names of the root dataset's properties the import sets,
    /// and one atomos does not read. Oracle: zfsprops(7), each name as
    /// `zfs set` takes it.
    #[test]
    fn a_property_is_known_by_the_name_zfs_set_takes() {
        for (name, property) in [
            ("mountpoint", Property::Mountpoint),
            ("canmount", Property::CanMount),
            ("compression", Property::Compression),
            ("atime", Property::Atime),
            ("xattr", Property::Xattr),
            ("used", Property::Used),
        ] {
            assert_eq!(Property::named(name), Some(property), "{name}");
        }
        assert_eq!(Property::named("acltype"), None);
        assert_eq!(Property::named("Mountpoint"), None);
    }
}
