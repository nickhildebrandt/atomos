// SPDX-License-Identifier: Apache-2.0

//! A dataset, open (`zfs_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its
//! native properties and its user properties, the room a root dataset's
//! pool has, and each set.

use atomos_zfs_model::state::Room;
use atomos_zfs_model::{answer, nvlist};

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
    /// `refreservation`, in bytes, `0` for none,
    /// `ZFS_PROP_REFRESERVATION`.
    Refreservation,
    /// `reservation`, in bytes, `0` for none, `ZFS_PROP_RESERVATION`.
    Reservation,
    /// `compression`, by its name, `ZFS_PROP_COMPRESSION`.
    Compression,
    /// `atime`, `on` or `off`, `ZFS_PROP_ATIME`.
    Atime,
    /// `xattr`, by its name, `ZFS_PROP_XATTR`.
    Xattr,
    /// `acltype`, by the first name OpenZFS's table gives its value --
    /// `posix` for what `posixacl` names too -- `ZFS_PROP_ACLTYPE`.
    Acltype,
    /// `setuid`, `on` or `off`, `ZFS_PROP_SETUID`.
    Setuid,
    /// `devices`, `on` or `off`, `ZFS_PROP_DEVICES`.
    Devices,
    /// `mountpoint`: a path, `legacy` or `none`, `ZFS_PROP_MOUNTPOINT`.
    Mountpoint,
    /// `canmount`: `on`, `off` or `noauto`, `ZFS_PROP_CANMOUNT`.
    Canmount,
}

impl Property {
    /// Its number, `zfs_prop_t`'s.
    fn number(self) -> ffi::zfs_prop_t {
        match self {
            Self::KeyStatus => ffi::ZFS_PROP_KEYSTATUS,
            Self::Used => ffi::ZFS_PROP_USED,
            Self::Available => ffi::ZFS_PROP_AVAILABLE,
            Self::Refreservation => ffi::ZFS_PROP_REFRESERVATION,
            Self::Reservation => ffi::ZFS_PROP_RESERVATION,
            Self::Compression => ffi::ZFS_PROP_COMPRESSION,
            Self::Atime => ffi::ZFS_PROP_ATIME,
            Self::Xattr => ffi::ZFS_PROP_XATTR,
            Self::Acltype => ffi::ZFS_PROP_ACLTYPE,
            Self::Setuid => ffi::ZFS_PROP_SETUID,
            Self::Devices => ffi::ZFS_PROP_DEVICES,
            Self::Mountpoint => ffi::ZFS_PROP_MOUNTPOINT,
            Self::Canmount => ffi::ZFS_PROP_CANMOUNT,
        }
    }

    /// The property ZFS names `name`, among those atomos reads; none for
    /// any other.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "keystatus" => Self::KeyStatus,
            "used" => Self::Used,
            "available" => Self::Available,
            "refreservation" => Self::Refreservation,
            "reservation" => Self::Reservation,
            "compression" => Self::Compression,
            "atime" => Self::Atime,
            "xattr" => Self::Xattr,
            "acltype" => Self::Acltype,
            "setuid" => Self::Setuid,
            "devices" => Self::Devices,
            "mountpoint" => Self::Mountpoint,
            "canmount" => Self::Canmount,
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

    /// Its user property `name` -- a pool's root's `atomos:made` --
    /// where it is set on it or inherited (`zfs_get_user_props()`,
    /// `<libzfs.h>`), as the dataset was when it was opened.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; [`Error::Malformed`] or [`Error::Answer`] for a
    /// list that cannot be read.
    #[doc(alias = "zfs_get_user_props")]
    pub fn user_property(&self, name: &str) -> Result<Option<String>, Error> {
        let doing = format!("reading {}'s user properties", self.name);
        let answered = self.handle.user_properties();
        let packed = answered.map_err(|_| self.zfs.refused(doing))?;
        let properties = answer::user_properties(&nvlist::read(&packed)?)?;
        Ok(properties
            .into_iter()
            .find_map(|(property, value)| (property == name).then_some(value)))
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
}

#[cfg(test)]
mod tests {
    use super::Property;
    use crate::raw::ffi;

    /// Verifies: decision 0054 and zfs-tuning §12.2 (each property of the
    /// root atomos gives a pool read back through ZFS's own library, by
    /// the name `zfs get` takes). Technique: decision table over every name
    /// and one ZFS has that atomos does not read. Oracle: `zfs_prop_t` of
    /// OpenZFS 2.4.5's `<sys/fs/zfs.h>`, as the generated binding says it.
    #[test]
    fn a_property_is_read_by_the_number_zfs_gives_its_name() {
        for (name, number) in [
            ("keystatus", ffi::ZFS_PROP_KEYSTATUS),
            ("used", ffi::ZFS_PROP_USED),
            ("available", ffi::ZFS_PROP_AVAILABLE),
            ("refreservation", ffi::ZFS_PROP_REFRESERVATION),
            ("reservation", ffi::ZFS_PROP_RESERVATION),
            ("compression", ffi::ZFS_PROP_COMPRESSION),
            ("atime", ffi::ZFS_PROP_ATIME),
            ("xattr", ffi::ZFS_PROP_XATTR),
            ("acltype", ffi::ZFS_PROP_ACLTYPE),
            ("setuid", ffi::ZFS_PROP_SETUID),
            ("devices", ffi::ZFS_PROP_DEVICES),
            ("mountpoint", ffi::ZFS_PROP_MOUNTPOINT),
            ("canmount", ffi::ZFS_PROP_CANMOUNT),
        ] {
            assert_eq!(
                Property::named(name).map(Property::number),
                Some(number),
                "{name}"
            );
        }
        assert_eq!(Property::named("quota"), None);
    }
}
