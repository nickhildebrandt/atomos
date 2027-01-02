// SPDX-License-Identifier: Apache-2.0

//! A dataset -- a filesystem, a volume or a snapshot -- open
//! (`zfs_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its native properties,
//! the room a root dataset's pool has, its user properties -- a pool's
//! root's `atomos:made`, a snapshot's `atomos:generation` -- and each set,
//! and the names of those it holds as it received them.

use atomos_zfs_model::answer;
use atomos_zfs_model::nvlist;
use atomos_zfs_model::state::Room;

use crate::raw::{self, ffi};
use crate::snapshots::room_refused;
use crate::{Error, KernelCode, Zfs, c_string};

/// A filesystem, a volume or a snapshot, open.
///
/// Its native properties are read as libzfs fetched them when it was
/// opened (`get_stats()`, `libzfs_dataset.c`), or as its own set left
/// them: after another act on the dataset -- a key loaded, a receive --
/// it is opened again to read them anew.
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
    /// `receive_resume_token`: what a receive cut short on the inter-site
    /// path kept of where it stood, which the copy reads the remainder it
    /// asks its sender for of ([`crate::Zfs::remainder`]),
    /// `ZFS_PROP_RECEIVE_RESUME_TOKEN`.
    ResumeToken,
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
    /// `guid`: what names a dataset or a snapshot wherever a stream takes
    /// it, a decimal number, `ZFS_PROP_GUID`.
    Guid,
    /// `type`: `filesystem`, `volume`, `snapshot` or `bookmark`,
    /// `ZFS_PROP_TYPE`.
    Type,
    /// `encryption`: `off`, or the cipher, as `aes-256-gcm`,
    /// `ZFS_PROP_ENCRYPTION`.
    Encryption,
    /// `encryptionroot`: the name of the dataset whose key opens it, empty
    /// where it is not encrypted, `ZFS_PROP_ENCRYPTION_ROOT`.
    EncryptionRoot,
    /// `keyformat`: `none`, `raw`, `hex` or `passphrase`,
    /// `ZFS_PROP_KEYFORMAT`.
    KeyFormat,
    /// `volmode`: how a volume below it is exposed -- `default`, `full`,
    /// `geom`, `dev` or `none`, which makes no device of it --
    /// `ZFS_PROP_VOLMODE`.
    VolMode,
    /// `logicalreferenced`: the bytes of data it refers to before
    /// compression, holes left out, a decimal number,
    /// `ZFS_PROP_LOGICALREFERENCED`.
    LogicalReferenced,
    /// `recordsize`, in bytes, `ZFS_PROP_RECORDSIZE`.
    RecordSize,
    /// `logbias`: `latency` or `throughput`, `ZFS_PROP_LOGBIAS`.
    LogBias,
    /// `primarycache`: `all`, `metadata` or `none`,
    /// `ZFS_PROP_PRIMARYCACHE`.
    PrimaryCache,
    /// `secondarycache`: `all`, `metadata` or `none`,
    /// `ZFS_PROP_SECONDARYCACHE`.
    SecondaryCache,
    /// `dnodesize`: `legacy`, `auto` or a size, `ZFS_PROP_DNODESIZE`.
    DnodeSize,
    /// `redundant_metadata`: `all`, `most`, `some` or `none`,
    /// `ZFS_PROP_REDUNDANT_METADATA`.
    RedundantMetadata,
    /// `special_small_blocks`, in bytes, `ZFS_PROP_SPECIAL_SMALL_BLOCKS`.
    SpecialSmallBlocks,
    /// `quota`, in bytes, `0` for none, `ZFS_PROP_QUOTA`.
    Quota,
    /// `refquota`, in bytes, `0` for none, `ZFS_PROP_REFQUOTA`.
    Refquota,
    /// `direct`: `standard`, `always` or `disabled`, `ZFS_PROP_DIRECT`.
    Direct,
    /// `copies`: `1`, `2` or `3`, `ZFS_PROP_COPIES`.
    Copies,
    /// `sync`: `standard`, `always` or `disabled`, `ZFS_PROP_SYNC`.
    Sync,
}

impl Property {
    /// Its number, `zfs_prop_t`'s.
    fn number(self) -> ffi::zfs_prop_t {
        match self {
            Self::KeyStatus => ffi::ZFS_PROP_KEYSTATUS,
            Self::Used => ffi::ZFS_PROP_USED,
            Self::Available => ffi::ZFS_PROP_AVAILABLE,
            Self::ResumeToken => ffi::ZFS_PROP_RECEIVE_RESUME_TOKEN,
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
            Self::Guid => ffi::ZFS_PROP_GUID,
            Self::Type => ffi::ZFS_PROP_TYPE,
            Self::Encryption => ffi::ZFS_PROP_ENCRYPTION,
            Self::EncryptionRoot => ffi::ZFS_PROP_ENCRYPTION_ROOT,
            Self::KeyFormat => ffi::ZFS_PROP_KEYFORMAT,
            Self::VolMode => ffi::ZFS_PROP_VOLMODE,
            Self::LogicalReferenced => ffi::ZFS_PROP_LOGICALREFERENCED,
            Self::RecordSize => ffi::ZFS_PROP_RECORDSIZE,
            Self::LogBias => ffi::ZFS_PROP_LOGBIAS,
            Self::PrimaryCache => ffi::ZFS_PROP_PRIMARYCACHE,
            Self::SecondaryCache => ffi::ZFS_PROP_SECONDARYCACHE,
            Self::DnodeSize => ffi::ZFS_PROP_DNODESIZE,
            Self::RedundantMetadata => ffi::ZFS_PROP_REDUNDANT_METADATA,
            Self::SpecialSmallBlocks => ffi::ZFS_PROP_SPECIAL_SMALL_BLOCKS,
            Self::Quota => ffi::ZFS_PROP_QUOTA,
            Self::Refquota => ffi::ZFS_PROP_REFQUOTA,
            Self::Direct => ffi::ZFS_PROP_DIRECT,
            Self::Copies => ffi::ZFS_PROP_COPIES,
            Self::Sync => ffi::ZFS_PROP_SYNC,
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
            "recordsize" => Self::RecordSize,
            "logbias" => Self::LogBias,
            "primarycache" => Self::PrimaryCache,
            "secondarycache" => Self::SecondaryCache,
            "dnodesize" => Self::DnodeSize,
            "redundant_metadata" => Self::RedundantMetadata,
            "special_small_blocks" => Self::SpecialSmallBlocks,
            "quota" => Self::Quota,
            "refquota" => Self::Refquota,
            "direct" => Self::Direct,
            "copies" => Self::Copies,
            "sync" => Self::Sync,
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

    /// Its handle, for the crate's other calls on it.
    pub(crate) fn handle(&self) -> &raw::DatasetHandle<'a> {
        &self.handle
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

    /// Its user property `name` -- a pool's root's `atomos:made`, a
    /// snapshot's `atomos:generation` -- where it is set on it or inherited
    /// (`zfs_get_user_props()`, `<libzfs.h>`), as the dataset was when it
    /// was opened.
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

    /// The names of the properties it holds as it received them -- native
    /// or a user's -- whatever value it holds of them now, sorted
    /// (`zfs_get_recvd_props()`, `<libzfs.h>`); none for a dataset made
    /// here or received of a stream that carried none, which the kernel
    /// answers `ENOTSUP`.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; [`Error::Malformed`] or [`Error::Answer`] for a
    /// list that cannot be read.
    #[doc(alias = "zfs_get_recvd_props")]
    pub fn received_properties(&self) -> Result<Vec<String>, Error> {
        let doing = format!("reading the properties {} received", self.name);
        let answered = self.handle.received();
        // The library leaves its own error untouched here: the kernel's
        // reason is what is said.
        let refused = |code| Error::Kernel {
            doing,
            code: KernelCode(code),
        };
        let Some(packed) = answered.map_err(refused)? else {
            return Ok(Vec::new());
        };
        Ok(answer::received(&nvlist::read(&packed)?)?)
    }

    /// Its property `name` -- native or a user's -- set to `value`
    /// (`zfs_prop_set()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Room`] for a property the pool has no room for
    /// (`EZFS_NOSPC`, or `EZFS_PROPSPACE` for a reservation), which
    /// [`Zfs::settled`] asks again; [`Error::Library`], with libzfs's reason;
    /// [`Error::Nul`].
    #[doc(alias = "zfs_prop_set")]
    pub fn set(&self, name: &str, value: &str) -> Result<(), Error> {
        let doing = format!("setting {name} of {} to {value}", self.name);
        let code = self.handle.set(&c_string(name)?, &c_string(value)?);
        let set = self.zfs.refused_unless(code, doing);
        set.map_err(|refused| for_room(refused, name))
    }
}

/// `refused`, said as [`Error::Room`] where libzfs refused the property
/// `property` for the pool's room ([`room_refused`]), with libzfs's
/// description and its error's name.
fn for_room(refused: Error, property: &str) -> Error {
    match refused {
        Error::Library {
            doing,
            code,
            description,
        } if room_refused(code, property) => Error::Room {
            doing,
            said: format!("{description}, {code}"),
        },
        refused => refused,
    }
}

#[cfg(test)]
mod tests {
    use super::{Property, for_room};
    use crate::raw::ffi;
    use crate::{Error, LibraryCode};

    /// Verifies: REQ-ZFS-16. Technique: decision-table. Oracle:
    /// specification.
    ///
    /// A property's refusal said as one for room where libzfs refused it
    /// for the pool's room, and as it was for anything else: another
    /// error of libzfs's, or a quota one below what is used.
    #[test]
    fn a_property_refused_for_room_is_said_so_and_any_other_as_it_was() {
        let refused = |code| Error::Library {
            doing: "setting reservation".to_owned(),
            code: LibraryCode(code),
            description: "out of space".to_owned(),
        };
        assert!(matches!(
            for_room(refused(ffi::EZFS_NOSPC), "reservation"),
            Error::Room { doing, said } if doing == "setting reservation" && said == "out of space, EZFS_NOSPC"
        ));
        assert!(matches!(
            for_room(refused(ffi::EZFS_PROPSPACE), "quota"),
            Error::Library { .. }
        ));
        assert!(matches!(
            for_room(refused(ffi::EZFS_BUSY), "reservation"),
            Error::Library { .. }
        ));
        assert!(matches!(
            for_room(Error::Nul("a".to_owned()), "reservation"),
            Error::Nul(_)
        ));
    }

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
            ("recordsize", ffi::ZFS_PROP_RECORDSIZE),
            ("logbias", ffi::ZFS_PROP_LOGBIAS),
            ("primarycache", ffi::ZFS_PROP_PRIMARYCACHE),
            ("secondarycache", ffi::ZFS_PROP_SECONDARYCACHE),
            ("dnodesize", ffi::ZFS_PROP_DNODESIZE),
            ("redundant_metadata", ffi::ZFS_PROP_REDUNDANT_METADATA),
            ("special_small_blocks", ffi::ZFS_PROP_SPECIAL_SMALL_BLOCKS),
            ("quota", ffi::ZFS_PROP_QUOTA),
            ("refquota", ffi::ZFS_PROP_REFQUOTA),
            ("direct", ffi::ZFS_PROP_DIRECT),
            ("copies", ffi::ZFS_PROP_COPIES),
            ("sync", ffi::ZFS_PROP_SYNC),
        ] {
            assert_eq!(
                Property::named(name).map(Property::number),
                Some(number),
                "{name}"
            );
        }
        assert_eq!(Property::named("dedup"), None);
    }
}
