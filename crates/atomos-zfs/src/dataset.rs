// SPDX-License-Identifier: Apache-2.0

//! A dataset, open (`zfs_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its
//! native properties, the room a root dataset's pool has, its user
//! properties -- `atomos:early-key` -- and each set.

use atomos_zfs_model::nvlist::{self, Value};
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
}

impl Property {
    /// Its number, `zfs_prop_t`'s.
    fn number(self) -> ffi::zfs_prop_t {
        match self {
            Self::KeyStatus => ffi::ZFS_PROP_KEYSTATUS,
            Self::Used => ffi::ZFS_PROP_USED,
            Self::Available => ffi::ZFS_PROP_AVAILABLE,
        }
    }
}

/// The key of `user_properties`' list under which a user property's value
/// is (`ZPROP_VALUE`, `<sys/fs/zfs.h>`).
const VALUE: &str = "value";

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

    /// Its user property `name` -- `atomos:early-key` -- where it is set on
    /// it or inherited (`zfs_get_user_props()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; a list that cannot be read.
    #[doc(alias = "zfs_get_user_props")]
    pub fn user_property(&self, name: &str) -> Result<Option<String>, Error> {
        let doing = format!("reading {}'s user properties", self.name);
        let answered = self.handle.user_properties();
        user_value(answered, name, || self.zfs.refused(doing))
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

/// The user property `name` of what `zfs_get_user_props()` answered
/// (`answered`: its list packed, or why there is none): its string
/// `value`, none where it is not set or holds no string; `refused` the
/// error of a list not answered.
fn user_value(
    answered: Result<Vec<u8>, std::ffi::c_int>,
    name: &str,
    refused: impl FnOnce() -> Error,
) -> Result<Option<String>, Error> {
    let properties = nvlist::read(&answered.map_err(|_| refused())?)?;
    Ok(properties
        .nvlist(name)
        .and_then(|property| match property.get(VALUE) {
            Some(Value::String(value)) => Some(value.clone()),
            _ => None,
        }))
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::nvlist::{NvList, Value};

    use super::{VALUE, user_value};
    use crate::Error;

    /// Verifies: REQ-ZFS-1. Technique: equivalence partitioning of what
    /// `zfs_get_user_props()` answers: no list, or bytes that are none; a
    /// list without the property; the property no list; the property
    /// holding a string, and holding none. Oracle:
    /// specification (a user property is a list whose `value` is its text).
    #[test]
    fn a_user_property_is_read_as_its_text_or_its_error() {
        let named = "atomos:early-key";
        let refused = || Error::Nul("refused".to_owned());
        assert!(matches!(
            user_value(Err(-1), named, refused),
            Err(Error::Nul(said)) if said == "refused"
        ));
        let answered = |value: Option<Value>| {
            let list = value.map_or_else(NvList::new, |value| {
                NvList::new().with(named, Value::NvList(NvList::new().with(VALUE, value)))
            });
            user_value(Ok(list.encoded().expect("encoded")), named, refused)
        };
        assert!(matches!(answered(None), Ok(None)));
        assert!(matches!(
            answered(Some(Value::String("sealed".to_owned()))),
            Ok(Some(text)) if text == "sealed"
        ));
        assert!(matches!(answered(Some(Value::Uint64(1))), Ok(None)));
        let not_a_list = NvList::new().with(named, Value::String("sealed".to_owned()));
        assert!(matches!(
            user_value(Ok(not_a_list.encoded().expect("encoded")), named, refused),
            Ok(None)
        ));
        assert!(matches!(
            user_value(Ok(vec![0xff; 3]), named, refused),
            Err(Error::Malformed(_))
        ));
    }
}
