// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `module/zfs/zfs_ioctl.c`, `include/libzfs_core.h`; read
//! and written anew, no line translated: the list `lzc_create()` hands over.
//!
//! What a dataset is made with besides its encryption: each property in
//! the type the kernel reads it in from `lzc_create()`'s list
//! (`zfs_ioc_create()`, `module/zfs/zfs_ioctl.c`, OpenZFS 2.4.5) -- the list
//! `libzfs_core` hands over as it is given, unchecked and untranslated, so
//! that a property named or typed otherwise is the kernel's refusal of the
//! making, the dataset it made in one transaction destroyed again. The
//! kernel sets such a property in a transaction after the one that made
//! the dataset: a start cut between the two leaves the dataset without it,
//! which its maker finishes.

use crate::nvlist::{NvList, Value};

/// A property a dataset is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// `refreservation`: the bytes the pool keeps for the dataset alone,
    /// counted in its `used` whether it writes them or not -- what a
    /// dataset that holds nothing keeps free of every other (the headroom,
    /// Q-509).
    Refreservation(u64),
    /// Its names compared in Unicode's canonical decomposition, form D,
    /// and every name UTF-8 -- `normalization=formD`, which takes
    /// `utf8only=on` (zfsprops(7)): a person's files, so that a name a Mac
    /// writes decomposed and one a Linux program writes composed are one
    /// name (the owner's D-20261224-0145, -0146). Both are set once, at
    /// the making, and never again.
    NamesInFormD,
    /// Never mounted (`mountpoint=none`) and written by a receive alone
    /// (`readonly=on`), each set locally as it is made: a place that only
    /// holds what is received below it, as a backup hub's tree does
    /// (D-20261225-0413-3). `readonly` is an index the kernel reads as its
    /// number, `on` 1 (`boolean_table`, `module/zcommon/zfs_prop.c`);
    /// `mountpoint` a string.
    Apart,
}

/// `U8_TEXTPREP_NFD`, `U8_CANON_DECOMP` of OpenZFS 2.4.5's
/// `<sys/u8_textprep.h>`: the number `normalize_table` of `zfs_prop.c`
/// gives `formD`, which the kernel reads `normalization` as
/// (`zfs_fill_zplprops_impl`, `module/zfs/zfs_ioctl.c`).
pub const FORM_D: u64 = 0x10;

impl Made {
    /// Its properties, each its name and its value as the kernel reads them.
    #[must_use]
    pub fn properties(self) -> Vec<(&'static str, Value)> {
        match self {
            Self::Refreservation(bytes) => vec![("refreservation", Value::Uint64(bytes))],
            Self::NamesInFormD => vec![
                ("normalization", Value::Uint64(FORM_D)),
                ("utf8only", Value::Uint64(1)),
            ],
            Self::Apart => vec![
                ("mountpoint", Value::String("none".to_owned())),
                ("readonly", Value::Uint64(1)),
            ],
        }
    }
}

/// `made`, each of its properties into `list`.
#[must_use]
pub fn listed(list: NvList, made: &[Made]) -> NvList {
    made.iter()
        .flat_map(|one| one.properties())
        .fold(list, |list, (name, value)| list.with(name, value))
}

#[cfg(test)]
mod tests {
    use super::{Made, listed};
    use crate::nvlist::{NvList, Value};

    /// Verifies: Q-509 (the headroom made with its `refreservation`), the
    /// owner's D-20261224-0145/-0146 (a person's files made with names in
    /// form D, UTF-8 alone) and D-20261225-0413-3 (a hub's tree made apart,
    /// once). Technique: equivalence partitioning of a
    /// list given each property, both, and none. Oracle: specification
    /// (`zfs_prop_init()` of OpenZFS 2.4.5 `module/zcommon/zfs_prop.c`:
    /// `refreservation` a number, `normalization` an index whose `formD`
    /// is `U8_TEXTPREP_NFD`, 0x10, and `utf8only` and `readonly` indexes
    /// whose `on` is 1, each read by the kernel as a `uint64`; `mountpoint`
    /// a string).
    #[test]
    fn each_property_is_listed_as_the_number_the_kernel_reads() {
        assert_eq!(
            Made::Refreservation(1 << 30).properties(),
            [("refreservation", Value::Uint64(1 << 30))]
        );
        assert_eq!(
            Made::NamesInFormD.properties(),
            [
                ("normalization", Value::Uint64(0x10)),
                ("utf8only", Value::Uint64(1))
            ]
        );
        assert_eq!(
            Made::Apart.properties(),
            [
                ("mountpoint", Value::String("none".to_owned())),
                ("readonly", Value::Uint64(1))
            ]
        );
        let list = listed(NvList::new(), &[Made::Refreservation(7)]);
        assert_eq!(list, NvList::new().with("refreservation", Value::Uint64(7)));
        let both = listed(
            NvList::new(),
            &[Made::NamesInFormD, Made::Refreservation(7)],
        );
        assert_eq!(
            both,
            NvList::new()
                .with("normalization", Value::Uint64(0x10))
                .with("utf8only", Value::Uint64(1))
                .with("refreservation", Value::Uint64(7))
        );
        assert_eq!(listed(NvList::new(), &[]), NvList::new());
    }
}
