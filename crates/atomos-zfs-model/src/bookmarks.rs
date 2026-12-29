// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/libzfs_core.h`, `module/zfs/dsl_bookmark.c`; read and
//! written anew, no line translated: the answer read as a typed list.
//!
//! A dataset's bookmarks, as `lzc_get_bookmarks()` (`<libzfs_core.h>`,
//! OpenZFS 2.4.5) answers them: a list by each bookmark's short name -- the
//! part after `#` -- of the properties asked, each a list of its value
//! (`dsl_get_bookmarks_impl()`, `module/zfs/dsl_bookmark.c`).
//!
//! A bookmark keeps a snapshot's place in its dataset's history -- its
//! GUID and the transaction group it was taken in -- without its blocks,
//! so that an incremental send starts from it after the snapshot is
//! destroyed, and a receiver that holds the snapshot of that GUID takes
//! the stream.

use crate::answer::{self, Unread};
use crate::nvlist::{NvList, Value};

/// `guid`, `zfs_prop_to_name(ZFS_PROP_GUID)`.
pub const GUID: &str = "guid";

/// `createtxg`, `zfs_prop_to_name(ZFS_PROP_CREATETXG)`.
pub const CREATETXG: &str = "createtxg";

/// `creation`, `zfs_prop_to_name(ZFS_PROP_CREATION)`.
pub const CREATION: &str = "creation";

/// What a bookmark is read as.
const WHAT: &str = "a bookmark";

/// A dataset's bookmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marked {
    /// Its short name, after the `#`.
    pub short: String,
    /// The GUID of the snapshot it was made of.
    pub guid: u64,
    /// The transaction group that snapshot was taken in: the order of a
    /// dataset's history.
    pub createtxg: u64,
    /// When that snapshot was taken, in seconds since the epoch.
    pub creation: u64,
}

/// The properties `lzc_get_bookmarks()` is asked for: each a name, its
/// value ignored.
#[must_use]
pub fn asked() -> NvList {
    [GUID, CREATETXG, CREATION]
        .iter()
        .fold(NvList::new(), |list, name| list.with(name, Value::Boolean))
}

/// The bookmarks `answer` holds, oldest first: by the transaction group
/// their snapshot was taken in, then by name.
///
/// # Errors
///
/// [`Unread`] for a bookmark without the properties [`asked`] names, or
/// one not a list.
pub fn read(answer: &NvList) -> Result<Vec<Marked>, Unread> {
    let mut marked = answer
        .pairs()
        .iter()
        .map(|(short, properties)| {
            let Value::NvList(properties) = properties else {
                return Err(Unread::Kind {
                    what: WHAT,
                    name: short.clone(),
                });
            };
            Ok(Marked {
                short: short.clone(),
                guid: answer::property(properties, GUID, WHAT)?,
                createtxg: answer::property(properties, CREATETXG, WHAT)?,
                creation: answer::property(properties, CREATION, WHAT)?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    marked.sort_by(|a, b| (a.createtxg, &a.short).cmp(&(b.createtxg, &b.short)));
    Ok(marked)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{Marked, asked, read};
    use crate::answer::Unread;
    use crate::nvlist::{NvList, Value};

    /// The properties of a bookmark as the kernel answers them.
    fn properties(guid: u64, createtxg: u64, creation: u64) -> Value {
        let value = |number| Value::NvList(NvList::new().with("value", Value::Uint64(number)));
        Value::NvList(
            NvList::new()
                .with("guid", value(guid))
                .with("createtxg", value(createtxg))
                .with("creation", value(creation)),
        )
    }

    /// Verifies: REQ-ZFS-13. Technique: partition. Oracle: specification.
    ///
    /// The answer of `dsl_get_bookmarks_impl()` for the three properties
    /// asked, read oldest first; a bookmark lacking one, or not a list,
    /// refused by what it lacks.
    #[test]
    fn bookmarks_are_read_oldest_first_with_their_guid_and_group() {
        assert_eq!(
            asked(),
            NvList::new()
                .with("guid", Value::Boolean)
                .with("createtxg", Value::Boolean)
                .with("creation", Value::Boolean)
        );
        let answer = NvList::new()
            .with("atomos-2", properties(22, 40, 1_000))
            .with("atomos-1", properties(11, 30, 900));
        assert_eq!(
            read(&answer),
            Ok(vec![
                Marked {
                    short: "atomos-1".to_owned(),
                    guid: 11,
                    createtxg: 30,
                    creation: 900
                },
                Marked {
                    short: "atomos-2".to_owned(),
                    guid: 22,
                    createtxg: 40,
                    creation: 1_000
                },
            ])
        );
        assert_eq!(read(&NvList::new()), Ok(Vec::new()));
        let lacking = NvList::new().with(
            "b",
            Value::NvList(NvList::new().with(
                "guid",
                Value::NvList(NvList::new().with("value", Value::Uint64(1))),
            )),
        );
        assert_eq!(
            read(&lacking),
            Err(Unread::Missing {
                what: "a bookmark",
                name: "createtxg".to_owned()
            })
        );
        assert_eq!(
            read(&NvList::new().with("b", Value::Uint64(1))),
            Err(Unread::Kind {
                what: "a bookmark",
                name: "b".to_owned()
            })
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ZFS-13. Technique: property. Oracle: invariant.
        ///
        /// However many bookmarks in whatever order, each is read once and
        /// the order is the history's.
        #[test]
        fn bookmarks_in_any_order_are_read_in_the_history_s(groups in prop::collection::btree_set(0_u64..1_000, 0..12)) {
            let answer = groups.iter().rev().fold(NvList::new(), |list, group| {
                list.with(&format!("m{group}"), properties(group + 1, *group, 0))
            });
            let read = read(&answer).expect("read");
            assert_eq!(read.len(), groups.len());
            assert!(read.windows(2).all(|pair| pair[0].createtxg < pair[1].createtxg));
            assert!(read.iter().all(|marked| marked.guid == marked.createtxg + 1));
        }
    }
}
