// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `cmd/zpool/zpool_vdev.c`, `include/libzfs.h`; read and
//! written anew, no line translated: the tree built from what atomos
//! knows, never from a command line.
//!
//! A pool's layout as `zpool_create()` (`<libzfs.h>`, OpenZFS 2.4.5) takes
//! it: the vdev tree, a list whose root is of type `root` and whose
//! children are the top-level vdevs -- a mirror or a RAIDZ of partitions,
//! or a partition alone -- as `zpool create` builds it from its command
//! line (`construct_spec` and `make_leaf_vdev`
//! of `cmd/zpool/zpool_vdev.c`).
//!
//! atomos decides the layout itself and partitions the disks itself
//! (decision 0054, Q-370), so it builds the tree from what it knows -- the
//! kind of each top-level vdev and the device of each member -- and never
//! from a command line; a member is a partition, never a whole disk ZFS
//! would partition itself (`whole_disk` 0).

use crate::nvlist::{NvList, Value};

/// `ZPOOL_CONFIG_TYPE`, `<sys/fs/zfs.h>`.
pub const TYPE: &str = "type";

/// `ZPOOL_CONFIG_CHILDREN`.
pub const CHILDREN: &str = "children";

/// `ZPOOL_CONFIG_PATH`.
pub const PATH: &str = "path";

/// `ZPOOL_CONFIG_WHOLE_DISK`.
pub const WHOLE_DISK: &str = "whole_disk";

/// `ZPOOL_CONFIG_NPARITY`.
pub const NPARITY: &str = "nparity";

/// `ZPOOL_CONFIG_IS_LOG`.
pub const IS_LOG: &str = "is_log";

/// `ZPOOL_CONFIG_ASHIFT`, and the pool property of the same name
/// (`ZPOOL_PROP_ASHIFT`).
pub const ASHIFT: &str = "ashift";

/// `VDEV_TYPE_ROOT`.
pub const ROOT: &str = "root";

/// `VDEV_TYPE_MIRROR`.
pub const MIRROR: &str = "mirror";

/// `VDEV_TYPE_RAIDZ`.
pub const RAIDZ: &str = "raidz";

/// `VDEV_TYPE_DISK`.
pub const DISK: &str = "disk";

/// The layout of a pool: its top-level vdevs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// The top-level vdevs, in their order.
    pub top: Vec<Top>,
}

/// A top-level vdev.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Top {
    /// A partition alone: what is written to it is kept once.
    Partition(String),
    /// A mirror of the partitions: what is written is kept on each.
    Mirror(Vec<String>),
    /// A RAIDZ of the partitions: `parity` partitions' worth of each stripe
    /// computed from the rest, so that it survives that many.
    Raidz {
        /// How many of its partitions it survives: one to three.
        parity: u8,
        /// Its partitions.
        members: Vec<String>,
    },
}

impl Tree {
    /// The tree as `zpool_create()` takes it, its `nvroot`: a list of type
    /// `root` whose children are the top-level vdevs, each said not to be
    /// a log (`is_log` 0), as `construct_spec` says it of each -- a RAIDZ
    /// its parity after (`nparity`) -- and each leaf of the block size
    /// `ashift` where one is given, as `make_leaf_vdev` sets the pool
    /// property `ashift` on each: the kernel takes the property for the
    /// vdevs added later alone, and lays out those a pool is created with
    /// by their leaves' (2.4.5, measured: a RAIDZ given the property alone
    /// on disks of 512-byte sectors is laid out with 9).
    #[must_use]
    pub fn nvroot(&self, ashift: Option<u64>) -> NvList {
        let leaves = |paths: &[String]| {
            Value::NvListArray(paths.iter().map(|path| leaf(path, ashift)).collect())
        };
        let children = self
            .top
            .iter()
            .map(|top| match top {
                Top::Partition(path) => leaf(path, ashift).with(IS_LOG, Value::Uint64(0)),
                Top::Mirror(paths) => NvList::new()
                    .with(TYPE, Value::String(MIRROR.to_owned()))
                    .with(IS_LOG, Value::Uint64(0))
                    .with(CHILDREN, leaves(paths)),
                Top::Raidz { parity, members } => NvList::new()
                    .with(TYPE, Value::String(RAIDZ.to_owned()))
                    .with(IS_LOG, Value::Uint64(0))
                    .with(NPARITY, Value::Uint64(u64::from(*parity)))
                    .with(CHILDREN, leaves(members)),
            })
            .collect();
        NvList::new()
            .with(TYPE, Value::String(ROOT.to_owned()))
            .with(CHILDREN, Value::NvListArray(children))
    }

    /// Every member's device, in the tree's order.
    #[must_use]
    pub fn devices(&self) -> Vec<&str> {
        self.top
            .iter()
            .flat_map(|top| match top {
                Top::Partition(path) => std::slice::from_ref(path),
                Top::Mirror(paths) | Top::Raidz { members: paths, .. } => paths.as_slice(),
            })
            .map(String::as_str)
            .collect()
    }

    /// The layout as `zpool create` is told it on its command line: each
    /// mirror `mirror` and its partitions, each RAIDZ `raidz1` to `raidz3`
    /// and its partitions, each partition alone by itself.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        let mut words = Vec::new();
        for top in &self.top {
            match top {
                Top::Partition(path) => words.push(path.clone()),
                Top::Mirror(paths) => {
                    words.push(MIRROR.to_owned());
                    words.extend(paths.iter().cloned());
                }
                Top::Raidz { parity, members } => {
                    words.push(format!("{RAIDZ}{parity}"));
                    words.extend(members.iter().cloned());
                }
            }
        }
        words
    }
}

/// A partition as a leaf vdev, as `make_leaf_vdev` makes one of a block
/// device that is not a whole disk: its path, its type, `whole_disk` 0,
/// and its block size `ashift` where one is given.
fn leaf(path: &str, ashift: Option<u64>) -> NvList {
    let leaf = NvList::new()
        .with(PATH, Value::String(path.to_owned()))
        .with(TYPE, Value::String(DISK.to_owned()))
        .with(WHOLE_DISK, Value::Uint64(0));
    match ashift {
        Some(shift) => leaf.with(ASHIFT, Value::Uint64(shift)),
        None => leaf,
    }
}

#[cfg(test)]
mod tests {
    use super::{Top, Tree};
    use crate::nvlist::{NvList, Value};

    /// The devices `names` as paths.
    fn devices(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| format!("/dev/{name}")).collect()
    }

    /// A leaf as `make_leaf_vdev` makes it, of `ashift` where one is
    /// given, said not to be a log where it is a top-level vdev.
    fn leaf(path: &str, ashift: Option<u64>, top: bool) -> NvList {
        let leaf = NvList::new()
            .with("path", Value::String(path.to_owned()))
            .with("type", Value::String("disk".to_owned()))
            .with("whole_disk", Value::Uint64(0));
        let leaf = match ashift {
            Some(shift) => leaf.with("ashift", Value::Uint64(shift)),
            None => leaf,
        };
        if top {
            leaf.with("is_log", Value::Uint64(0))
        } else {
            leaf
        }
    }

    /// The tree's root, its top-level vdevs `children`.
    fn root(children: Vec<NvList>) -> NvList {
        NvList::new()
            .with("type", Value::String("root".to_owned()))
            .with("children", Value::NvListArray(children))
    }

    /// A mirror or a RAIDZ of `type`, `nparity` after its type where it has
    /// one, over the leaves `paths`, of `ashift` where one is given.
    fn device(
        kind: &str,
        (nparity, ashift): (Option<u64>, Option<u64>),
        paths: &[String],
    ) -> NvList {
        let device = NvList::new()
            .with("type", Value::String(kind.to_owned()))
            .with("is_log", Value::Uint64(0));
        let device = match nparity {
            Some(parity) => device.with("nparity", Value::Uint64(parity)),
            None => device,
        };
        device.with(
            "children",
            Value::NvListArray(paths.iter().map(|path| leaf(path, ashift, false)).collect()),
        )
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning, one class
    /// for each kind of top-level vdev: partitions alone, a mirror, a RAIDZ
    /// of each parity; each with a block size given and without. Oracle:
    /// specification (`construct_spec`, `make_leaf_vdev`, `make_root_vdev`
    /// of `cmd/zpool/zpool_vdev.c`, OpenZFS 2.4.5: `zpool create p a b`,
    /// `zpool create p mirror a b c` and `zpool create p raidz<n> a b c d`,
    /// whose `nparity` is the RAIDZ's own number, each with `-o ashift=12`
    /// and without), and atomos-zfs's `tests/pooled.rs`, which holds the
    /// pool made to the one `zpool create` makes on the same disks.
    #[test]
    fn a_layout_is_the_tree_zpool_create_builds_of_its_command_line() {
        let paths = devices(&["vdb1", "vdc1", "vdd1", "vde1"]);
        let single = Tree {
            top: paths[..2].iter().cloned().map(Top::Partition).collect(),
        };
        for ashift in [None, Some(12)] {
            assert_eq!(
                single.nvroot(ashift),
                root(vec![
                    leaf("/dev/vdb1", ashift, true),
                    leaf("/dev/vdc1", ashift, true)
                ])
            );
        }
        assert_eq!(single.devices(), vec!["/dev/vdb1", "/dev/vdc1"]);
        assert_eq!(single.words(), vec!["/dev/vdb1", "/dev/vdc1"]);
        let mirrored = Tree {
            top: vec![Top::Mirror(paths[..3].to_vec())],
        };
        for ashift in [None, Some(12)] {
            assert_eq!(
                mirrored.nvroot(ashift),
                root(vec![device("mirror", (None, ashift), &paths[..3])])
            );
        }
        assert_eq!(mirrored.devices(), paths[..3].to_vec());
        assert_eq!(
            mirrored.words(),
            vec!["mirror", "/dev/vdb1", "/dev/vdc1", "/dev/vdd1"]
        );
        for parity in 1..=3_u8 {
            let members = paths[..=usize::from(parity)].to_vec();
            let raidz = Tree {
                top: vec![Top::Raidz {
                    parity,
                    members: members.clone(),
                }],
            };
            for ashift in [None, Some(12)] {
                assert_eq!(
                    raidz.nvroot(ashift),
                    root(vec![device(
                        "raidz",
                        (Some(u64::from(parity)), ashift),
                        &members
                    )])
                );
            }
            assert_eq!(raidz.devices(), members);
            let mut words = vec![format!("raidz{parity}")];
            words.extend(members);
            assert_eq!(raidz.words(), words);
        }
    }
}
