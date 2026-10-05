// SPDX-License-Identifier: Apache-2.0

//! What only a virtual machine's image can say about itself: how large it is.
//!
//! A real machine's pools are sized by its disks, which a build does not know
//! and the installer finds out; there, `storage` says how many disks a pool
//! needs and nothing more. A virtual machine's disk is **made** by the build, so
//! somebody has to say how large each pool's partition is — and the owner put
//! that at the level of the VM image rather than on the pool (Q-070), because
//! it is a fact about this one image and not about the pool.
//!
//! ```yaml
//! target: vm
//! vm:
//!   pools:
//!     data: 8GiB
//! ```
//!
//! One partition per pool, in the order `storage` declares them; the ESP is a
//! gibibyte, or the UKI and room around it when that is more; the disk is the
//! sum.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The smallest partition a pool may be given: 128 MiB.
///
/// btrfs refuses to make a filesystem on anything much smaller — `mkfs.btrfs`
/// says "too small to make a usable filesystem" at 100 MiB and succeeds at
/// 110 — so a smaller partition is one the first boot cannot use. The floor is
/// the next round number above that, and a test asks `mkfs.btrfs` whether it
/// still holds.
pub const MINIMUM_POOL: u64 = 128 * 1024 * 1024;

/// What to do about a size that is not one, or is too small to hold a
/// filesystem.
const UNIT: &str = "write the unit: KiB, MiB, GiB or TiB. A number alone, or GB, leaves it \
                    open whether a thousand or 1024 was meant, and btrfs cannot make a \
                    filesystem much under 110 MiB";

/// The most the pools of one virtual machine may come to together: a
/// pebibyte. The disk they are on is a qcow2 file, and QEMU opens none past two
/// pebibytes; the rest is room for the EFI System Partition and the table.
pub const LARGEST_DISK: u64 = 1 << 50;

/// The units a size is written in: powers of two, and nothing without one.
const UNITS: &[(&str, u64)] = &[
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
    ("TiB", 1 << 40),
];

/// The block itself.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vm {
    /// Each pool's partition, by the pool's name: `data: 8GiB`.
    #[serde(default)]
    pub pools: BTreeMap<String, Spanned<String>>,
}

/// A size in bytes, from how the configuration writes one: `8GiB`.
///
/// A number and a unit, nothing else: `8G` and `8GB` are refused, because one of
/// them means a power of ten and the other might, and a disk that is seven
/// percent smaller than somebody thought is a disk that fills up early.
#[must_use]
pub fn size_of(text: &str) -> Option<u64> {
    UNITS.iter().find_map(|(unit, factor)| {
        let digits = text.strip_suffix(unit)?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()?.checked_mul(*factor)
    })
}

/// Check every size in the block.
///
/// # Errors
///
/// The first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, vm: &Vm) -> Result<(), ConfigError> {
    let mut together = 0u64;
    for (pool, size) in &vm.pools {
        let (problem, remedy) = match size_of(&size.value) {
            None => ("not a size", UNIT),
            Some(bytes) if bytes < MINIMUM_POOL => ("smaller than a filesystem can be", UNIT),
            Some(bytes) => {
                together = together.saturating_add(bytes);
                if together <= LARGEST_DISK {
                    continue;
                }
                (
                    "with the pools before it, larger than a virtual machine's disk can be",
                    "a pebibyte for all the pools together is the most: the disk is a qcow2 \
                     file, and QEMU opens none past two",
                )
            }
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: format!("vm.pools.{pool}"),
            problem: problem.to_owned(),
            expected: "a whole number and a binary unit, at least 128MiB, and 1024TiB at most \
                       for all the pools together: 512MiB, 8GiB, 2TiB"
                .to_owned(),
            found: format!("{:?}", size.value),
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}
