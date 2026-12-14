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
//!     - pool: data
//!       size: 8GiB
//! ```
//!
//! One partition per pool, in the order `storage` declares them; the ESP is a
//! gibibyte, or the UKI and room around it when that is more; the disk is the
//! sum.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::units::Size;
use crate::error::Error;

/// The smallest partition a pool may be given: 512 MiB.
///
/// ZFS refuses a device under 64 MiB, makes room of whole metaslabs only,
/// and keeps back of every pool the larger of a thirty-second and 128 MiB
/// -- at most half of it -- for itself; the first pool keeps room on top for
/// the runtime vault, 64 MiB, and for the journal, a tenth (Q-287). At
/// 512 MiB what is left, [`super::storage::reservable`], is more than twice
/// what they keep, so the machine that creates the pool at its first start
/// (Q-370) can keep it; a smaller partition is one where it may not. A
/// journal sized by hand may need more: [`super::Config::least_member`].
pub const MINIMUM_POOL: u64 = 512 * 1024 * 1024;

/// The most the pools of one virtual machine may come to together: a
/// pebibyte. The disk they are on is a qcow2 file, and QEMU opens none past two
/// pebibytes; the rest is room for the EFI System Partition and the table.
pub const LARGEST_DISK: u64 = 1 << 50;

/// The block itself.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vm {
    /// Each pool's partition: the pool, by its name, and its size.
    #[serde(default)]
    pub pools: Vec<Partition>,
}

/// One pool's partition on the virtual machine's disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partition {
    /// The pool, by its name under `storage.pools`.
    pub pool: Spanned<String>,
    /// How large its partition is.
    pub size: Spanned<Size>,
}

impl Vm {
    /// The partition a pool is given, by the pool's name.
    #[must_use]
    pub fn size(&self, pool: &str) -> Option<&Spanned<Size>> {
        self.pools
            .iter()
            .find(|partition| partition.pool.value == pool)
            .map(|partition| &partition.size)
    }
}

/// Check every size in the block, and that it names each pool once.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, vm: &Vm) -> Result<(), Error> {
    let pools: Vec<Spanned<String>> = vm
        .pools
        .iter()
        .map(|partition| partition.pool.clone())
        .collect();
    super::once(path, &pools, "vm.pools.pool", "pool")?;
    let mut together = 0u64;
    for partition in &vm.pools {
        let (size, bytes) = (&partition.size, partition.size.value.bytes());
        let (problem, remedy) = if bytes < MINIMUM_POOL {
            (
                "smaller than a pool can be",
                "ZFS keeps back up to half of a small pool, and the first pool keeps room for \
                 the journal and the runtime vault: give it 512 MiB at least",
            )
        } else {
            together = together.saturating_add(bytes);
            if together <= LARGEST_DISK {
                continue;
            }
            (
                "with the pools before it, larger than a virtual machine's disk can be",
                "a pebibyte for all the pools together is the most: the disk is a qcow2 \
                 file, and QEMU opens none past two",
            )
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: "vm.pools.size".to_owned(),
            problem: problem.to_owned(),
            expected: "at least 128MiB, and 1024TiB at most for all the pools together: \
                       512MiB, 8GiB, 2TiB"
                .to_owned(),
            found: format!("{:?}", size.value.to_string()),
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}
