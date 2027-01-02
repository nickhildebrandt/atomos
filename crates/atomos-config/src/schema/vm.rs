// SPDX-License-Identifier: Apache-2.0

//! What only a virtual machine's image can say about itself: how large it is.
//!
//! A real machine's pools are sized by its disks, which a build does not know
//! and the installer finds out; there, a pool says how many disks it needs and
//! nothing more. A virtual machine's disk is **laid out** by the installer,
//! whole (decision 0141), so somebody has to say how large each pool's
//! partition is: its `capacity` (Q-070).
//!
//! ```yaml
//! target: vm
//! pools:
//!   - name: data
//!     disks: 1
//!     capacity: 8GiB
//! ```
//!
//! One partition per pool, in the order `pools` declares them, after what
//! every boot disk carries -- the ESP of a gibibyte and the system's two
//! slots (decision 0061); the disk is the sum.

use std::num::NonZeroU64;

use super::at;
use super::units::Size;
use crate::error::Error;
use crate::expectations::wire::Partition;

impl super::Config {
    /// A virtual machine's pools as the partitions of its one disk, in the
    /// order `pools` declares them: each pool's one member, of its
    /// `capacity`, or the least a pool is ([`MINIMUM_POOL`]) -- none for a
    /// machine that is not virtual, whose pools are on disks the installer
    /// finds. What the installer lays out, a test lays around the image,
    /// and the image's requirements count (decision 0141).
    #[must_use]
    pub fn virtual_partitions(&self) -> Vec<Partition> {
        if self.target.value != super::Target::Vm {
            return Vec::new();
        }
        self.pools
            .iter()
            .map(|pool| Partition {
                pool: pool.name.value.clone(),
                bytes: laid(pool),
            })
            .collect()
    }
}

/// The bytes of the partition a virtual machine's pool `pool` is laid on
/// ([`super::Config::virtual_partitions`]): its `capacity`, or the least a
/// pool is ([`MINIMUM_POOL`]) where it writes none.
#[must_use]
pub fn laid(pool: &super::storage::Pool) -> u64 {
    pool.capacity
        .as_ref()
        .map_or(MINIMUM_POOL, |size| size.value.bytes())
}

/// The smallest partition a pool may be given: 640 MiB.
///
/// ZFS refuses a device under 64 MiB, makes room of whole metaslabs only,
/// and keeps back of every pool the larger of a thirty-second and 128 MiB
/// -- at most half of it -- for itself; the state pool keeps room on top for
/// the device vault, 64 MiB, the clock's saved time and the timers'
/// records, 64 MiB each, and for the journal, a tenth and the room of
/// journald's writes above it, 128 MiB at least
/// ([`atomos_journal::room::reservation`]; Q-287, decision 0094 as amended
/// 2026-12-24), and beside them all its headroom, a tenth of its room at
/// most (Q-509, [`atomos_hardware::headroom`]). They fit in what is left of
/// 613 MiB, [`super::storage::reservable`], so the machine that creates the
/// pool at its first start (Q-370) can keep it; the floor is the next 64 MiB
/// above. What the services keep, with room left beside it, may need more:
/// [`super::Config::least_member`], which a virtual machine's state pool is
/// held to as well.
pub const MINIMUM_POOL: u64 = 640 * 1024 * 1024;

/// The most the pools of one virtual machine may come to together: a
/// pebibyte. `atomos test` starts a virtual machine from a qcow2 laid out
/// around its UKI, which QEMU opens to two pebibytes; the rest is room for
/// what every boot disk carries -- the EFI System Partition and the
/// system's two slots (`atomos_image::disk::BOOT_DISK`, decision 0061) --
/// and the table. The raw image the installer writes is bounded by the file
/// system it is written to alone.
pub const LARGEST_DISK: u64 = 1 << 50;

/// [`MINIMUM_POOL`] as the size a refusal names: a bound of none would fail
/// to compile here.
const LEAST: NonZeroU64 = match NonZeroU64::new(MINIMUM_POOL) {
    Some(bytes) => bytes,
    None => panic!("a pool has room"),
};
/// [`LARGEST_DISK`] as the size a refusal names, likewise.
const MOST: NonZeroU64 = match NonZeroU64::new(LARGEST_DISK) {
    Some(bytes) => bytes,
    None => panic!("a disk has room"),
};

/// Check every pool's capacity: none too small, and all of them together not
/// too large for one disk.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, pools: &[super::storage::Pool]) -> Result<(), Error> {
    let least = Size::of_bytes(LEAST);
    let most = Size::of_bytes(MOST);
    let mut together = 0u64;
    for size in pools.iter().filter_map(|pool| pool.capacity.as_ref()) {
        let bytes = size.value.bytes();
        let (problem, remedy) = if bytes < MINIMUM_POOL {
            (
                "smaller than a pool can be",
                format!(
                    "ZFS keeps back up to half of a small pool, and the state pool keeps room \
                     for the journal and the device vault: give it {least} at least"
                ),
            )
        } else {
            together = together.saturating_add(bytes);
            if together <= LARGEST_DISK {
                continue;
            }
            (
                "with the pools before it, larger than a virtual machine's disk can be",
                format!(
                    "{most} for all the pools together is the most: QEMU opens a qcow2 disk \
                     of two pebibytes at most, and the disk holds the EFI System Partition, \
                     the system's two slots and its table beside them"
                ),
            )
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: "pools.capacity".to_owned(),
            problem: problem.to_owned(),
            expected: format!(
                "at least {least}, and {most} at most for all the pools together: {least}, \
                 8GiB, 2TiB"
            ),
            found: format!("{:?}", size.value.to_string()),
            remedy,
        }
        .at());
    }
    Ok(())
}
