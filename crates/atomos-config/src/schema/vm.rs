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
//!     mirrored: false
//!     capacity: 8GiB
//! ```
//!
//! One partition per pool, in the order `pools` declares them; the ESP is a
//! gibibyte, or the UKI and room around it when that is more; the disk is the
//! sum.

use super::at;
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
                bytes: pool
                    .capacity
                    .as_ref()
                    .map_or(MINIMUM_POOL, |size| size.value.bytes()),
            })
            .collect()
    }
}

/// The smallest partition a pool may be given: 512 MiB.
///
/// ZFS refuses a device under 64 MiB, makes room of whole metaslabs only,
/// and keeps back of every pool the larger of a thirty-second and 128 MiB
/// -- at most half of it -- for itself; the state pool keeps room on top for
/// the runtime vault, 64 MiB, and for the journal, a tenth (Q-287). At
/// 512 MiB what is left, [`super::storage::reservable`], is more than twice
/// what they keep, so the machine that creates the pool at its first start
/// (Q-370) can keep it; a smaller partition is one where it may not. What
/// the services keep may need more: [`super::Config::least_member`].
pub const MINIMUM_POOL: u64 = 512 * 1024 * 1024;

/// The most the pools of one virtual machine may come to together: a
/// pebibyte. The disk they are on is the largest in a qcow2 file, which QEMU
/// opens to two pebibytes; the rest is room for the EFI System Partition and
/// the table. A format of a smaller bound -- a VHD's 2040 GiB -- is refused
/// by the installer as it writes the disk in it (decision 0141).
pub const LARGEST_DISK: u64 = 1 << 50;

/// Check every pool's capacity: none too small, and all of them together not
/// too large for one disk.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, pools: &[super::storage::Pool]) -> Result<(), Error> {
    let mut together = 0u64;
    for size in pools.iter().filter_map(|pool| pool.capacity.as_ref()) {
        let bytes = size.value.bytes();
        let (problem, remedy) = if bytes < MINIMUM_POOL {
            (
                "smaller than a pool can be",
                "ZFS keeps back up to half of a small pool, and the state pool keeps room for \
                 the journal and the runtime vault: give it 512 MiB at least",
            )
        } else {
            together = together.saturating_add(bytes);
            if together <= LARGEST_DISK {
                continue;
            }
            (
                "with the pools before it, larger than a virtual machine's disk can be",
                "a pebibyte for all the pools together is the most: QEMU opens no qcow2 \
                 disk past two",
            )
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: "pools.capacity".to_owned(),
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
