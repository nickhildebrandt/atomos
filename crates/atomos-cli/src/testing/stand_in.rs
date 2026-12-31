// SPDX-License-Identifier: Apache-2.0

//! The disks `atomos test` stands in for the pools of a machine that is
//! not virtual: each a table with one partition, marked as the installer
//! marks a member (Q-370), and nothing else, which the machine creates the
//! pool on at its first start -- a real pool, its claims asked of it. Their
//! GUIDs are drawn at random once a test ([`drawn`]), as the installer
//! draws them, and listed for the ESP the machine starts from at every boot
//! of the test.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_config::expectations::wire::Members;

/// How large each disk of a pool is at the least: as large as a disk of
/// atomos's is held to be (decision 0099), so that the machine under test
/// carries what its image needs of its disks -- far more than the pool's
/// least, ZFS's own reserve and what the image keeps there in a run; more
/// where the pool reserves more ([`member_bytes`]). Sparse, so the host
/// keeps only what is written.
const MEMBER_SIZE: u64 = atomos_config::requirements::BOOT_DISK;

/// A member of a pool the test stands a disk in for: `<pool>:<n>`, the
/// GUIDs of its disk's table and its one partition, and how large the disk
/// is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Member {
    pool: String,
    number: u32,
    table: atomos_boot_disk::gpt::Guid,
    partition: atomos_boot_disk::gpt::Guid,
    bytes: u64,
}

/// How large the disk is that stands in for a member whose partition is
/// `least` bytes at the least: [`MEMBER_SIZE`], or the room whose member
/// holds that partition ([`atomos_hardware::roles::room_for`]) and its
/// tables ([`atomos_hardware::roles::TABLES`]) where that is more -- the
/// room the machine keeps on the first pool for its journal and device
/// vault (Q-287), so that a configuration is tested on a disk the installer
/// would take for it. `None` where no disk holds it.
fn member_bytes(least: u64) -> Option<u64> {
    atomos_hardware::roles::room_for(least)
        .checked_add(atomos_hardware::roles::TABLES)
        .map(|bytes| bytes.max(MEMBER_SIZE))
}

/// A virtual machine's pools, `partitions`, as the partitions of its own
/// disk the test lays around its UKI (decision 0141): each pool's one
/// member, of the bytes the world gives it, its GUID drawn as the installer
/// draws it (Q-543) -- the machine takes a member by the GUID the list on
/// its ESP names, whichever it is.
///
/// # Errors
///
/// No randomness to draw from.
pub(crate) fn partitions(
    partitions: &[atomos_config::expectations::wire::Partition],
) -> Result<Vec<atomos_image::disk::Data>, Error> {
    atomos_installer::layout::virtual_data(
        &partitions
            .iter()
            .map(|partition| (partition.pool.as_str(), partition.bytes))
            .collect::<Vec<_>>(),
    )
    .context("the GUIDs of the pools' members")
}

/// The members of `pools` the image does not carry itself, each disk's
/// GUIDs drawn from the system's randomness, as the installer draws them
/// (Q-370): the machine takes a member by the GUID its ESP lists, which
/// nobody may foresee. A member in `carried` -- one the image's list names
/// on the image's own table, as on a disk `atomos install` wrote -- is the
/// image's, and none is stood in for it: the list the machine reads names
/// each member once, or no pool is created on it.
///
/// # Errors
///
/// No randomness to draw from, or a pool whose members no disk holds.
pub(crate) fn drawn(
    pools: &[Members],
    carried: &[atomos_pool_members::members::Listed],
) -> Result<Vec<Member>, Error> {
    let guid = || atomos_installer::layout::drawn().context("the GUIDs of the pools' members");
    let mut out = Vec::new();
    for Members { pool, disks, least } in pools {
        let bytes = member_bytes(*least).with_context(|| {
            format!("the pool {pool} reserves more than a disk holds: no disk is stood in for it")
        })?;
        for number in 1..=*disks {
            if carried
                .iter()
                .any(|listed| listed.pool == *pool && listed.number == number)
            {
                continue;
            }
            out.push(Member {
                pool: pool.clone(),
                number,
                table: guid()?,
                partition: guid()?,
                bytes,
            });
        }
    }
    Ok(out)
}

/// The list of the `members` the test stands disks in for, as the machine
/// reads it from the ESP it boots from (Q-370): each by its name and its
/// partition's GUID, as the installer lists what it marks -- and on a disk
/// fixed in the machine, as QEMU gives it, a virtio disk on PCI.
pub(crate) fn listed(members: &[Member]) -> String {
    let named: Vec<(String, atomos_boot_disk::gpt::Guid)> = members
        .iter()
        .map(|member| {
            (
                atomos_image::disk::member(&member.pool, member.number),
                member.partition,
            )
        })
        .collect();
    let members: Vec<(
        &str,
        atomos_boot_disk::gpt::Guid,
        atomos_image::disk::Transport,
    )> = named
        .iter()
        .map(|(name, guid)| {
            (
                name.as_str(),
                *guid,
                atomos_image::disk::Transport::Internal,
            )
        })
        .collect();
    atomos_image::disk::members_list(&members)
}

/// A disk for each of `members`, in `run` and named after `machine`: the
/// `n`th of a pool marked `<pool>:<n>` (Q-370), of the GUIDs drawn for it
/// -- and [`listed`]. Named after `machine`, as the disk it starts from is:
/// the image under test and every neighbour beside it is given the disks
/// its image looks for, in one run's directory.
pub(crate) fn made(run: &Path, machine: &str, members: &[Member]) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    for Member {
        pool,
        number,
        table,
        partition,
        bytes,
    } in members
    {
        let sector = super::building::SECTOR;
        // A disk that carries its member alone (decision 0061 as amended
        // 2026-12-20): no boot region, the member from the first mebibyte,
        // as large as the installer makes it of the room the disk gives
        // (`atomos_hardware::roles::member`; an array of one is no pool of
        // none).
        let layout = atomos_image::disk::Layout {
            sector,
            guid: *table,
            boot: None,
            data: vec![atomos_image::disk::Data {
                name: atomos_image::disk::member(pool, *number),
                bytes: atomos_hardware::roles::member([atomos_image::disk::room(
                    *bytes, false, sector,
                )])
                .unwrap_or_default(),
                guid: *partition,
            }],
            whole: Some(bytes / sector.bytes()),
        };
        let laid = atomos_image::disk::lay_out(&layout)
            .map_err(|why| anyhow!("the disk {number} of the pool {pool}: {why}"))?;
        let path = run.join(format!("{machine}.member-{pool}-{number}.raw"));
        member_placed(&path, &laid).with_context(|| format!("writing {}", path.display()))?;
        out.push(path);
    }
    Ok(out)
}

/// The disk `laid`, written as a sparse file at `disk`: what is laid out
/// on it, the rest zeroes.
fn member_placed(disk: &Path, laid: &atomos_image::disk::Laid<'_>) -> Result<(), anyhow::Error> {
    let extents = laid.extents();
    let mut file = std::fs::File::create(disk)?;
    atomos_image::raw::write(
        &atomos_image::sparse::Disk {
            sectors: laid.bytes() / atomos_image::sparse::SECTOR,
            extents: &extents,
        },
        &mut file,
    )?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_config::expectations::wire::Members;

    use super::{MEMBER_SIZE, made};

    fn scratch(case: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-stand-in-{case}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_pool_s_disks_are_each_one_marked_member_of_guids_nobody_foresees() {
        // Q-370: what atomos-init looks for -- the type and `<pool>:<n>` --
        // read back by atomos-init's own reader.
        let scratch = scratch("members");
        let at = scratch.path();
        let pools = [pool("data", 2, 512 << 20), pool("logs", 1, 512 << 20)];
        let drawn = super::drawn(&pools, &[]).expect("drawn");
        let disks = made(at, "files", &drawn).expect("made");
        assert_eq!(
            disks,
            [
                at.join("files.member-data-1.raw"),
                at.join("files.member-data-2.raw"),
                at.join("files.member-logs-1.raw")
            ]
        );
        // Each listed for the ESP the machine starts from, as atomos-pools
        // reads the list: its pool, its number, its partition's GUID.
        let listed = atomos_pool_members::members::read(&super::listed(&drawn)).expect("a list");
        assert_eq!(listed.len(), 3);
        let mut seen = Vec::new();
        for ((disk, (pool, number)), on_the_list) in disks
            .iter()
            .zip([("data", 1), ("data", 2), ("logs", 1)])
            .zip(&listed)
        {
            // The table's front and where the labels go, alone, read: the
            // disk is sparse and large.
            let mut file = std::fs::File::open(disk).expect("the disk");
            assert_eq!(file.metadata().expect("its size").len(), MEMBER_SIZE);
            let mut bytes = vec![0; (1 << 20) + (512 << 10)];
            std::io::Read::read_exact(&mut file, &mut bytes).expect("its table");
            let entry = atomos_pool_members::tables::entry(&bytes[1024..1024 + 128 * 128], 128, 1)
                .expect("an entry");
            assert_eq!(entry.kind, atomos_pool_members::MEMBER_TYPE_STORED);
            assert_eq!(
                atomos_pool_members::member_of(&entry.name),
                Some((pool, number))
            );
            assert_eq!(
                (on_the_list.pool.as_str(), on_the_list.number),
                (pool, number)
            );
            assert_eq!(on_the_list.partition, entry.partition);
            // Empty where the labels go.
            assert!(
                bytes[1 << 20..(1 << 20) + (512 << 10)]
                    .iter()
                    .all(|byte| *byte == 0)
            );
            seen.push(bytes[..2048].to_vec());
        }
        assert_ne!(seen[0], seen[1], "two members, two disks");
        // The first 2,048 bytes of a disk, alone, read again: the disk is
        // sparse and large.
        let front = |disk: &std::path::Path| {
            let mut file = std::fs::File::open(disk).expect("the disk");
            let mut bytes = [0; 2048];
            std::io::Read::read_exact(&mut file, &mut bytes).expect("its front");
            bytes
        };
        // The same members are the same disks at every boot of a test; a
        // test of its own draws others -- none the same as another's, and
        // none anybody works out from the pool's name.
        let again = made(at, "files", &drawn[..1]).expect("again");
        assert_eq!(front(&again[0])[..], seen[0][..]);
        // A neighbour of the same pool's name, beside it in the run, is
        // given disks of its own (PF-1): neither machine writes the other's.
        let neighbours = made(at, "gw01", &drawn[..1]).expect("the neighbour's");
        assert_eq!(neighbours, [at.join("gw01.member-data-1.raw")]);
        assert_eq!(front(&again[0])[..], seen[0][..]);
        let other = super::drawn(&pools, &[]).expect("drawn");
        for (one, another) in drawn.iter().zip(&other) {
            assert_ne!(one.partition, another.partition);
            assert_ne!(one.table, another.table);
        }
        assert_ne!(drawn[0].partition, drawn[1].partition);
        // A pool whose name is too long for an entry is said.
        let long = super::drawn(&[pool(&"p".repeat(40), 1, 0)], &[]).expect("drawn");
        let refused = made(at, "files", &long).expect_err("too long");
        assert!(
            refused.to_string().starts_with("the disk 1 of the pool"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let unmade = made(&at.join("absent"), "files", &drawn).expect_err("no directory");
        assert!(
            unmade.to_string().starts_with("writing"),
            "{}",
            atomos_error::said(unmade.as_ref())
        );
    }

    /// The members of `name`, `disks` of them, each partition `least`
    /// bytes at the least, as the world says them.
    fn pool(name: &str, disks: u32, least: u64) -> Members {
        Members {
            pool: name.to_owned(),
            disks,
            least,
        }
    }

    #[test]
    fn a_member_the_image_carries_is_not_stood_in_and_the_rest_keep_what_they_reserve() {
        // Q-370: a disk `atomos install` wrote lists its own member; the
        // machine reads a member listed twice as no list at all.
        let carried = atomos_pool_members::members::read(
            "data:1 0f0e0d0c-0b0a-0908-0706-050403020100 internal\n",
        )
        .expect("a list");
        // A member whose least is beyond the 20 GB every disk is at the
        // least (decision 0099): its disk is the room whose member holds it,
        // and its tables.
        let more = 20_480 << 20;
        let pools = [pool("data", 2, 512 << 20), pool("logs", 1, more)];
        let drawn = super::drawn(&pools, &carried).expect("drawn");
        let named: Vec<(&str, u32, u64)> = drawn
            .iter()
            .map(|member| (member.pool.as_str(), member.number, member.bytes))
            .collect();
        // Q-287: a member that must keep more than a disk's least holds is
        // the least partition that keeps it, and its table around it.
        assert_eq!(
            named,
            [
                ("data", 2, MEMBER_SIZE),
                ("logs", 1, (21 << 30) + (2 << 20))
            ]
        );
        let scratch = scratch("reserving");
        let disks = made(scratch.path(), "image", &drawn).expect("made");
        // The table's front alone, read: the disk is sparse and large.
        let mut file = std::fs::File::open(&disks[1]).expect("the disk");
        assert_eq!(
            file.metadata().expect("its size").len(),
            (21 << 30) + (2 << 20)
        );
        let mut disk = vec![0; 1024 + 128];
        std::io::Read::read_exact(&mut file, &mut disk).expect("its table");
        // The entry's first and last sectors, as a GPT stores them.
        let sector = |at: usize| {
            u64::from_le_bytes(disk[1024 + at..1024 + at + 8].try_into().expect("eight"))
        };
        assert!((sector(40) - sector(32) + 1) * 512 >= more);
        // A pool every member of which the image carries stands in none,
        // and one no disk holds is said.
        assert_eq!(
            super::drawn(&[pool("data", 1, 512 << 20)], &carried).expect("drawn"),
            []
        );
        let refused = super::drawn(&[pool("data", 1, u64::MAX)], &[]).expect_err("too large");
        assert!(
            refused
                .to_string()
                .contains("reserves more than a disk holds"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }
}
