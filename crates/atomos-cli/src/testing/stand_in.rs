// SPDX-License-Identifier: Apache-2.0

//! The disks `atomos test` stands in for the file systems an image mounts
//! by their label or their UUID (M3.24): a machine on its own hardware finds
//! them on a disk somebody put in, a virtual one has none, and every claim
//! about such a mount would fail for want of it -- not of the image.
//!
//! Each is an empty Btrfs ([`atomos_image::btrfs`]) -- as the schema names
//! no other file system for a subvolume -- labelled or numbered as the mount
//! finds it, with the subvolumes
//! it mounts: no program of the host's is started for it (§3). What holds a
//! person's home -- the top level or a subvolume a mount of their home
//! names -- is made theirs, `0700`, as its maker makes it, once
//! (D-20261226-1659): the test is that maker. A sparse file
//! in the run's directory, which the machine writes and the run removes with
//! the rest; its identifiers derived from what it is found by, so it is the
//! same disk at every run. Mounts of one file system -- two subvolumes of one
//! volume -- are one disk, with every subvolume they name.
//!
//! What a Btrfs written so cannot be is not stood in, and its mount's claims
//! are not asked, each saying why: a file system found by a UUID that is not
//! a Btrfs's 16 bytes, such as a FAT serial, and a subvolume below another,
//! which the writer does not make.
//!
//! And the disks of the pools of a machine that is not virtual ([`members`]):
//! each a table with one partition, marked as the installer marks a member
//! (Q-370), and nothing else, which the machine creates the pool on at its
//! first start -- a real pool, its claims asked of it. Their GUIDs are drawn
//! at random once a test ([`drawn`]), as the installer draws them, and
//! listed for the ESP the machine starts from at every boot of the test.

use std::collections::BTreeMap;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_config::expectations::wire::{HomeOwner, Members, StandIn};
use atomos_config::schema::HOME_MODE;
use atomos_image::btrfs::{self, Filesystem, Owner, Subvolume, Written};

/// How large each disk is: room for the pool's least, and for what the
/// image writes to it in a run. Sparse, so the host keeps only what is
/// written.
const SIZE: u64 = 256 << 20;

/// One disk the test stands in: the file system it is found by, the person
/// whose home its top level is, where a mount of it holds one, and every
/// subvolume a mount of it names, each with the person whose home it is.
#[derive(Debug, PartialEq, Eq)]
struct Disk<'a> {
    by_uuid: bool,
    name: &'a str,
    home: Option<HomeOwner>,
    subvolumes: Vec<(&'a str, Option<HomeOwner>)>,
}

/// Whose a directory that holds `home` is, as its maker gives it: the
/// person's and their group's, by the ids the image's account database
/// gives them, with a home's mode; root's and open where it holds no home.
fn owner(home: Option<HomeOwner>) -> Owner {
    home.map_or(Owner::ROOT, |HomeOwner { uid, gid }| Owner {
        uid,
        gid,
        mode: HOME_MODE,
    })
}

/// Why no disk is stood in for `mount`, where none is.
fn not_stood_in(mount: &StandIn) -> Option<String> {
    if mount.by_uuid && uuid(&mount.name).is_none() {
        return Some(format!(
            "not stood in: {} is found by the UUID {}, which is no Btrfs's, and the test \
             stands in a Btrfs alone",
            mount.path, mount.name
        ));
    }
    let subvolume = mount.subvolume.as_deref()?;
    subvolume.contains('/').then(|| {
        format!(
            "not stood in: {} mounts {subvolume}, a subvolume below another, which the disk \
             the test stands in does not have",
            mount.path
        )
    })
}

/// The disks for `mounts`: one for each file system they find, in the order
/// its first mount comes, with every subvolume they name, once -- and whose
/// home each part is, where a mount of it holds a person's.
fn disks(mounts: &[StandIn]) -> Vec<Disk<'_>> {
    let mut disks: Vec<Disk<'_>> = Vec::new();
    for mount in mounts.iter().filter(|mount| not_stood_in(mount).is_none()) {
        let found = |disk: &Disk<'_>| disk.by_uuid == mount.by_uuid && disk.name == mount.name;
        if !disks.iter().any(found) {
            disks.push(Disk {
                by_uuid: mount.by_uuid,
                name: &mount.name,
                home: None,
                subvolumes: Vec::new(),
            });
        }
        // The one disk it finds, made above where it was not there.
        for disk in disks.iter_mut().filter(|disk| found(disk)) {
            match mount.subvolume.as_deref() {
                None => disk.home = disk.home.or(mount.home),
                Some(subvolume) => match disk
                    .subvolumes
                    .iter_mut()
                    .find(|(named, _)| *named == subvolume)
                {
                    Some((_, home)) => *home = home.or(mount.home),
                    None => disk.subvolumes.push((subvolume, mount.home)),
                },
            }
        }
    }
    disks
}

/// The claims of `claims` -- the claims file, a line each with its id first
/// -- about a mount the test stands no disk in for, each by its id with why
/// it is not asked.
pub(crate) fn unasked(mounts: &[StandIn], claims: &str) -> BTreeMap<String, String> {
    let why: Vec<(&str, String)> = mounts
        .iter()
        .filter_map(|mount| Some((mount.path.as_str(), not_stood_in(mount)?)))
        .collect();
    claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|id| id.starts_with("mounts:"))
        .filter_map(|id| {
            let path = &id[id.find('/')?..];
            let (_, why) = why.iter().find(|(at, _)| *at == path)?;
            Some((id.to_owned(), why.clone()))
        })
        .collect()
}

/// A blank disk for each file system `mounts` find, in `run` -- and after
/// them, a disk for each of the pools' `members` ([`members`]) -- each
/// named after `machine`, as the disk it starts from is: the image under
/// test and every neighbour beside it is given the disks its image looks
/// for, in one run's directory.
pub(crate) fn made(
    run: &Path,
    machine: &str,
    mounts: &[StandIn],
    members: &[Member],
) -> Result<Vec<PathBuf>, Error> {
    let mut made = blank(run, machine, mounts)?;
    made.extend(self::members(run, machine, members)?);
    Ok(made)
}

/// A blank disk for each file system `mounts` find, in `run`, named after
/// `machine`.
fn blank(run: &Path, machine: &str, mounts: &[StandIn]) -> Result<Vec<PathBuf>, Error> {
    disks(mounts)
        .iter()
        .enumerate()
        .map(|(index, disk)| {
            let written = filesystem(disk).map_err(|why| {
                anyhow!(
                    "the disk for the {} {}: {why}",
                    if disk.by_uuid { "UUID" } else { "label" },
                    disk.name
                )
            })?;
            let path = run.join(format!("{machine}.standin{index}.raw"));
            placed(&path, &written).with_context(|| format!("writing {}", path.display()))?;
            Ok(path)
        })
        .collect()
}

/// How large each disk of a pool is at the least: as large as a disk of
/// atomos's is held to be (decision 0099), so that the machine under test
/// carries what its image needs of its disks -- far more than the pool's
/// least, ZFS's own reserve and what the image keeps there in a run; more
/// where the pool reserves more ([`member_bytes`]). Sparse, so the host
/// keeps only what is written.
const MEMBER_SIZE: u64 = atomos_config::requirements::BOOT_DISK;

/// What a member's disk holds beside its partition: the mebibyte before it
/// and the backup table after it, within a second mebibyte.
const AROUND_THE_MEMBER: u64 = 2 << 20;

/// A member of a pool the test stands a disk in for: `<pool>:<n>`, the
/// GUIDs of its disk's table and its one partition, and how large the disk
/// is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Member {
    pool: String,
    number: u32,
    table: atomos_image::gpt::Guid,
    partition: atomos_image::gpt::Guid,
    bytes: u64,
}

/// How large the disk is that stands in for a member whose partition is
/// `least` bytes at the least: [`MEMBER_SIZE`], or that partition and its
/// table where that is more -- the room the machine keeps on the first pool
/// for its journal and device vault (Q-287), so that a configuration is
/// tested on a disk the installer would take for it. `None` where no disk
/// holds it.
fn member_bytes(least: u64) -> Option<u64> {
    least
        .checked_add(AROUND_THE_MEMBER)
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
    let named: Vec<(String, atomos_image::gpt::Guid)> = members
        .iter()
        .map(|member| {
            (
                atomos_image::disk::member(&member.pool, member.number),
                member.partition,
            )
        })
        .collect();
    let members: Vec<(&str, atomos_image::gpt::Guid, atomos_image::disk::Transport)> = named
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
/// -- and [`listed`].
fn members(run: &Path, machine: &str, members: &[Member]) -> Result<Vec<PathBuf>, Error> {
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
        let written = atomos_image::disk::member_disk(
            (*table, *partition),
            (pool, *number),
            (bytes / sector.bytes(), sector),
        )
        .map_err(|why| anyhow!("the disk {number} of the pool {pool}: {why}"))?;
        let path = run.join(format!("{machine}.member-{pool}-{number}.raw"));
        member_placed(&path, &written, *bytes)
            .with_context(|| format!("writing {}", path.display()))?;
        out.push(path);
    }
    Ok(out)
}

/// The table `written` on a sparse file of `bytes` at `disk`, the rest of it
/// zeroes.
fn member_placed(
    disk: &Path,
    written: &atomos_image::gpt::Written,
    bytes: u64,
) -> Result<(), std::io::Error> {
    let mut file = std::fs::File::create(disk)?;
    file.set_len(bytes)?;
    file.write_all(&written.front)?;
    file.seek(SeekFrom::Start(bytes - written.back.len() as u64))?;
    file.write_all(&written.back)?;
    file.sync_all()
}

/// The empty Btrfs of `disk`, labelled or numbered as it is found.
fn filesystem(disk: &Disk<'_>) -> Result<Written, btrfs::Error> {
    btrfs::write(&described(disk))
}

/// What the Btrfs of `disk` is: labelled or numbered as it is found, and
/// each home on it its person's.
fn described<'a>(disk: &Disk<'a>) -> Filesystem<'a> {
    let fsid = match disk.by_uuid.then(|| uuid(disk.name)).flatten() {
        Some(fsid) => fsid,
        None => derived(disk, "filesystem"),
    };
    Filesystem {
        bytes: SIZE,
        label: if disk.by_uuid { "" } else { disk.name },
        fsid,
        device: derived(disk, "device"),
        chunk_tree: derived(disk, "chunk tree"),
        top: derived(disk, "top level"),
        owner: owner(disk.home),
        subvolumes: disk
            .subvolumes
            .iter()
            .map(|(name, home)| Subvolume {
                name,
                uuid: derived(disk, &format!("subvolume {name}")),
                owner: owner(*home),
            })
            .collect(),
        time: 0,
    }
}

/// A UUID made from what `disk` is found by -- the kind of name and the
/// name, so that a label that is another's UUID is another disk throughout
/// -- and `role`, as RFC 9562 has it: version 8, its variant.
fn derived(disk: &Disk<'_>, role: &str) -> [u8; 16] {
    let found = if disk.by_uuid { "uuid" } else { "label" };
    let digest = atomos_cryptography::digest::framed(
        "atomos test disk identifier",
        &[found.as_bytes(), disk.name.as_bytes(), role.as_bytes()],
    );
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

/// The 16 bytes of a UUID written in its long form, dashes anywhere.
fn uuid(written: &str) -> Option<[u8; 16]> {
    let digits: Vec<u8> = written
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
        .collect::<Option<_>>()?;
    if digits.len() != 32 {
        return None;
    }
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect();
    bytes.try_into().ok()
}

/// `written` on a sparse file at `disk`, the rest of it zeroes.
fn placed(disk: &Path, written: &Written) -> Result<(), std::io::Error> {
    let mut file = std::fs::File::create(disk)?;
    file.set_len(SIZE)?;
    for (offset, piece) in &written.pieces {
        file.seek(SeekFrom::Start(*offset))?;
        file.write_all(piece)?;
    }
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use atomos_config::expectations::wire::{HomeOwner, Members, StandIn};
    use atomos_image::btrfs::Owner;

    use super::{Disk, MEMBER_SIZE, SIZE, derived, described, disks, made, members, unasked, uuid};

    #[test]
    fn a_stand_in_s_identifiers_are_framed_so_no_two_names_and_roles_meet() {
        // Technique: boundary case; oracle: §13's framing, each part a field.
        let disk = |name| Disk {
            by_uuid: false,
            name,
            home: None,
            subvolumes: Vec::new(),
        };
        assert_ne!(
            derived(&disk("data:fs"), "uuid"),
            derived(&disk("data"), "fs:uuid")
        );
        // Still RFC 9562's version 8 and its variant.
        let made = derived(&disk("data"), "uuid");
        assert_eq!((made[6] >> 4, made[8] >> 6), (8, 0b10));
    }

    fn stand_in(by_uuid: bool, name: &str, subvolume: Option<&str>, path: &str) -> StandIn {
        StandIn {
            by_uuid,
            name: name.to_owned(),
            subvolume: subvolume.map(str::to_owned),
            path: path.to_owned(),
            home: None,
        }
    }

    const UUID: &str = "6f1d2c3b-4a59-4e68-8d7c-0b1a2f3e4d5c";

    /// Where the superblock of a Btrfs is, and where in it its UUID, its
    /// magic and its label are.
    const SUPERBLOCK: u64 = 0x1_0000;
    const FSID: usize = 0x20;
    /// The device's UUID: 66 bytes into the device item at 201.
    const DEVICE: usize = 201 + 66;
    const MAGIC: usize = 0x40;
    const LABEL: usize = 0x12b;

    fn scratch(case: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-stand-in-{case}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn mounts_of_one_file_system_are_one_disk_with_every_subvolume_they_name() {
        let mounts = [
            stand_in(false, "atomos-work", Some("home"), "/home"),
            stand_in(true, UUID, None, "/srv/spare"),
            stand_in(false, "atomos-work", Some("srv"), "/srv"),
            stand_in(false, "atomos-work", Some("home"), "/var/home"),
            stand_in(false, "atomos-work", None, "/mnt/work"),
            // Its label is another's UUID: another file system.
            stand_in(false, UUID, None, "/mnt/other"),
            // Neither stood in.
            stand_in(true, "ABCD-1234", None, "/boot/stick"),
            stand_in(false, "atomos-work", Some("data/builds"), "/var/lib/builds"),
        ];
        assert_eq!(
            disks(&mounts),
            [
                Disk {
                    by_uuid: false,
                    name: "atomos-work",
                    home: None,
                    subvolumes: vec![("home", None), ("srv", None)],
                },
                Disk {
                    by_uuid: true,
                    name: UUID,
                    home: None,
                    subvolumes: Vec::new(),
                },
                Disk {
                    by_uuid: false,
                    name: UUID,
                    home: None,
                    subvolumes: Vec::new(),
                },
            ]
        );
        let claims = "mounts:mounted/boot/stick\tL3\tmounts.path:1\n\
                      mounts:filesystem/boot/stick\tL3\tmounts.uuid:2\n\
                      mounts:subvolume/var/lib/builds\tL3\tmounts.subvolume:9\n\
                      mounts:mounted/home\tL3\tmounts.path:3\n\
                      mounts:mounted/boot/sticker\tL3\tmounts.path:7\n\
                      system:hostname/boot/stick\tL3\tname:1\n";
        let unasked = unasked(&mounts, claims);
        assert_eq!(
            unasked.keys().collect::<Vec<_>>(),
            [
                "mounts:filesystem/boot/stick",
                "mounts:mounted/boot/stick",
                "mounts:subvolume/var/lib/builds"
            ]
        );
        assert_eq!(
            unasked["mounts:mounted/boot/stick"],
            "not stood in: /boot/stick is found by the UUID ABCD-1234, which is no Btrfs's, \
             and the test stands in a Btrfs alone"
        );
        assert_eq!(
            unasked["mounts:subvolume/var/lib/builds"],
            "not stood in: /var/lib/builds mounts data/builds, a subvolume below another, \
             which the disk the test stands in does not have"
        );
    }

    #[test]
    fn a_disk_stood_in_is_a_btrfs_named_as_its_mounts_find_it() {
        let scratch = scratch("made");
        let at = scratch.path();
        let disks = made(
            at,
            "image",
            &[
                stand_in(false, "atomos-work", Some("work"), "/srv/work"),
                stand_in(false, "atomos-work", Some("home"), "/home"),
                stand_in(true, UUID, None, "/srv/spare"),
            ],
            &super::drawn(&[pool("data", 1, 512 << 20)], &[]).expect("drawn"),
        )
        .expect("the disks made");
        // And after them, a pool's member (Q-370).
        assert_eq!(
            disks,
            [
                at.join("image.standin0.raw"),
                at.join("image.standin1.raw"),
                at.join("image.member-data-1.raw")
            ]
        );
        // A disk's superblock alone, read: the disk is a quarter of a
        // gibibyte, a hole but for what it holds.
        let superblock = |disk: &std::path::Path| {
            let file = std::fs::File::open(disk).expect("the disk");
            assert_eq!(file.metadata().expect("its size").len(), SIZE);
            let mut bytes = vec![0; 0x1000];
            std::os::unix::fs::FileExt::read_exact_at(&file, &mut bytes, SUPERBLOCK)
                .expect("its superblock");
            bytes
        };
        let labelled = superblock(&disks[0]);
        assert_eq!(&labelled[MAGIC..MAGIC + 8], b"_BHRfS_M");
        assert_eq!(&labelled[LABEL..LABEL + 12], b"atomos-work\0");
        let numbered = superblock(&disks[1]);
        assert_eq!(&numbered[MAGIC..MAGIC + 8], b"_BHRfS_M");
        assert_eq!(numbered[FSID..FSID + 16], uuid(UUID).expect("a UUID"));
        assert_eq!(numbered[LABEL], 0, "no label");
        // A label that is another's UUID is another file system, on another
        // device, throughout.
        let other = made(
            at,
            "image",
            &[stand_in(false, UUID, None, "/mnt/other")],
            &[],
        )
        .expect("other");
        let other = superblock(&other[0]);
        for field in [FSID..FSID + 16, DEVICE..DEVICE + 16] {
            assert_ne!(other[field.clone()], numbered[field], "{other:?}");
        }
        // The same disk at every run.
        let again = made(
            at,
            "image",
            &[
                stand_in(false, "atomos-work", Some("work"), "/srv/work"),
                stand_in(false, "atomos-work", Some("home"), "/home"),
            ],
            &[],
        )
        .expect("again");
        assert_eq!(superblock(&again[0]), labelled);
    }

    /// Verifies: REQ-PERM-277. Technique: partition. Oracle: specification.
    #[test]
    fn a_home_on_a_disk_stood_in_is_made_its_person_s_and_closed() {
        // A subvolume that holds a home, one that holds none, a top level
        // that holds one, each mounted both ways round: the maker gives a
        // home its owner once, and the test is the maker of the disks it
        // stands in (D-20261226-1659).
        // Each person by their id and a group's id of another number: what
        // the image's account database gives them, whatever the two are.
        let person = |uid| HomeOwner { uid, gid: uid + 1 };
        let home = |subvolume: Option<&str>, path: &str, owner: Option<HomeOwner>| StandIn {
            home: owner,
            ..stand_in(false, "atomos-work", subvolume, path)
        };
        let mounts = [
            home(Some("work"), "/srv/work", None),
            // Mounted first where it holds no home, then at the home: hers.
            home(Some("home-ada"), "/srv/ada", None),
            home(Some("home-ada"), "/home/ada", Some(person(36_398))),
            // Mounted first at the home, then where it holds none: still his.
            home(Some("home-bo"), "/home/bo", Some(person(41_234))),
            home(Some("home-bo"), "/srv/bo", None),
            // A top level, the same both ways round.
            StandIn {
                home: None,
                ..stand_in(false, "home", None, "/mnt/home")
            },
            StandIn {
                home: Some(person(40_907)),
                ..stand_in(false, "home", None, "/home/nick")
            },
        ];
        let found = disks(&mounts);
        assert_eq!(
            found,
            [
                Disk {
                    by_uuid: false,
                    name: "atomos-work",
                    home: None,
                    subvolumes: vec![
                        ("work", None),
                        ("home-ada", Some(person(36_398))),
                        ("home-bo", Some(person(41_234)))
                    ],
                },
                Disk {
                    by_uuid: false,
                    name: "home",
                    home: Some(person(40_907)),
                    subvolumes: Vec::new(),
                },
            ]
        );
        // A home's mode, the one the image gives the homes it makes.
        let closed = |uid| Owner {
            uid,
            gid: uid + 1,
            mode: atomos_config::schema::HOME_MODE,
        };
        let work = described(&found[0]);
        assert_eq!(work.owner, Owner::ROOT);
        assert_eq!(
            work.subvolumes
                .iter()
                .map(|subvolume| (subvolume.name, subvolume.owner))
                .collect::<Vec<_>>(),
            [
                ("work", Owner::ROOT),
                ("home-ada", closed(36_398)),
                ("home-bo", closed(41_234)),
            ]
        );
        assert_eq!(described(&found[1]).owner, closed(40_907));
    }

    #[test]
    fn a_disk_that_cannot_be_made_says_why() {
        let scratch = scratch("unmade");
        let at = scratch.path();
        let long = "l".repeat(256);
        let refused = made(at, "image", &[stand_in(false, &long, None, "/srv")], &[])
            .expect_err("a label too long");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("the disk for the label {long}: the label")),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let nowhere = at.join("absent");
        let unmade = made(
            &nowhere,
            "image",
            &[stand_in(false, "work", None, "/srv")],
            &[],
        )
        .expect_err("no directory");
        assert_eq!(
            unmade.to_string(),
            format!("writing {}", nowhere.join("image.standin0.raw").display())
        );
        assert_eq!(uuid("6f1d2c3b4a594e688d7c0b1a2f3e4d5"), None, "31 digits");
        assert_eq!(uuid("6f1d2c3b-4a59-4e68-8d7c-0b1a2f3e4d5g"), None);
    }

    #[test]
    fn a_pool_s_disks_are_each_one_marked_member_of_guids_nobody_foresees() {
        // Q-370: what atomos-init looks for -- the type and `<pool>:<n>` --
        // read back by atomos-init's own reader.
        let scratch = scratch("members");
        let at = scratch.path();
        let pools = [pool("data", 2, 512 << 20), pool("logs", 1, 512 << 20)];
        let drawn = super::drawn(&pools, &[]).expect("drawn");
        let disks = members(at, "files", &drawn).expect("made");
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
        let again = members(at, "files", &drawn[..1]).expect("again");
        assert_eq!(front(&again[0])[..], seen[0][..]);
        // A neighbour of the same pool's name, beside it in the run, is
        // given disks of its own (PF-1): neither machine writes the other's.
        let neighbours = members(at, "gw01", &drawn[..1]).expect("the neighbour's");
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
        let refused = members(at, "files", &long).expect_err("too long");
        assert!(
            refused.to_string().starts_with("the disk 1 of the pool"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let unmade = members(&at.join("absent"), "files", &drawn).expect_err("no directory");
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
        // least (decision 0099): its disk is that partition and its table.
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
            [("data", 2, MEMBER_SIZE), ("logs", 1, more + (2 << 20))]
        );
        let scratch = scratch("reserving");
        let disks = members(scratch.path(), "image", &drawn).expect("made");
        // The table's front alone, read: the disk is sparse and large.
        let mut file = std::fs::File::open(&disks[1]).expect("the disk");
        assert_eq!(file.metadata().expect("its size").len(), more + (2 << 20));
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
