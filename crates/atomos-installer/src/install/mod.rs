// SPDX-License-Identifier: Apache-2.0

//! An installation's disks, from the settings that name them to the
//! firmware that starts them (V4, Q-139, decisions 0061, 0102 and 0133) --
//! each step one function, which the one installation
//! ([`crate::installation`]) takes in this order for `atomos install` and
//! atomos Setup's install program alike:
//!
//! 1. [`targets`]: each disk the settings name -- the boot set's and each
//!    pool's -- where it was found by its serial ([`crate::attached`]) --
//!    or as the front end names it -- admitted to be written over whole,
//!    every one before any is written ([`crate::admission`]);
//! 2. [`listed`]: the members' list every ESP carries (Q-370), each disk as
//!    the machine finds it carried, one anybody can take out refused for
//!    the boot set and for a pool that does not say `external`;
//! 3. [`laid_out`]: every disk held to what it must hold before any is
//!    written -- exactly as many as the boot set and each pool declare,
//!    each pool's members of one size, each disk large enough for its role
//!    (Q-070) -- by the one layout ([`crate::layout`]): the boot region only
//!    on the boot set's disks (decision 0061 as amended 2026-12-20);
//! 4. [`written`], then [`read_back`]: each disk held to the room where it
//!    is laid out before it is written, written by the one writer
//!    ([`crate::device`]) through what it was admitted as, and read back
//!    through the same -- the UKI of each ESP, the member of each other
//!    disk;
//! 5. [`entries_first`]: last, once every disk holds what it starts, a boot
//!    entry for each disk of the boot set first in this machine's boot
//!    order, where the disks are this machine's own ([`Destination`]);
//! 6. [`installed`]: what is said when it is done.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_gettext::Message;
use atomos_output::{Output, Summary};
use atomos_pool_members::Places;
use atomos_quantity_notation::{Notation, Rounding, Stored};
use atomos_settings::Role;

use crate::admission::{Disk, Found, WholeDiskExclusive};
use crate::declared::Declared;
use crate::device::Device;
use crate::error::{Error, Said as _};
use crate::firmware::{Firmware, boot_entry, device_path};
use crate::serial::{Identification, Reader, Sources};

/// Where the kernel says what it knows of a block device, by its numbers:
/// what a disk opened is, whatever name it was reached by.
pub const DEVICES: &str = "/sys/dev/block";

/// Where on the ESP of every boot disk the copy of the machine's settings
/// goes, beside its ID ([`atomos_boot_disk::esp::ID_FILE`]): eight and three,
/// as atomos's FAT writer writes.
pub const SETTINGS_ON_THE_ESP: &str = "EFI/ATOMOS/SETTINGS.YML";

/// One disk to install: its role -- whether it is a disk of the boot set,
/// and the pool's member it carries where it carries one -- its serial,
/// where it is, and how large: every fact of it read once, as it was
/// admitted ([`crate::admission`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What it carries: the boot region -- the ESP and both slots -- where
    /// it is a disk of the boot set, before the pool's member it carries
    /// where it carries one (decisions 0003 and 0061 as amended
    /// 2026-12-20).
    pub role: Role<Member>,
    /// The disk's serial, as the settings name it.
    pub serial: String,
    /// How it is known to be the disk of that serial
    /// ([`crate::serial::identified`]).
    pub identification: Identification,
    /// Where it was found.
    pub path: PathBuf,
    /// How large it is.
    pub bytes: u64,
    /// The size of its logical sector, which it is laid out in.
    pub sector: atomos_boot_disk::sector::Size,
    /// Whether it is a block device rather than a file.
    pub device: bool,
    /// The kernel's numbers for what was opened at `path`: nought for a
    /// file.
    pub numbers: (u32, u32),
    /// What it is as it is confirmed: a device's name as the kernel gives
    /// it and what it is as a person recognises it, a file's size.
    pub said: String,
    /// What it holds before it is erased, read as it was admitted
    /// ([`crate::contents`]).
    pub holds: crate::contents::Holds,
}

/// A pool's member a disk carries: the pool, which member of it, and the
/// GUID of its partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The pool, by its name.
    pub pool: String,
    /// Which member of it, from one.
    pub number: u32,
    /// Drawn at random (Q-370): the machine takes the partition as a member
    /// by the GUID its ESP lists, which nobody may foresee.
    pub partition: atomos_boot_disk::gpt::Guid,
}

/// What the disk is, as a message names it: its serial and its roles.
impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the disk {}{}",
            self.serial,
            self.role.said(|member| &member.pool)
        )
    }
}

/// Each disk the settings name -- the boot set's, in its order, then each
/// pool's not among them ([`atomos_settings::Settings::disks`]) -- where
/// `located` puts its serial -- as the front end named it or as it was
/// found ([`crate::attached::found`]) -- held to that serial as `sources`
/// read a disk's serials, as the confirmation's `reader` needs
/// ([`crate::serial::identified`]), and admitted to be written over whole
/// ([`WholeDiskExclusive`]): every one before any is written, with what it
/// is and what it holds, read as it was admitted -- how large and of which
/// sectors, a file's `files`, 512 where it is not given. What each was admitted as, opened as
/// it is written: nothing can take a disk between its admission and its
/// writing.
///
/// # Errors
///
/// A serial `located` does not put anywhere, a disk whose serial is another
/// or -- read by nobody -- one shown with a serial that is not the one
/// named, one disk named under two serials, what the admission refuses of
/// any one -- the serial and its roles said with it -- or no randomness for
/// a member's GUID: each while nothing has been written.
pub fn targets(
    settings: &atomos_settings::Settings,
    located: &BTreeMap<String, PathBuf>,
    files: Option<atomos_boot_disk::sector::Size>,
    (sources, reader, signers): (
        &Sources<'_>,
        Reader,
        Option<&atomos_image::signed_data::Vouching>,
    ),
) -> Result<(Vec<Target>, Vec<Disk<Device>>), Error> {
    // Every disk found before any is admitted, and told apart by what was
    // opened: a disk named under two serials would be written twice, its
    // second writing over its first.
    let mut found: Vec<(atomos_settings::Disk<'_>, Found, Identification)> = Vec::new();
    for named in settings.disks() {
        let serial = named.serial;
        let path = located
            .get(serial)
            .said_with(|| format!("no disk was found of the serial {serial}"))?;
        let of = || format!("the disk {serial}{}", named.role.said(|&(pool, _)| pool));
        let disk = Found::at(path).said_with(of)?;
        let identification =
            crate::serial::identified(serial, &disk, sources, reader).said_with(of)?;
        if let Some((other, before, _)) = found
            .iter()
            .find(|(_, before, _)| before.identity() == disk.identity())
        {
            return Err(Error::new(format!(
                "{} is the disk {} is, named both {} and {serial}: name each disk once, by its \
                 one serial, and nothing has been written",
                path.display(),
                before.path().display(),
                other.serial,
            )));
        }
        found.push((named, disk, identification));
    }
    let mut targets = Vec::new();
    let mut disks = Vec::new();
    for (named, disk, identification) in found {
        let path = disk.path().to_path_buf();
        // What it holds, read through what was admitted before a byte is
        // written.
        let (admitted, holds) = disk
            .admitted(&WholeDiskExclusive, files)
            .and_then(|admitted| {
                let holds = admitted.holds(signers)?;
                Ok((admitted, holds))
            })
            .said_with(|| {
                format!(
                    "the disk {}{}",
                    named.serial,
                    named.role.said(|&(pool, _)| pool)
                )
            })?;
        let said = match &admitted.disk {
            Disk::Device(device) => device.to_string(),
            Disk::FileStandIn(_) => {
                Stored(admitted.bytes).written_rounded(Rounding::Down, &Notation::ENGLISH)
            }
        };
        let member = |(pool, number): (&str, u32)| -> Result<Member, Error> {
            Ok(Member {
                pool: pool.to_owned(),
                number,
                partition: crate::layout::drawn().said("the GUIDs of the pools' members")?,
            })
        };
        let role = match named.role {
            Role::Boot => Role::Boot,
            Role::BootAndMember(named) => Role::BootAndMember(member(named)?),
            Role::Member(named) => Role::Member(member(named)?),
        };
        targets.push(Target {
            role,
            serial: named.serial.to_owned(),
            identification,
            path,
            bytes: admitted.bytes,
            sector: admitted.sector,
            device: admitted.is_device(),
            numbers: admitted.numbers,
            said,
            holds,
        });
        disks.push(admitted.disk);
    }
    Ok((targets, disks))
}

/// The partitions the machine may create its pools on, every disk's, as
/// every ESP of the boot set lists them (Q-370): `targets` laid out, each
/// member with the GUID drawn for it, on what carries its disk as `machine`
/// finds it, the device's name the one `devices` gives its numbers -- and
/// a disk anybody can take out refused for a pool `declared` does not say
/// `external` of, which the machine would refuse, and for a copy of the
/// boot region unless the configuration acknowledges it there
/// (`refused_outside`, the storage design's §3.4).
///
/// # Errors
///
/// A disk anybody can take out for what it may not carry, or one
/// [`laid_out`] refuses.
pub fn listed(
    declared: &Declared,
    (targets, places, devices): (&[Target], &Places, &Path),
    hostname: &str,
) -> Result<String, Error> {
    let layouts = laid_out(declared, (&[], &[]), None, targets, hostname)?;
    let mut out = String::new();
    for (layout, target) in layouts.iter().zip(targets) {
        let carried = transport_of(places, target, devices);
        if carried == atomos_image::disk::Transport::External {
            refused_outside(declared, target)?;
        }
        out.push_str(&crate::layout::listed(&layout.data, carried));
    }
    Ok(out)
}

/// Whether `target`, a disk anybody can take out, may carry what it is
/// named for (Q-370; the storage design's §3.4): a pool's member only where
/// `declared` says `external` of the pool, as the machine would hold it to;
/// a copy of the boot region only where it also carries such a member and
/// the configuration acknowledges `boot-on-an-external-disk` -- the machine
/// starts from that disk by design -- and never alone.
///
/// # Errors
///
/// What it may not carry, and what to do instead.
fn refused_outside(declared: &Declared, target: &Target) -> Result<(), Error> {
    let refused = |what: String, remedy: &str| {
        Err(Error::new(format!(
            "{} ({target}) is a disk anybody can take out, and {what}: {remedy}",
            target.path.display(),
        )))
    };
    let kept_inside = |pool: &str| !declared.pool(pool).is_some_and(|pool| pool.external);
    match &target.role {
        Role::Member(member) | Role::BootAndMember(member) if kept_inside(&member.pool) => refused(
            format!(
                "the configuration of the pool {} keeps its members on the machine's own disks, \
                 as the machine would hold it to",
                member.pool
            ),
            "install it on a disk fixed in the machine, or say external: true of the pool",
        ),
        Role::Boot => refused(
            "the boot set's copies are kept on the machine's own disks, where a disk taken out \
             does not take the machine's start with it"
                .to_owned(),
            "name a disk fixed in the machine in the settings' boot",
        ),
        Role::BootAndMember(_) if !declared.external_boot => refused(
            "a copy of the boot region goes onto such a disk only where the machine starts from \
             it by design, which the configuration has not acknowledged"
                .to_owned(),
            &format!(
                "name a disk fixed in the machine in the settings' boot, or acknowledge {} in \
                 the configuration where the machine is to start from its external pool's disk",
                atomos_hardware::EXTERNAL_BOOT
            ),
        ),
        Role::Member(_) | Role::BootAndMember(_) => Ok(()),
    }
}

/// What carries the disk of `target` (Q-370), as the check of a pool's
/// members reads it on `machine` when the machine takes the disk's member:
/// for a device, what the kernel says of the device that was opened -- its
/// name the one `devices` gives its numbers, never the name of the link it
/// was reached by; for a file -- an image written onto a disk later -- one
/// fixed in the machine. A disk the list says is carried otherwise than the
/// machine finds it is refused there, never taken.
fn transport_of(places: &Places, target: &Target, devices: &Path) -> atomos_image::disk::Transport {
    match external(places, (target.device, target.numbers), devices) {
        Some(_) => atomos_image::disk::Transport::External,
        None => atomos_image::disk::Transport::Internal,
    }
}

/// What carries the disk opened as `numbers` where it is a `device` and
/// anybody can take it out -- USB, a card reader, Thunderbolt, IEEE 1394, a
/// removable medium -- as the kernel says, its disks shown where `places` says, of the device its
/// numbers name in `devices`; nothing for a file, numbers the kernel has no
/// name for, or a disk fixed in the machine.
#[must_use]
pub fn external(
    places: &Places,
    (device, (major, minor)): (bool, (u32, u32)),
    devices: &Path,
) -> Option<&'static str> {
    let name = device
        .then(|| std::fs::read_link(devices.join(format!("{major}:{minor}"))).ok())
        .flatten()
        .and_then(|real| Some(real.file_name()?.to_string_lossy().into_owned()))?;
    let disk = places.block.join(name);
    atomos_hardware::transport::external(&disk, &disk)
}

/// Each of `targets` laid out by its role, every one held to what it must
/// hold before any is written: the boot set of as many disks as `declared`
/// says ([`boot_given`]); each pool `declared` on exactly as many disks as
/// it declares, the machine waiting for every one (Q-370); each pool's
/// members of one size, its smallest room rounded down to a gibibyte, less
/// one ([`atomos_hardware::roles::member`], roadmap M19.31), at least the
/// least the pool's member is; and each disk large enough for what its role
/// lays on it (Q-070) -- on a disk of the boot set the UKI and `beside` it
/// on its ESP, `system` in slot A.
///
/// # Errors
///
/// A boot set or a pool given another number of disks than the image
/// declares, a pool the image does not declare, a pool whose smallest disk
/// leaves its member less than its least, or a disk too small, said by its
/// path and its roles.
pub fn laid_out<'a>(
    declared: &Declared,
    (uki, beside): (&'a [u8], &'a [atomos_fat::write::File<'a>]),
    system: Option<atomos_image::disk::System<'a>>,
    targets: &[Target],
    hostname: &str,
) -> Result<Vec<atomos_image::disk::Layout<'a>>, Error> {
    boot_given(
        declared,
        targets.iter().filter(|target| target.role.boot()).count(),
    )?;
    let given: Vec<&str> = targets
        .iter()
        .filter_map(|target| target.role.member())
        .map(|member| member.pool.as_str())
        .collect();
    pools_given(declared, &given)?;
    let mut sizes: BTreeMap<&str, u64> = BTreeMap::new();
    for pool in &declared.pools {
        let rooms: Vec<(u64, &Target)> = targets
            .iter()
            .filter(|target| {
                target
                    .role
                    .member()
                    .is_some_and(|member| member.pool == pool.name)
            })
            .map(|target| {
                (
                    atomos_image::disk::room(target.bytes, target.role.boot(), target.sector),
                    target,
                )
            })
            .collect();
        let size =
            atomos_hardware::roles::member(rooms.iter().map(|(room, _)| *room)).unwrap_or_default();
        if size < pool.least
            && let Some((room, smallest)) = rooms.iter().min_by_key(|(room, _)| *room)
        {
            return Err(Error::new(format!(
                "{} ({smallest}) leaves {} for the pool's member, and every member of a pool is its \
                 smallest disk's room rounded down to a gibibyte, less one (roadmap M19.31): \
                 {}, where the pool needs {} -- name a larger disk, and nothing has been \
                 written",
                smallest.path.display(),
                Stored(*room).written(&Notation::ENGLISH),
                Stored(size).written(&Notation::ENGLISH),
                Stored(pool.least).written(&Notation::ENGLISH)
            )));
        }
        sizes.insert(pool.name.as_str(), size);
    }
    targets
        .iter()
        .map(|target| {
            let member = target.role.member().map(|member| {
                crate::layout::member_partition(
                    &member.pool,
                    member.number,
                    sizes.get(member.pool.as_str()).copied().unwrap_or_default(),
                    member.partition,
                )
            });
            crate::layout::installed_disk(
                target.role.boot().then_some((uki, beside, system)),
                member,
                (target.bytes, target.sector),
                (hostname, &target.serial),
            )
            .said_with(|| format!("{} ({target})", target.path.display()))
        })
        .collect()
}

/// The boot set given `given` disks, held to the one `declared`: exactly
/// as many as its level, each carrying the boot region (Q-508). As the
/// settings are read for an installation, the medium's writer's too
/// ([`crate::installation::settings_read`]), and as [`laid_out`] holds the
/// targets.
///
/// # Errors
///
/// Another number of disks than the boot set's.
pub fn boot_given(declared: &Declared, given: usize) -> Result<(), Error> {
    let level = declared.boot;
    if u32::try_from(given).ok() == Some(level.disks()) {
        return Ok(());
    }
    Err(Error::new(format!(
        "the settings name {given} disk(s) in boot, and the image's boot set is {} disk(s), {}: \
         name each disk that carries the boot region by its serial in boot -- a disk of a pool \
         among them, where it is to carry the region before its member",
        level.disks(),
        level.said()
    )))
}

/// The pools given disks, `given` the pool of each disk given that carries
/// a member, held to those `declared`: every pool given one the image
/// declares, and each declared given exactly as many disks as it declares,
/// the machine waiting for every one (Q-370). As the settings are read for
/// an installation, the medium's writer's too
/// ([`crate::installation::settings_read`]), and as [`laid_out`] holds the
/// targets.
///
/// # Errors
///
/// A pool the image does not declare, or one given another number of disks
/// than it declares.
pub fn pools_given(declared: &Declared, given: &[&str]) -> Result<(), Error> {
    if let Some(undeclared) = given.iter().find(|name| declared.pool(name).is_none()) {
        return Err(Error::new(format!(
            "the settings give disks to the pool {undeclared}, and the configuration declares \
             no pool called {undeclared}"
        )));
    }
    for pool in &declared.pools {
        let count = given.iter().filter(|name| **name == pool.name).count();
        if u32::try_from(count).ok() != Some(pool.disks) {
            return Err(Error::new(format!(
                "the settings give the pool {} {}, and its configuration says {}: the machine \
                 creates it on exactly those it is given",
                pool.name,
                DISKS.english_counted(count as u64),
                pool.disks
            )));
        }
    }
    Ok(())
}

/// Every disk read back (§7) through `written`, what each of `targets` was
/// written through, never its name: on a disk of the boot set the UKI its
/// ESP holds, where the firmware looks, the one built; on a disk that
/// carries a member alone, its table holding that member.
///
/// # Errors
///
/// A disk that does not read, whose ESP holds another UKI, or whose table
/// holds other than its member.
pub fn read_back(
    targets: &[Target],
    written: Vec<std::fs::File>,
    uki: &[u8],
    hostname: &str,
    output: &Output,
) -> Result<(), Error> {
    let route = output.route(format!("Install {hostname}"));
    let checking = route.add("Read every disk back");
    route.plan();
    route.run(checking, || {
        for (target, file) in targets.iter().zip(written) {
            let back = || format!("reading {} back", target.path.display());
            // Its length, and read from its start.
            let length =
                std::io::Seek::seek(&mut &file, std::io::SeekFrom::End(0)).said_with(back)?;
            std::io::Seek::rewind(&mut &file).said_with(back)?;
            match &target.role {
                Role::Boot | Role::BootAndMember(_) => {
                    let read = atomos_image::read::from_reader(&file, length, &target.path)
                        .said_with(back)?;
                    if read.uki != uki {
                        return Err(Error::new(format!(
                            "{} does not start what was built: its ESP holds another UKI",
                            target.path.display()
                        )));
                    }
                }
                Role::Member(member) => member_back(&file, target, member).said_with(back)?,
            }
        }
        Ok::<_, Error>(())
    })
}

/// The disk of `target` that carries `member` alone read back through
/// `file`: its table, as every common tool writes one, holding the member's
/// partition and nothing else, by its name and the GUID drawn for it.
///
/// # Errors
///
/// A table that cannot be read, or one that holds anything else.
fn member_back(file: &std::fs::File, target: &Target, member: &Member) -> Result<(), Error> {
    let mut front = vec![0; atomos_boot_disk::gpt::front_bytes(target.sector)];
    std::io::Read::read_exact(&mut &*file, &mut front).said("its partition table")?;
    let table = atomos_boot_disk::gpt::read(&front, target.sector).said("its partition table")?;
    let name = atomos_image::disk::member(&member.pool, member.number);
    match table.held().as_slice() {
        [held] if held.name == name && held.guid == member.partition => Ok(()),
        _ => Err(Error::new(format!(
            "its table holds other than the one partition {name} that was written"
        ))),
    }
}

/// Where an installation lays each disk out before it writes it, and what
/// that is, as a person is told: the cache of the user who installs, or
/// the memory atomos Setup runs in.
#[derive(Debug, Clone, Copy)]
pub struct Staging<'a> {
    /// The directory, which nobody but the writer may write to.
    pub at: &'a Path,
    /// What holds it.
    pub what: &'a str,
}

/// Every disk of `targets` written as `layouts` lays it out, through what
/// it was admitted as, `disks`: a file standing for it, as the file it is;
/// a device as the installer writes one ([`crate::device`]) -- the ranges
/// nothing is written to zeroed by the device, so that nothing of what was
/// on it before is left for a tool to find -- from the image laid out
/// first in `staging`, a directory there is. Each device's image is held
/// to the room there before any disk is written: a disk that does not fit
/// there leaves every disk as it was. Until M8.44 streams what is laid out
/// onto the device itself, the largest disk's image is what the room asks
/// for. What each was written through, open to be read back.
///
/// # Errors
///
/// `staging` that cannot be measured, an image larger than the room left
/// there, or what went wrong writing a disk.
pub fn written(
    (targets, disks): (&[Target], Vec<Disk<Device>>),
    layouts: &[atomos_image::disk::Layout<'_>],
    staging: Staging<'_>,
    output: &Output,
) -> Result<Vec<std::fs::File>, Error> {
    let laid = layouts
        .iter()
        .map(crate::device::Laid::disk)
        .collect::<Result<Vec<_>, Error>>()?;
    if targets.iter().any(|target| target.device) {
        roomy(staging, targets.iter().zip(&laid))?;
    }
    targets
        .iter()
        .zip(disks)
        .zip(&laid)
        .map(|((target, disk), laid)| match disk {
            Disk::Device(device) => device.laid_out((&target.serial, laid), staging.at, output),
            Disk::FileStandIn(mut file) => {
                crate::device::raw_into(&mut file, &target.path, laid)?;
                Ok(file)
            }
        })
        .collect()
}

/// Each device's image of `laid` held to the room `staging` has left, where
/// it is laid out before it is written, one disk after another.
///
/// # Errors
///
/// `staging` that cannot be measured -- not there -- or an image larger
/// than the room left there.
fn roomy<'a>(
    staging: Staging<'_>,
    laid: impl Iterator<Item = (&'a Target, &'a crate::device::Laid<'a>)>,
) -> Result<(), Error> {
    let room = atomos_syscall::fs::statvfs(staging.at)
        .said_with(|| format!("the room left in {}", staging.at.display()))?;
    fits(staging, room.f_bavail.saturating_mul(room.f_frsize), laid)
}

/// Each device's image of `laid` held to `free`, the room `staging` has
/// left.
///
/// # Errors
///
/// An image larger than that.
fn fits<'a>(
    staging: Staging<'_>,
    free: u64,
    laid: impl Iterator<Item = (&'a Target, &'a crate::device::Laid<'a>)>,
) -> Result<(), Error> {
    for (target, laid) in laid.filter(|(target, _)| target.device) {
        let needed = laid.stored();
        if needed > free {
            return Err(Error::new(format!(
                "{} is laid out in {}, {}, before it is written, which takes {} there, and {} is \
                 left: the image does not fit, until the installer writes what it lays out onto \
                 the disk itself (roadmap M8.44) -- nothing has been written",
                target.path.display(),
                staging.at.display(),
                staging.what,
                Stored(needed).written_rounded(Rounding::Up, &Notation::ENGLISH),
                Stored(free).written_rounded(Rounding::Down, &Notation::ENGLISH)
            )));
        }
    }
    Ok(())
}

/// A fresh machine ID, as `machine-id(5)` writes one: 128 random bits, a
/// version 4 UUID's, in lowercase hexadecimal, and a line break -- made by
/// the one machine ID (`atomos_uuid::MachineId`).
///
/// # Errors
///
/// No randomness: the policy's (decision 0074).
pub fn machine_id() -> Result<String, Error> {
    let random =
        atomos_cryptography::random::public_array::<16>().said("drawing the machine's ID")?;
    Ok(format!("{}\n", atomos_uuid::MachineId::new(random)))
}

/// The files the ESP of every boot disk holds beside the UKI (Q-130, Q-370): the
/// machine's ID `id`, the copy of its settings `settings`, and the list of
/// its pools' members `listed`.
#[must_use]
pub fn beside<'a>(
    id: &'a str,
    settings: &'a [u8],
    listed: &'a str,
) -> [atomos_fat::write::File<'a>; 3] {
    [
        atomos_fat::write::File {
            path: atomos_boot_disk::esp::ID_FILE,
            contents: id.as_bytes(),
        },
        atomos_fat::write::File {
            path: SETTINGS_ON_THE_ESP,
            contents: settings,
        },
        atomos_fat::write::File {
            path: atomos_boot_disk::disk::MEMBERS_FILE,
            contents: listed.as_bytes(),
        },
    ]
}

/// Whose hardware an installation is held to (decision 0099), and whose
/// firmware it writes its boot entries into (decision 0102): this
/// machine's only where every disk written is a device fixed in it;
/// another machine's where the front end says so, a disk is a file -- an
/// image written onto a disk later -- or a disk is carried by what anybody
/// takes to another machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// This machine, every disk a device fixed in it.
    This,
    /// Another machine, for the reason said.
    Another(String),
}

/// Whose an installation onto `disks` is -- each a device or a file, with
/// what carries it where that is anything anybody takes out
/// ([`external`]) -- `another` where the front end says it is for another
/// machine (`atomos install --for-another-machine`).
#[must_use]
pub fn destination(
    another: bool,
    disks: impl IntoIterator<Item = (bool, Option<&'static str>)>,
) -> Destination {
    if another {
        return Destination::Another(
            "the command says the disks are for another machine (--for-another-machine)".to_owned(),
        );
    }
    for (device, carried) in disks {
        if !device {
            return Destination::Another(
                "a disk is a file, an image written onto a disk later".to_owned(),
            );
        }
        if let Some(carried) = carried {
            return Destination::Another(format!(
                "{carried}, and a disk anybody can take out is another machine's -- give \
                 --disk a disk fixed in this machine to have this one held to the image"
            ));
        }
    }
    Destination::This
}

/// Why no boot entry stands ([`entries_first`]): the disks are not this
/// machine's, its firmware is not there to write into, or the writing
/// failed -- said as a person reads it, beside a summary whose
/// installation stands, as the firmware starts each disk by its fallback
/// path all the same.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unwritten(pub String);

/// A boot entry [`entries_first`] wrote: its number, and how it names its
/// disk -- by its path, as the firmware's own entry of that number does, or
/// by its partition alone, and why ([`device_path::confirmed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The entry's number, `Boot####`.
    pub number: u16,
    /// The number of the firmware's own entry whose path it names its disk
    /// by, or why it names the partition alone.
    pub named: std::result::Result<u16, device_path::Unnamed>,
}

/// The boot entries an installation onto disks of atomos's own writes into
/// this machine's firmware (decision 0102): for each disk of `layouts` of
/// the boot set -- the only ones with an ESP -- one that names the systemd-boot at its ESP's
/// fallback path and hands it no
/// load options -- where the firmware's own entry for a disk may hand what
/// it starts data of its own -- first in the boot order, in the order the
/// disks are given; only where every disk is a device fixed in this machine
/// (`whose`) and the firmware's variables are at `firmware`. Each names its
/// disk by the path the firmware names it by, as the kernel numbers the
/// disk of each of `targets` under `devices`, where the firmware's own
/// entry for the disk confirms it ([`device_path::confirmed`]), or else its
/// partition alone, and why. Nothing is deleted, an entry that names the
/// same file on the same ESP already is taken again, and the boot order is
/// written once ([`boot_entry::BootEntries::all_first`]).
///
/// # Errors
///
/// Why none was written, and the firmware starts each disk by its fallback
/// path.
pub fn entries_first(
    firmware: &Firmware,
    whose: &Destination,
    (layouts, targets): (&[atomos_image::disk::Layout<'_>], &[Target]),
    devices: &Path,
) -> std::result::Result<Vec<Written>, Unwritten> {
    use atomos_image::load_option::{FALLBACK, HardDrive, LoadOption};
    let variables = match (whose, firmware) {
        (Destination::Another(why), _) => return Err(Unwritten(why.clone())),
        (Destination::This, Firmware::Variables(variables)) => variables,
        (Destination::This, Firmware::Unmounted(at)) => {
            return Err(Unwritten(format!(
                "this machine's firmware variables are not mounted at {}",
                at.display()
            )));
        }
        (Destination::This, Firmware::Absent) => {
            return Err(Unwritten("this machine was not started by UEFI".to_owned()));
        }
        (Destination::This, Firmware::Unread(why)) => return Err(Unwritten(Firmware::unread(why))),
    };
    let efivars = boot_entry::BootEntries::of(variables);
    let mut options = Vec::new();
    let mut named = Vec::new();
    // Only the boot set's disks start: a disk that carries a member alone has
    // no ESP.
    for (layout, target) in layouts.iter().zip(targets) {
        let Some(boot) = &layout.boot else {
            continue;
        };
        let (first, sectors) = atomos_image::disk::Region::at(layout.sector).esp;
        let (disk, how) = device_path::confirmed(&efivars, devices, target.numbers);
        options.push((
            LoadOption::atomos(
                &disk,
                HardDrive::of_a_gpt(1, boot.esp, first, sectors),
                FALLBACK,
            ),
            boot.esp,
        ));
        named.push(how);
    }
    // The boot order written once, the first disk first.
    match efivars.all_first(&options, FALLBACK) {
        Ok(numbers) => Ok(numbers
            .into_iter()
            .zip(named)
            .map(|(number, named)| Written { number, named })
            .collect()),
        Err(error) => Err(Unwritten(not_written(&error, &efivars.undo()))),
    }
}

/// Why no boot entry stands: `error` stopped the writing, and `failed` is
/// what of it could not be taken back ([`boot_entry::BootEntries::undo`]).
fn not_written(error: &boot_entry::Error, failed: &[String]) -> String {
    let undone = if failed.is_empty() {
        "every one written was taken back".to_owned()
    } else {
        format!(
            "and taking back what was written failed too ({})",
            failed.join("; ")
        )
    };
    format!(
        "writing them failed ({}), {undone}",
        atomos_error::said(error)
    )
}

/// What an installation says when it is done: the machine, its ID, each
/// disk, and the boot entries `entries` written, or why none was
/// ([`entries_first`]).
#[must_use]
pub fn installed(
    hostname: &str,
    id: &str,
    targets: &[Target],
    entries: &std::result::Result<Vec<Written>, Unwritten>,
) -> Summary {
    let mut summary = Summary::new("Installed");
    summary.row(["Machine", hostname]);
    summary.row(["Machine ID", id.trim()]);
    for target in targets {
        let serial = match target.identification {
            Identification::BySerial => target.serial.clone(),
            Identification::Unidentified { .. } => format!(
                "{}, named by --disk: no serial identifies it",
                target.serial
            ),
        };
        let roles = match &target.role {
            Role::Boot => "Boot disk".to_owned(),
            Role::BootAndMember(member) => format!("Boot disk, pool {}", member.pool),
            Role::Member(member) => format!("Pool {}", member.pool),
        };
        summary.row([
            &roles,
            &format!(
                "{} ({serial}), {}",
                target.path.display(),
                Stored(target.bytes).written_rounded(Rounding::Down, &Notation::ENGLISH)
            ),
        ]);
    }
    let started = match entries {
        Ok(written) => {
            let named = written
                .iter()
                .map(|entry| {
                    format!(
                        "; {}: {}",
                        atomos_uefi_identifiers::Name::boot_entry(entry.number),
                        device_path::said(&entry.named)
                    )
                })
                .collect::<Vec<_>>()
                .concat();
            format!(
                "{}: systemd-boot at each disk's EFI/BOOT/BOOTX64.EFI, first in this machine's \
                 boot order and handed no load options{named}",
                written
                    .iter()
                    .map(
                        |entry| atomos_uefi_identifiers::Name::boot_entry(entry.number).to_string()
                    )
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        Err(why) => format!(
            "none written -- {why}: the firmware starts each disk by its fallback path, \
             EFI/BOOT/BOOTX64.EFI"
        ),
    };
    summary.row(["Boot entries".to_owned(), started]);
    summary
}

/// A count of disks.
const DISKS: Message = Message::counted("%s disk", "%s disks");

#[cfg(test)]
mod tests;
