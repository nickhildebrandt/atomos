// SPDX-License-Identifier: Apache-2.0

//! `atomos install --beside <disk>`: a machine installed onto a disk that
//! holds another system (decision 0061, roadmap M8.15).
//!
//! What may happen there is closed: the disk's ESP of a gibibyte or more is
//! shared, atomos writing only its own files -- systemd-boot under
//! `EFI/atomos/`, the version's UKI under `EFI/Linux/`, which systemd-boot
//! starts (decision 0061), the settings and the machine's ID -- and the
//! fallback path where atomos owns it already, what was there before kept as
//! `EFI/atomos/previous.efi`; the four partitions of the two slots go into
//! the first free stretch that holds them, slot A holding the system under
//! the UUIDs its root hash names and slot B `_empty`; and the table gains
//! those four entries, every entry it held kept byte for byte. No other
//! partition is moved, shrunk or written, and a disk without the room is
//! refused, naming what the slots need and what it has.
//!
//! What it will write is said in full before anything is, and confirmed by
//! the machine's name as every installation is; every byte written is read
//! back, and the other partitions' entries with it.

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use atomos_image::disk::{self, Beside, Owner, Present};
use atomos_image::esp::Shared;
use atomos_image::gpt::{self, Found, Held, Kind};
use atomos_output::{Output, Summary};

use crate::{Where, reading};

/// A sector, as every table this edits counts them.
const SECTOR: u64 = 512;

/// The table at the front of a disk: the protective MBR, the header, the
/// entries.
const FRONT: usize = 34 * 512;

/// The backup at its end: the entries and the header.
const BACK: u64 = 33;

/// Where atomos's own files go on a shared ESP: eight and three, as the
/// firmware and `atomos-init` find them in whichever case -- systemd-boot,
/// which starts the version's UKI under `EFI/Linux/`
/// ([`disk::boot_image`]), and what the fallback path held before.
const LOADER_ON_THE_ESP: &str = "EFI/ATOMOS/ATOMOS.EFI";
const PREVIOUS_ON_THE_ESP: &str = "EFI/ATOMOS/PREVIOUS.EFI";
const FALLBACK: &str = "EFI/BOOT/BOOTX64.EFI";

/// Where `atomos-init` and the kernel find a block device by its numbers.
const DEVICES: &str = "/sys/dev/block";

/// Where a disk's partitions are, by the disk's name.
const BLOCK: &str = "/sys/class/block";

/// What is known before the build, which takes minutes: the machine, the
/// disk, and where everything goes on it -- each refusal said before then.
#[derive(Debug)]
pub(super) struct Prepared {
    machine: String,
    at: std::path::PathBuf,
    device: bool,
    file: File,
    plan: Plan,
    settings: Vec<u8>,
}

/// Everything about installing the machine `place` describes beside the
/// systems on `at` that can be known before it is built.
///
/// # Errors
///
/// A place that is no machine, a configuration with a pool, a disk that is
/// none, a partition or of sectors not 512 bytes, a table atomos does not
/// edit, no ESP to share or no room, a mounted ESP, or nobody there to
/// confirm.
pub(super) fn prepared(
    place: &reading::Place,
    asked: &Where<'_>,
    at: &Path,
    yes: bool,
) -> Result<Prepared> {
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!(
            "{} is no machine of a project: an installation is of a project's machine",
            place.file().display()
        );
    };
    let settings_at = asked
        .settings
        .context("an installation is of one machine: --settings names its file")?;
    let (_, machine) = crate::machine::installed(settings_at, name)?;
    let (config, _) = reading::assembled(project, name)?;
    poolless(&config, at)?;
    let (bytes, device) = super::size_of(at)?;
    whole_disk(at, Path::new(DEVICES))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(at)
        .with_context(|| format!("cannot open {} to write it", at.display()))?;
    let plan = Plan::of(&file, bytes).with_context(|| format!("{}", at.display()))?;
    unmounted(
        at,
        plan.esp.0,
        Path::new(BLOCK),
        &atomos_mounts::table().unwrap_or_default(),
    )?;
    told(device, yes, &machine, at)?;
    let settings =
        std::fs::read(settings_at).with_context(|| format!("reading {}", settings_at.display()))?;
    Ok(Prepared {
        machine,
        at: at.to_path_buf(),
        device,
        file,
        plan,
        settings,
    })
}

/// A run that would stop to ask, with nobody there to answer, refused
/// before the build (§6b): a device is written over only when confirmed.
fn told(device: bool, yes: bool, machine: &str, at: &Path) -> Result<()> {
    if device && !yes && !atomos_tui::attended() {
        return Err(atomos_tui::Error::Unattended(format!(
            "installing {machine} beside the systems on {}",
            at.display()
        ))
        .into());
    }
    Ok(())
}

/// The machine `prepared` installed from the UKI at `built` and the system
/// its build wrote beside it: what will be written said, confirmed, written
/// and read back.
///
/// # Errors
///
/// A UKI with no slot, an ESP atomos cannot write, not confirmed, or what
/// went wrong writing or reading back.
pub(super) fn finished(prepared: Prepared, built: &Path, yes: bool, output: &Output) -> Result<()> {
    let Prepared {
        machine,
        at,
        device,
        file,
        plan,
        settings,
    } = prepared;
    let (uki, slot) = crate::slot::read(built)?;
    let slot = slot.with_context(|| {
        format!(
            "{} carries its system in itself and names no slot, as a machine booted over the \
             network does: it is installed on no disk",
            built.display()
        )
    })?;
    let ours = Ours::found(&file, &plan)?;
    output.summary(&plan.said(&at, &ours, slot.in_its_slot().version));
    if device && !yes {
        super::typed(
            &format!(
                "The partitions above will be made on {} and atomos's files written on its ESP, \
                 to install {machine} beside what is there.",
                at.display()
            ),
            &machine,
            output,
        )?;
    }
    let system = slot.in_its_slot();
    let route = output.route(format!("Install {machine} beside"));
    let writing = route.add(format!("Write the slots and the ESP of {}", at.display()));
    let checking = route.add("Read the disk back");
    route.plan();
    route.run(writing, || {
        put(&file, &plan, system, (&uki, &settings), &ours)
    })?;
    route.run(checking, || read_back(&file, &plan, system, &uki))?;
    output.summary(&installed(&machine, &ours, &at));
    Ok(())
}

/// A configuration with a pool is installed on disks of its own: the pool's
/// members are whole partitions the machine creates it on (Q-370), and a
/// disk shared with another system has none to give.
fn poolless(config: &atomos_config::schema::Config, at: &Path) -> Result<()> {
    if let Some(pool) = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .next()
    {
        anyhow::bail!(
            "the configuration declares the pool {}, whose members are disks of its own, and {} \
             holds another system: install the machine onto its pools' disks with --disk, or \
             beside the other system without a pool",
            pool.name.value,
            at.display()
        );
    }
    Ok(())
}

/// A disk that is a whole one of 512-byte sectors, as the table it holds is
/// read and written in them: for a device, what the kernel says of it under
/// `devices`; a file has neither.
fn whole_disk(at: &Path, devices: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let rdev = std::fs::metadata(at)
        .with_context(|| format!("cannot look at {}", at.display()))?
        .rdev();
    let sys = devices.join(format!(
        "{}:{}",
        rustix::fs::major(rdev),
        rustix::fs::minor(rdev)
    ));
    if sys.join("partition").exists() {
        anyhow::bail!(
            "{} is a partition, and an installation beside another system is onto the whole \
             disk that holds it: name the disk",
            at.display()
        );
    }
    let block = std::fs::read_to_string(sys.join("queue/logical_block_size"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(SECTOR);
    crate::write_image::sectors_fit(at, block)
}

/// Refused where the ESP, which starts at sector `first` of the disk at
/// `at`, is mounted, as `block` names the disk's partitions and `mounts`
/// says what is mounted: what is written beneath a mounted filesystem is
/// what its driver writes over again.
fn unmounted(at: &Path, first: u64, block: &Path, mounts: &[atomos_mounts::Mount]) -> Result<()> {
    let name = at
        .canonicalize()
        .ok()
        .and_then(|real| Some(real.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let numbers: Vec<String> = std::fs::read_dir(block.join(name)).map_or_default(|entries| {
        entries
            .flatten()
            .filter(|entry| {
                std::fs::read_to_string(entry.path().join("start"))
                    .is_ok_and(|start| start.trim() == first.to_string())
            })
            .filter_map(|entry| std::fs::read_to_string(entry.path().join("dev")).ok())
            .map(|dev| dev.trim().to_owned())
            .collect()
    });
    let mounted = crate::write_image::mounted(&numbers, mounts);
    if !mounted.is_empty() {
        anyhow::bail!(
            "the ESP of {} is mounted at {}, and nothing has been written: unmount it first, as \
             what is written beneath a mounted filesystem its driver writes over again",
            at.display(),
            mounted.join(", ")
        );
    }
    Ok(())
}

/// Where everything goes, from the table found on the disk.
#[derive(Debug)]
struct Plan {
    found: Found,
    held: Vec<Held>,
    beside: Beside,
    /// The shared ESP's first sector and size.
    esp: (u64, u64),
    /// The disk, in sectors.
    sectors: u64,
}

impl Plan {
    /// The plan for the disk `file` of `bytes`: its table read and held to
    /// its backup, the ESP to share, the free stretch the slots go into.
    fn of(file: &File, bytes: u64) -> Result<Self> {
        let sectors = bytes / SECTOR;
        let mut front = vec![0u8; FRONT];
        file.read_exact_at(&mut front, 0)
            .context("reading its partition table")?;
        let found = gpt::read(&front)?;
        let mut back = vec![0u8; usize::try_from(BACK * SECTOR).unwrap_or(usize::MAX)];
        file.read_exact_at(&mut back, (sectors.saturating_sub(BACK)) * SECTOR)
            .context("reading the backup of its partition table")?;
        if found.backup() + 1 != sectors || !found.backed_by(&back) {
            anyhow::bail!(
                "its partition table's backup is not at its end or does not agree with it -- a \
                 disk copied onto a larger one, or a table half written -- and atomos edits only \
                 a table whose two copies agree: let a partitioning tool repair it first"
            );
        }
        let held = found.held();
        let esp = Kind::EfiSystem.guid();
        let present: Vec<Present> = held
            .iter()
            .map(|partition| Present {
                first: partition.first,
                sectors: partition.sectors,
                owner: if partition.kind == esp {
                    Owner::Esp
                } else {
                    Owner::Foreign
                },
            })
            .collect();
        let beside = disk::beside(&present, sectors)?;
        let shared = &held[beside.esp];
        Ok(Self {
            esp: (shared.first, shared.sectors),
            found,
            held,
            beside,
            sectors,
        })
    }

    /// The partitions the slots are, the system's in slot A.
    fn partitions(&self, system: disk::System<'_>) -> Vec<gpt::Partition> {
        disk::slot_partitions(
            self.found.guid(),
            Some((system.held, system.version)),
            self.beside.slots,
        )
    }

    /// What will be written, said before anything is.
    fn said(&self, at: &Path, ours: &Ours, version: &str) -> Summary {
        let mut summary = Summary::new(format!("To be written on {}", at.display()));
        let (first, last) = (
            self.beside.slots[0].0,
            self.beside.slots[3].0 + self.beside.slots[3].1,
        );
        summary.row([
            "Slots".to_owned(),
            format!(
                "system A, verity A, system B, verity B: {} in free space, from {} MiB to {} MiB",
                atomos_output::size((last - first) * SECTOR),
                mebibyte(first),
                mebibyte(last)
            ),
        ]);
        let image = disk::boot_image(version);
        let mut written = vec![
            "EFI/atomos/atomos.efi (systemd-boot)",
            &image,
            "settings.yml",
        ];
        if ours.id.is_none() {
            written.push("machine.id");
        }
        if ours.fallback.is_some() {
            written.push(
                "EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as \
                 EFI/atomos/previous.efi",
            );
        }
        summary.row([
            "ESP".to_owned(),
            format!(
                "shared, at {} MiB: {}",
                mebibyte(self.esp.0),
                written.join(", ")
            ),
        ]);
        let esp = Kind::EfiSystem.guid();
        for other in self.held.iter().filter(|held| held.kind != esp) {
            summary.row([
                "Untouched".to_owned(),
                format!(
                    "{}, {} at {} MiB",
                    if other.name.is_empty() {
                        "a partition with no name"
                    } else {
                        &other.name
                    },
                    atomos_output::size(other.sectors * SECTOR),
                    mebibyte(other.first)
                ),
            ]);
        }
        summary
    }
}

/// What atomos finds of its own on the shared ESP: the machine's ID, which
/// is kept, and what the fallback path holds where it is atomos's -- a UKI
/// of an atomos before systemd-boot started it, or the systemd-boot an
/// earlier installation put there and under `EFI/atomos/`.
#[derive(Debug)]
struct Ours {
    id: Option<Vec<u8>>,
    fallback: Option<Vec<u8>>,
}

impl Ours {
    /// Looked for on the ESP of `plan` on `file`.
    fn found(file: &File, plan: &Plan) -> Result<Self> {
        let esp = Shared::open(file, plan.esp.0 * SECTOR, plan.esp.1 * SECTOR)?;
        let id = esp.file(super::ID_ON_THE_ESP)?;
        // A UKI of atomos's carries what its configuration claims, in a
        // section no other boot image has; the boot loader is the one under
        // atomos's own directory.
        let loader = esp.file(LOADER_ON_THE_ESP)?;
        let fallback = esp.file(FALLBACK)?.filter(|found| {
            atomos_image::uki::carried(found, atomos_image::uki::Section::Claims).is_ok()
                || loader.as_ref() == Some(found)
        });
        Ok(Self { id, fallback })
    }
}

/// Everything written: slot A's two partitions, the table with the four
/// entries added, and atomos's files on the ESP -- the version's UKI before
/// the boot loader that starts it, and the fallback path last, so that the
/// firmware starts nothing before the rest is there.
fn put(
    file: &File,
    plan: &Plan,
    system: disk::System<'_>,
    (uki, settings): (&[u8], &[u8]),
    ours: &Ours,
) -> Result<()> {
    let at = |slot: usize| plan.beside.slots[slot].0 * SECTOR;
    file.write_all_at(system.image, at(0))
        .context("writing slot A's system")?;
    file.write_all_at(system.verity, at(1))
        .context("writing slot A's verity partition")?;
    let table = plan.found.with(&plan.partitions(system))?;
    file.write_all_at(&table.front, 0)
        .context("writing the partition table")?;
    file.write_all_at(&table.back, (plan.sectors - BACK) * SECTOR)
        .context("writing the partition table's backup")?;
    let mut esp = Shared::open(file, plan.esp.0 * SECTOR, plan.esp.1 * SECTOR)?;
    esp.put(&disk::boot_image(system.version), uki)?;
    esp.put(super::SETTINGS_ON_THE_ESP, settings)?;
    if ours.id.is_none() {
        esp.put(super::ID_ON_THE_ESP, super::fresh_machine_id()?.as_bytes())?;
    }
    esp.put(LOADER_ON_THE_ESP, system.loader)?;
    if let Some(previous) = &ours.fallback {
        esp.put(PREVIOUS_ON_THE_ESP, previous)?;
        esp.put(FALLBACK, system.loader)?;
    }
    file.sync_all().context("making sure it reached the disk")
}

/// The disk read back: every entry the table held before as it was, the
/// four added, slot A's bytes, and the UKI and the boot loader on the ESP.
fn read_back(file: &File, plan: &Plan, system: disk::System<'_>, uki: &[u8]) -> Result<()> {
    let mut front = vec![0u8; FRONT];
    file.read_exact_at(&mut front, 0)?;
    let now = gpt::read(&front)?.held();
    let added = plan.partitions(system);
    if now[..plan.held.len()] != plan.held[..] || now.len() != plan.held.len() + added.len() {
        anyhow::bail!("the partition table read back is not the one written");
    }
    for (bytes, slot) in [(system.image, 0), (system.verity, 1)] {
        let mut read = vec![0u8; bytes.len()];
        file.read_exact_at(&mut read, plan.beside.slots[slot].0 * SECTOR)?;
        if read != bytes {
            anyhow::bail!("slot A read back is not what was written");
        }
    }
    let esp = Shared::open(file, plan.esp.0 * SECTOR, plan.esp.1 * SECTOR)?;
    if esp.file(&disk::boot_image(system.version))?.as_deref() != Some(uki) {
        anyhow::bail!("the UKI read back from the ESP is not the one built");
    }
    if esp.file(LOADER_ON_THE_ESP)?.as_deref() != Some(system.loader) {
        anyhow::bail!("the boot loader read back from the ESP is not the one built");
    }
    Ok(())
}

/// What an installation beside another system says when it is done.
fn installed(machine: &str, ours: &Ours, at: &Path) -> Summary {
    let mut summary = Summary::new("Installed");
    summary.row(["Machine", machine]);
    summary.row(["Disk", &at.display().to_string()]);
    summary.row([
        "Machine ID",
        if ours.id.is_some() {
            "kept, as the ESP held it"
        } else {
            "made anew"
        },
    ]);
    summary.row([
        "Starts from",
        if ours.fallback.is_some() {
            "EFI/BOOT/BOOTX64.EFI, the fallback path atomos owns: systemd-boot; what was \
             there before is EFI/atomos/previous.efi"
        } else {
            "EFI/atomos/atomos.efi, systemd-boot, which a boot entry has to name: the \
             fallback path is another system's and stays as it was"
        },
    ]);
    summary
}

/// The mebibyte sector `sector` is in, as a size is said.
fn mebibyte(sector: u64) -> u64 {
    (sector * SECTOR) >> 20
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;
    use std::path::{Path, PathBuf};

    use atomos_image::esp::Shared;
    use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
    use atomos_image::uki::{Section, open};
    use atomos_output::Output;

    use super::{Plan, finished, installed, prepared, read_back, told, unmounted, whole_disk};
    use crate::slot::tests::{a_uki_of, stub};
    use crate::{Where, reading};

    /// The ESP's first sector and size: a gibibyte, a mebibyte in.
    const ESP: (u64, u64) = (2048, 2_097_152);

    /// The other system's partition: a mebibyte after the ESP.
    const THEIRS: (u64, u64) = (2_099_200, 2048);

    /// The disk: room after the other system's partition for the slots, and
    /// a little more.
    const SECTORS: u64 = 2_101_248 + 34_603_008 + 4096;

    /// A project of the machine `laptop`, its configuration `configured`,
    /// its settings naming it, in `at`.
    fn laptop(at: &Path, configured: &str) -> (reading::Place, PathBuf) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: laptop\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(at.join("laptop.atomos.yaml"), configured).expect("a machine");
        let settings = at.join("laptop.settings.yaml");
        std::fs::write(&settings, "hostname: laptop\n").expect("settings");
        let [place] = reading::places(Some(&at.join("laptop.atomos.yaml")))
            .expect("a machine")
            .try_into()
            .expect("one");
        (place, settings)
    }

    /// The other system's partition's bytes.
    fn theirs() -> Vec<u8> {
        (0..THEIRS.1 * 512)
            .map(|byte| u8::try_from(byte % 251).expect("small"))
            .collect()
    }

    /// A disk at `at` that holds another system: an ESP of a gibibyte with
    /// `files` on it, a partition of the other system's named `name`, and
    /// free space after it.
    fn a_disk_beside_another_system(at: &Path, files: &[atomos_image::fat::File<'_>], name: &str) {
        let file = File::create(at).expect("made");
        file.set_len(SECTORS * 512).expect("sized");
        let table = gpt::write(&Table {
            guid: Guid::from_bytes([9; 16]),
            sectors: SECTORS,
            partitions: vec![
                Partition {
                    kind: Kind::EfiSystem,
                    guid: Guid::from_bytes([1; 16]),
                    first: ESP.0,
                    sectors: ESP.1,
                    name: "EFI system partition".to_owned(),
                },
                Partition {
                    kind: Kind::PoolMember,
                    guid: Guid::from_bytes([2; 16]),
                    first: THEIRS.0,
                    sectors: THEIRS.1,
                    name: name.to_owned(),
                },
            ],
        })
        .expect("a table");
        file.write_all_at(&table.front, 0).expect("written");
        file.write_all_at(&table.back, (SECTORS - 33) * 512)
            .expect("written");
        let volume = atomos_image::fat::write(files, u32::try_from(ESP.1).expect("small"))
            .expect("a volume");
        for piece in &volume.pieces {
            file.write_all_at(&piece.bytes, ESP.0 * 512 + piece.at)
                .expect("written");
        }
        file.write_all_at(&theirs(), THEIRS.0 * 512)
            .expect("written");
    }

    /// A build's UKI at `directory/laptop.efi`, and its system beside it,
    /// with its boot loader and the record naming its version: the UKI's
    /// bytes, the system image's and its verity partition's.
    fn built(directory: &Path) -> (PathBuf, Vec<u8>, Vec<u8>, atomos_image::verity::Written) {
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let written = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
        let uki = a_uki_of(Section::Cmdline, &written.verity.cmdline());
        let path = directory.join("laptop.efi");
        std::fs::write(&path, &uki).expect("written");
        std::fs::write(directory.join("laptop.root.raw"), &image).expect("written");
        std::fs::write(directory.join("laptop.root-verity.raw"), &written.partition)
            .expect("written");
        crate::slot::tests::booted_beside(directory, "laptop");
        (path, uki, image, written)
    }

    /// What `atomos install --beside` is asked, with `settings`.
    fn asked(settings: &PathBuf) -> Where<'_> {
        Where {
            settings: Some(settings),
            ..Where::default()
        }
    }

    /// The ESP of the disk `file` after an installation beside another
    /// system: atomos's files under its own directories, the UKI `uki`
    /// under its version, and the other system's fallback, `windows`, as it
    /// was.
    fn atomos_s_files_and_no_others(file: &File, uki: Vec<u8>, windows: Vec<u8>) {
        let esp = Shared::open(file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
        let read = |path: &str| esp.file(path).expect("read");
        assert_eq!(
            read("EFI/ATOMOS/ATOMOS.EFI"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(read("EFI/Linux/atomos_20261209T0130Z.efi"), Some(uki));
        assert_eq!(
            read("EFI/ATOMOS/SETTINGS.YML"),
            Some(b"hostname: laptop\n".to_vec())
        );
        assert_eq!(read("EFI/ATOMOS/MACHINE.ID").expect("made").len(), 33);
        assert_eq!(
            read("EFI/BOOT/BOOTX64.EFI"),
            Some(windows),
            "not atomos's to write"
        );
        assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), None);
    }

    #[test]
    fn beside_another_system_the_slots_go_into_free_space_and_nothing_of_its_is_touched() {
        // Decision 0061, M8.15: the ESP shared, atomos's files on it alone,
        // the slots in free space, the other system's partition and entry
        // byte for byte as they were.
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(directory.path(), "users:\n  - name: nick\n");
        let disk = directory.path().join("disk.raw");
        let windows = b"the other system's boot manager".to_vec();
        a_disk_beside_another_system(
            &disk,
            &[atomos_image::fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &windows,
            }],
            "Basic data partition",
        );
        let mut before = vec![0u8; 34 * 512];
        File::open(&disk)
            .expect("opened")
            .read_exact_at(&mut before, 0)
            .expect("read");
        let (uki_at, uki, image, written) = built(directory.path());
        let ready = prepared(&place, &asked(&settings), &disk, true).expect("prepared");
        let plan_said = ready.plan.said(
            &disk,
            &super::Ours {
                id: None,
                fallback: None,
            },
            "20261209T0130Z",
        );
        finished(ready, &uki_at, true, &Output::new(false)).expect("installed");

        let file = File::open(&disk).expect("opened");
        let mut theirs_now = vec![0u8; theirs().len()];
        file.read_exact_at(&mut theirs_now, THEIRS.0 * 512)
            .expect("read");
        assert_eq!(
            theirs_now,
            theirs(),
            "the other system's partition as it was"
        );
        let mut front = vec![0u8; 34 * 512];
        file.read_exact_at(&mut front, 0).expect("read");
        assert_eq!(front[..512], before[..512], "the protective MBR as it was");
        assert_eq!(
            front[1024..1280],
            before[1024..1280],
            "both entries as they were"
        );
        let held = gpt::read(&front).expect("a table").held();
        let names: Vec<&str> = held.iter().map(|held| held.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "EFI system partition",
                "Basic data partition",
                "atomos_20261209T0130Z",
                "atomos_20261209T0130Z_verity",
                "_empty",
                "_empty"
            ]
        );
        let (data, hash) = written.verity.partition_uuids();
        assert_eq!(
            held[2].guid,
            Guid::from_uuid(data),
            "named by its root hash"
        );
        assert_eq!(held[3].guid, Guid::from_uuid(hash));
        assert_eq!(held[2].first, 2_101_248, "on the first free mebibyte");
        let mut slot = vec![0u8; image.len()];
        file.read_exact_at(&mut slot, held[2].first * 512)
            .expect("read");
        assert_eq!(slot, image);
        atomos_s_files_and_no_others(&file, uki, windows);
        let mut said = atomos_output::Summary::new(format!("To be written on {}", disk.display()));
        said.row([
            "Slots",
            "system A, verity A, system B, verity B: 16.5 GiB in free space, from 1026 MiB to \
             17922 MiB",
        ])
        .row([
            "ESP",
            "shared, at 1 MiB: EFI/atomos/atomos.efi (systemd-boot), \
             EFI/Linux/atomos_20261209T0130Z.efi, settings.yml, machine.id",
        ])
        .row(["Untouched", "Basic data partition, 1.0 MiB at 1025 MiB"]);
        assert_eq!(plan_said, said);

        // Read back against what was not written, it says so.
        let plan = Plan::of(&file, SECTORS * 512).err();
        assert!(
            plan.is_some_and(|error| error.to_string().contains("slots need")),
            "no room left for another pair"
        );
    }

    #[test]
    fn atomos_s_own_uki_at_the_fallback_path_is_kept_as_previous_and_its_machine_id_stays() {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(directory.path(), "users:\n  - name: nick\n");
        let disk = directory.path().join("disk.raw");
        let earlier = a_uki_of(Section::Claims, "[]");
        a_disk_beside_another_system(
            &disk,
            &[
                atomos_image::fat::File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: &earlier,
                },
                atomos_image::fat::File {
                    path: "EFI/ATOMOS/MACHINE.ID",
                    contents: b"0123456789abcdef0123456789abcdef\n",
                },
            ],
            "",
        );
        let (uki_at, uki, _, _) = built(directory.path());
        let ready = prepared(&place, &asked(&settings), &disk, true).expect("prepared");
        let ours = super::Ours::found(&ready.file, &ready.plan).expect("found");
        let said = ready.plan.said(&disk, &ours, "20261209T0130Z");
        assert!(
            format!("{said:?}").contains("a partition with no name, 1.0 MiB at 1025 MiB"),
            "{said:?}"
        );
        assert!(
            format!("{said:?}")
                .contains("EFI/BOOT/BOOTX64.EFI (systemd-boot), the one before kept as"),
            "{said:?}"
        );
        let mut expected = atomos_output::Summary::new("Installed");
        expected
            .row(["Machine", "laptop"])
            .row(["Disk", &disk.display().to_string()])
            .row(["Machine ID", "kept, as the ESP held it"])
            .row([
                "Starts from",
                "EFI/BOOT/BOOTX64.EFI, the fallback path atomos owns: systemd-boot; what was \
                 there before is EFI/atomos/previous.efi",
            ]);
        assert_eq!(installed("laptop", &ours, &disk), expected);
        finished(ready, &uki_at, true, &Output::new(false)).expect("installed");
        let file = File::open(&disk).expect("opened");
        let esp = Shared::open(&file, ESP.0 * 512, ESP.1 * 512).expect("FAT32");
        let read = |path: &str| esp.file(path).expect("read");
        assert_eq!(
            read("EFI/BOOT/BOOTX64.EFI"),
            Some(b"MZ, systemd-boot".to_vec())
        );
        assert_eq!(read("EFI/Linux/atomos_20261209T0130Z.efi"), Some(uki));
        assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(earlier));
        assert_eq!(
            read("EFI/ATOMOS/MACHINE.ID"),
            Some(b"0123456789abcdef0123456789abcdef\n".to_vec())
        );
    }

    #[test]
    fn a_fallback_path_holding_the_boot_loader_atomos_put_beside_it_is_atomos_s() {
        // An earlier installation's systemd-boot, at the fallback path and
        // under atomos's own directory; and another system's, which is not.
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        for (under_atomos, ours) in [(&b"MZ, systemd-boot"[..], true), (b"MZ, other", false)] {
            a_disk_beside_another_system(
                &disk,
                &[
                    atomos_image::fat::File {
                        path: "EFI/BOOT/BOOTX64.EFI",
                        contents: b"MZ, systemd-boot",
                    },
                    atomos_image::fat::File {
                        path: "EFI/ATOMOS/ATOMOS.EFI",
                        contents: under_atomos,
                    },
                ],
                "",
            );
            let file = File::open(&disk).expect("opened");
            let plan = Plan::of(&file, SECTORS * 512).expect("a plan");
            let found = super::Ours::found(&file, &plan).expect("found");
            assert_eq!(found.fallback.is_some(), ours, "{under_atomos:?}");
            std::fs::remove_file(&disk).expect("removed");
        }
    }

    #[test]
    fn what_was_written_is_read_back_and_anything_else_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let (_, uki, image, written) = built(directory.path());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk)
            .expect("opened");
        let plan = Plan::of(&file, SECTORS * 512).expect("a plan");
        let system = atomos_image::disk::System {
            image: &image,
            verity: &written.partition,
            held: written.verity,
            version: "20261209T0130Z",
            loader: b"MZ, systemd-boot",
        };
        let table = read_back(&file, &plan, system, &uki).expect_err("nothing added yet");
        assert!(
            table.to_string().contains("partition table read back"),
            "{table}"
        );
        let ours = super::Ours::found(&file, &plan).expect("found");
        super::put(&file, &plan, system, (&uki, b""), &ours).expect("put");
        read_back(&file, &plan, system, &uki).expect("read back");
        let other = read_back(&file, &plan, system, b"another").expect_err("another UKI");
        assert!(other.to_string().contains("UKI read back"), "{other}");
        let loader = atomos_image::disk::System {
            loader: b"another",
            ..system
        };
        let other = read_back(&file, &plan, loader, &uki).expect_err("another loader");
        assert!(
            other.to_string().contains("boot loader read back"),
            "{other}"
        );
        let mut changed = image.clone();
        changed[0] ^= 1;
        let slot = atomos_image::disk::System {
            image: &changed,
            ..system
        };
        let spoiled = read_back(&file, &plan, slot, &uki).expect_err("another system");
        assert!(
            spoiled.to_string().contains("slot A read back"),
            "{spoiled}"
        );
    }

    #[test]
    fn a_pool_a_disk_without_a_table_or_room_and_a_table_without_its_backup_are_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let (place, settings) = laptop(
            directory.path(),
            "storage:\n  pools:\n    - name: data\n      disks: 1\n      mirrored: false\n      \
             subvolumes:\n        - name: srv\n          path: /srv\n",
        );
        let disk = directory.path().join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let refused = |place: &reading::Place, asked: &Where<'_>| {
            format!(
                "{:#}",
                prepared(place, asked, &disk, true).expect_err("refused")
            )
        };
        let pool = refused(&place, &asked(&settings));
        assert!(
            pool.starts_with("the configuration declares the pool data"),
            "{pool}"
        );
        let (place, settings) = laptop(directory.path(), "users:\n  - name: nick\n");
        let unsettled = refused(&place, &Where::default());
        assert!(
            unsettled.contains("--settings names its file"),
            "{unsettled}"
        );
        let file = reading::Place::File(disk.clone());
        assert!(refused(&file, &asked(&settings)).contains("is no machine of a project"));
        // A backup that is not the table's.
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .expect("opened");
        opened
            .write_all_at(&[0xAB; 512], (SECTORS - 1) * 512)
            .expect("written");
        let backup = refused(&place, &asked(&settings));
        assert!(backup.contains("does not agree with it"), "{backup}");
        // No table at all, and a disk too small.
        opened.write_all_at(&[0; 1024], 0).expect("written");
        let none = refused(&place, &asked(&settings));
        assert!(none.contains("no GUID partition table"), "{none}");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        opened.set_len((SECTORS - 8192) * 512).expect("shrunk");
        let table = gpt::write(&Table {
            guid: Guid::from_bytes([9; 16]),
            sectors: SECTORS - 8192,
            partitions: vec![Partition {
                kind: Kind::EfiSystem,
                guid: Guid::from_bytes([1; 16]),
                first: ESP.0,
                sectors: ESP.1,
                name: "ESP".to_owned(),
            }],
        })
        .expect("a table");
        opened.write_all_at(&table.front, 0).expect("written");
        opened
            .write_all_at(&table.back, (SECTORS - 8192 - 33) * 512)
            .expect("written");
        let room = refused(&place, &asked(&settings));
        assert!(
            room.contains("the slots need 16896 MiB in one piece"),
            "{room}"
        );
        // A disk that cannot be written.
        let fixed = directory.path().join("fixed.raw");
        std::fs::write(&fixed, b"x").expect("written");
        std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .expect("read-only");
        let unwritable = format!(
            "{:#}",
            prepared(&place, &asked(&settings), &fixed, true).expect_err("read-only")
        );
        assert!(unwritable.contains("cannot open"), "{unwritable}");
        let missing = directory.path().join("missing.raw");
        assert!(
            prepared(&place, &asked(&settings), &missing, true)
                .expect_err("no disk")
                .to_string()
                .contains("is not there")
        );
    }

    #[test]
    fn a_device_is_written_only_by_someone_there_to_confirm_it() {
        // Without a terminal, as the tests run: refused before the build, and
        // after it, never written.
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        assert!(told(true, false, "laptop", &disk).is_err());
        told(true, true, "laptop", &disk).expect("told by --yes");
        told(false, false, "laptop", &disk).expect("a file is no device");
        let (place, settings) = laptop(directory.path(), "users:\n  - name: nick\n");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let (uki_at, ..) = built(directory.path());
        let mut ready = prepared(&place, &asked(&settings), &disk, true).expect("prepared");
        ready.device = true;
        let unconfirmed =
            finished(ready, &uki_at, false, &Output::new(false)).expect_err("nobody there");
        assert!(
            format!("{unconfirmed:#}").contains("laptop"),
            "{unconfirmed:#}"
        );
        let ready = prepared(&place, &asked(&settings), &disk, true).expect("prepared");
        let carrying = directory.path().join("carrying.efi");
        let (mut uki, opened) = open(
            &stub(),
            &[] as &[atomos_image::uki::Payload<'_>],
            Section::Cmdline,
        )
        .expect("opened");
        uki.extend_from_slice(b"quiet\0");
        std::fs::write(&carrying, opened.close(uki).expect("closed")).expect("written");
        let slotless = finished(ready, &carrying, true, &Output::new(false)).expect_err("no slot");
        assert!(slotless.to_string().contains("names no slot"), "{slotless}");
    }

    #[test]
    fn a_partition_a_disk_of_large_sectors_and_a_mounted_esp_are_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let disk = directory.path().join("disk.raw");
        std::fs::write(&disk, b"").expect("written");
        let devices = directory.path().join("devices");
        // A file's numbers are nought: what the kernel would say of a device
        // of those, written by hand.
        let sys = devices.join("0:0");
        whole_disk(&disk, &devices).expect("a file is a whole disk");
        std::fs::create_dir_all(sys.join("queue")).expect("made");
        std::fs::write(sys.join("queue/logical_block_size"), "4096\n").expect("written");
        let large = whole_disk(&disk, &devices).expect_err("4096-byte sectors");
        assert!(
            large.to_string().contains("sectors of 4096 bytes"),
            "{large}"
        );
        std::fs::write(sys.join("partition"), "1\n").expect("written");
        let partition = whole_disk(&disk, &devices).expect_err("a partition");
        assert!(
            partition.to_string().contains("is a partition"),
            "{partition}"
        );
        let missing = whole_disk(&directory.path().join("missing"), &devices).expect_err("none");
        assert!(
            missing.to_string().starts_with("cannot look at"),
            "{missing}"
        );

        let block = directory.path().join("block");
        let esp = block.join("disk.raw").join("disk.raw1");
        std::fs::create_dir_all(&esp).expect("made");
        std::fs::write(esp.join("start"), "2048\n").expect("written");
        std::fs::write(esp.join("dev"), "8:1\n").expect("written");
        let mounts = [atomos_mounts::Mount {
            device: "8:1".to_owned(),
            point: PathBuf::from("/boot/efi"),
            options: Vec::new(),
            kind: "vfat".to_owned(),
        }];
        unmounted(&disk, 2048, &block, &[]).expect("not mounted");
        unmounted(&disk, 4096, &block, &mounts).expect("another partition's start");
        let mounted = unmounted(&disk, 2048, &block, &mounts).expect_err("mounted");
        assert!(
            mounted.to_string().contains("mounted at /boot/efi"),
            "{mounted}"
        );
    }
}
