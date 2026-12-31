// SPDX-License-Identifier: Apache-2.0

//! `rollback-trial` and `rollback`: a version that cannot start, put on
//! trial through the machine's own boot counting, falls back by itself to
//! the version the machine runs (Q-320: the previous boot image "booted
//! automatically when the new one does not come up"; roadmap M9.19's
//! fallback, M22.33; decision 0263). They are the two halves of `cargo
//! xtask hardware reboot --rollback`, which restarts the machine between
//! them.
//!
//! **The trial** (`rollback-trial`) writes one Boot Loader Specification
//! entry, [`TEMPLATE`], onto the ESP the boot loader started from, with
//! one try ([`ARMED`]): the running UKI with the image's own command line
//! and one parameter more, `atomos.rollback-trial`. Its sort key is the one
//! the running UKI's system says -- `atomos`, every image's -- read out of
//! the UKI by the one model of systemd-boot's menu, and its version above
//! every version, so systemd-boot starts it
//! first and counts its try off before. With Secure Boot off the stub hands
//! the kernel that line. atomos-init holds the kernel's line to the
//! image's own and stops at the departure (decision 0102). The boot is
//! counted, so it is on trial: the machine starts again a minute later,
//! and systemd-boot -- the trial out of tries -- starts the version that
//! runs now. That is a version that cannot start, made without building
//! one, and nothing of the running version is touched.
//!
//! It is written only where that is safe:
//! - Secure Boot is off. With it on, the stub takes the image's own line
//!   and the trial would start; a trial there needs a spoiled version,
//!   signed, which is M9.19's own test.
//! - This boot is not itself counted.
//! - The firmware starts this boot's entry again next: no `BootNext`, and
//!   the first of `BootOrder` is `BootCurrent`.
//! - The ESP the loader started from is the one partition udev knows by
//!   its PARTUUID, a partition of a disk the running root is on. Never
//!   another disk's ESP, such as an internal disk's beside the one the
//!   machine runs from, nor one a copy of the disk shares the PARTUUID with.
//! - Where the mount table says that partition is mounted, it is what the
//!   machine finds there now, and so are the entries' directories under
//!   it: nothing mounted over it sends the entry elsewhere.
//! - What the machine falls back to is the version that runs now: the
//!   boot loader is told to start nothing in particular (no
//!   `LoaderEntryDefault`, no `LoaderEntryOneShot`, no `default` in its
//!   `loader.conf`), the first of the entries it listed this boot
//!   (`LoaderEntries`, in the order of its menu) is the running UKI, and
//!   no entry or UKI came onto the ESP since.
//! - No trial is left from an earlier run.
//! - What it reads to know this, it reads: a directory or file that is
//!   there and cannot be read refuses the trial.
//!
//! An XBOOTLDR partition's entries are not looked at: atomos keeps its
//! UKIs on the ESP, and its images have none.
//!
//! **The judgement** (`rollback`), after the restart: the machine runs an
//! uncounted boot of the UKI the trial named, and the trial's entry was
//! counted off once ([`SPENT`]). The entry is taken away, whatever was
//! found.

use std::io::Write as _;
use std::path::Path;

use atomos_syscall_process::kept::ESP_STAGING;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Replacement, Unflushed, directory_synced,
};

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The trial's word.
pub const TRIAL_CLAIM: &str = "rollback-trial";

/// The judgement's word.
pub const CLAIM: &str = "rollback";

/// What both trace to.
pub const REQUIREMENTS: [&str; 5] = ["Q-320", "M9.19", "0102", "M22.33", "0263"];

/// The trial's entry, its sort key, UKI and the image's command line to
/// be filled in. The QEMU test that proves the mechanism reads the same
/// file (`atomos-cli`'s `qemu/rollback.rs`).
pub const TEMPLATE: &str = include_str!("../../data/rollback-trial.conf");

/// Where on the ESP the entries are.
pub const ENTRIES: &str = "loader/entries";

/// The name of every file of the trial's entry, before its counter.
pub const NAME: &str = "atomos-rollback-trial";

/// The trial's entry, armed: one try.
pub const ARMED: &str = "atomos-rollback-trial+1.conf";

/// The trial's entry once systemd-boot started it: no try left, one done.
pub const SPENT: &str = "atomos-rollback-trial+0-1.conf";

/// What the trial's entry is given: the mode the ESP's mount gives, as a
/// new file of the writer's is made -- FAT keeps no mode of its own, and
/// its driver refuses one set that it cannot show (CONTRIBUTING.md §5d rule
/// 52).
const ATTRIBUTES: Attributes = Attributes::masked(0o666);

/// Where the kernel shows the firmware's variables.
pub const EFIVARS: &str = "/sys/firmware/efi/efivars";

/// The vendor of the boot loader's variables (the Boot Loader Interface).
const LOADER: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The vendor of the firmware's own variables (UEFI's global variables).
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// The firmware's Secure Boot state.
const SECURE_BOOT: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Where udev records what it knows of each block device, `b<major>:<minor>`.
pub const UDEV_DATA: &str = "/run/udev/data";

/// Where the ESP keeps the UKIs, as systemd-boot finds them.
pub const UKIS: &str = "EFI/Linux";

/// The kernel's command line, the image's own once the machine started
/// (atomos-init holds it to the image's).
pub const COMMAND_LINE: &str = "/proc/cmdline";

/// The boot loader's own configuration on its ESP.
pub const LOADER_CONF: &str = "loader/loader.conf";

/// Why a trial was not armed.
#[derive(Debug, thiserror::Error)]
enum Unarmed {
    /// No Secure Boot variable: not a UEFI machine.
    #[error("the firmware says no Secure Boot state: no UEFI, no boot counting")]
    Firmware,
    /// Secure Boot is on.
    #[error(
        "Secure Boot is on: the stub would start the image's own line and the trial would come up; a trial under Secure Boot needs a spoiled version signed (M9.19)"
    )]
    SecureBoot,
    /// This boot is counted itself.
    #[error("this boot is itself counted ({0}): a trial is armed from a version marked good")]
    Counted(String),
    /// The loader did not say its ESP.
    #[error("the boot loader did not say the partition it started from")]
    Loader,
    /// The loader's partition is not in `/dev/disk/by-partuuid`, or not a
    /// partition.
    #[error(
        "the partition the boot loader started from, {0}, is not among the machine's partitions"
    )]
    Partition(String),
    /// The loader's ESP is on a disk the running root is not on.
    #[error(
        "the boot loader's ESP is on {esp}, the running root on {root}: the trial is written only to the disk the machine runs from"
    )]
    Disk {
        /// The ESP's disk.
        esp: String,
        /// The root's disks.
        root: String,
    },
    /// The loader's ESP is not mounted where the machine finds it.
    #[error("the boot loader's ESP, {0}, is not mounted, or something else is mounted over it")]
    Unmounted(String),
    /// The mount table could not be read.
    #[error("the machine's mount table could not be read")]
    Mounts(#[source] atomos_mounts::Error),
    /// A directory of the entries is another file system than the ESP.
    #[error("{0} is not on the boot loader's ESP: something is mounted there")]
    Covered(String),
    /// The loader is told what to start.
    #[error(
        "the boot loader is told what to start ({0}): the machine would not fall back to the version that runs now"
    )]
    Chosen(String),
    /// The loader's first entry is not the running one.
    #[error(
        "the boot loader's first entry is {first:?}, not the running {running:?}: it is what the machine would fall back to"
    )]
    First {
        /// The first entry.
        first: String,
        /// The running UKI.
        running: String,
    },
    /// The firmware starts another entry next.
    #[error(
        "the firmware starts {0} next, not this boot's entry: the restart would not come to this boot loader"
    )]
    NextBoot(String),
    /// The loader's PARTUUID is not one partition's alone.
    #[error(
        "udev knows {count} partitions by the boot loader's PARTUUID {uuid}, and not {partition} alone: which disk it started from is not known"
    )]
    Ambiguous {
        /// The PARTUUID.
        uuid: String,
        /// How many partitions udev knows by it.
        count: usize,
        /// The partition `/dev/disk/by-partuuid` names.
        partition: String,
    },
    /// What a guard reads could not be read.
    #[error("{0} could not be read")]
    Unreadable(String, #[source] std::io::Error),
    /// An entry came onto the ESP after this boot.
    #[error(
        "{0} came onto the ESP after this boot: where the machine would fall back to is not known"
    )]
    Unlisted(String),
    /// The running entry is no UKI of the ESP.
    #[error("the boot loader started {0:?}, no UKI of the ESP's EFI/Linux")]
    Uki(String),
    /// A trial is left.
    #[error(
        "a trial from an earlier run is on the ESP: {0}; `rollback` judges it and takes it away"
    )]
    Left(String),
    /// The running UKI's system says no sort key.
    #[error("the running UKI {0} says no sort key in its .osrel to sort the trial by")]
    SortKey(String),
    /// A value would end the entry's line.
    #[error("the entry's {0} holds a line end")]
    Line(&'static str),
    /// The command line could not be read.
    #[error("the kernel's command line could not be read")]
    CommandLine(#[source] crate::machine::Error),
    /// The entry could not be written.
    #[error("the trial's entry could not be written to {0}")]
    Unwritten(String, #[source] std::io::Error),
}

impl Unarmed {
    /// A trial not written for want of what it needs is unmet; one whose
    /// writing failed is invalid, to be made again.
    const fn verdict(&self) -> Verdict {
        match self {
            Self::CommandLine(_) | Self::Mounts(_) | Self::Unreadable(..) | Self::Unwritten(..) => {
                Verdict::Invalid
            }
            _ => Verdict::Unmet,
        }
    }
}

/// The value of the firmware's variable `name`, without its attributes.
fn variable(machine: &Machine, name: &str) -> Option<Vec<u8>> {
    let bytes = std::fs::read(machine.path(&format!("{EFIVARS}/{name}"))).ok()?;
    bytes.get(4..).map(<[u8]>::to_vec)
}

/// The boot loader's variable `name`, UTF-16 texts each ended by a zero,
/// read.
fn loader_texts(machine: &Machine, name: &str) -> Option<Vec<String>> {
    let bytes = variable(machine, &format!("{name}-{LOADER}"))?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .collect();
    Some(
        units
            .split(|&unit| unit == 0)
            .filter(|text| !text.is_empty())
            .map(String::from_utf16_lossy)
            .collect(),
    )
}

/// The boot loader's variable `name`, a UTF-16 text, read.
fn loader_text(machine: &Machine, name: &str) -> Option<String> {
    loader_texts(machine, name).map(|texts| texts.into_iter().next().unwrap_or_default())
}

/// The path of the entry the loader counts this boot by, where it does.
fn counted(machine: &Machine) -> Option<String> {
    loader_text(machine, "LoaderBootCountPath")
}

/// Whether the block device `name` is a partition, as the kernel says.
fn partition(machine: &Machine, name: &str) -> bool {
    machine
        .path(&format!("/sys/class/block/{name}/partition"))
        .is_file()
}

/// The disk the block device `name` is: itself where it is a whole disk,
/// and where it is a partition (`sda1`) the disk it is on, by its link in
/// `/sys/class/block`.
fn disk_of(machine: &Machine, name: &str) -> Option<String> {
    if !partition(machine, name) {
        return Some(name.to_owned());
    }
    let link = std::fs::read_link(machine.path(&format!("/sys/class/block/{name}"))).ok()?;
    let mut parts: Vec<String> = link
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.pop()?;
    parts.pop()
}

/// The disks the running root -- the verity device `root` -- is read from.
fn root_disks(machine: &Machine) -> Vec<String> {
    let mut disks: Vec<String> = machine
        .names("/sys/block")
        .into_iter()
        .filter(|name| {
            name.starts_with("dm-")
                && machine
                    .text(&format!("/sys/block/{name}/dm/name"))
                    .is_ok_and(|named| named.trim() == "root")
        })
        .flat_map(|name| machine.names(&format!("/sys/block/{name}/slaves")))
        .filter_map(|slave| disk_of(machine, &slave))
        .collect();
    disks.sort();
    disks.dedup();
    disks
}

/// A device number, `st_dev`, split as the C library's `major(3)` and
/// `minor(3)` split it: the kernel writes it `major:minor`.
const fn numbers(device: u64) -> (u64, u64) {
    (
        ((device & 0x0000_0000_000f_ff00) >> 8) | ((device & 0xffff_f000_0000_0000) >> 32),
        (device & 0x0000_0000_0000_00ff) | ((device & 0x0000_0fff_fff0_0000) >> 12),
    )
}

/// The device numbers, `major:minor`, of the file system the machine finds
/// at `absolute`.
fn device_at(machine: &Machine, absolute: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let (major, minor) = numbers(std::fs::metadata(machine.path(absolute)).ok()?.dev());
    Some(format!("{major}:{minor}"))
}

/// The ESP the loader started from: where the machine mounts it, and its
/// device's numbers.
#[derive(Debug)]
struct Esp {
    /// Where it is mounted.
    point: String,
    /// Its device's numbers, `major:minor`.
    device: String,
}

impl Esp {
    /// `relative`, a place under the ESP, as the machine's absolute path.
    fn at(&self, relative: &str) -> String {
        format!("{}/{relative}", self.point.trim_end_matches('/'))
    }

    /// Whether the machine finds the ESP at `absolute`, where that is
    /// there: nothing else mounted over it.
    fn holds(&self, machine: &Machine, absolute: &str) -> bool {
        !machine.path(absolute).exists()
            || device_at(machine, absolute).as_ref() == Some(&self.device)
    }
}

/// The ESP the loader started from, as the machine mounts it.
fn esp(machine: &Machine) -> Result<Esp, Unarmed> {
    let uuid = loader_text(machine, "LoaderDevicePartUUID")
        .ok_or(Unarmed::Loader)?
        .to_ascii_lowercase();
    let partition = std::fs::read_link(machine.path(&format!("/dev/disk/by-partuuid/{uuid}")))
        .ok()
        .and_then(|link| {
            link.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .filter(|name| partition(machine, name))
        .ok_or_else(|| Unarmed::Partition(uuid.clone()))?;
    let disk = disk_of(machine, &partition).ok_or_else(|| Unarmed::Partition(uuid.clone()))?;
    let root = root_disks(machine);
    if !root.contains(&disk) {
        return Err(Unarmed::Disk {
            esp: disk,
            root: if root.is_empty() {
                "no disk found".to_owned()
            } else {
                root.join(", ")
            },
        });
    }
    let device = machine
        .text(&format!("/sys/class/block/{partition}/dev"))
        .map(|numbers| numbers.trim().to_owned())
        .map_err(|_| Unarmed::Partition(uuid.clone()))?;
    let known = known_by(machine, &uuid);
    if known != [format!("b{device}")] {
        return Err(Unarmed::Ambiguous {
            uuid,
            count: known.len(),
            partition,
        });
    }
    let table = atomos_mounts::table_at(&machine.path(atomos_mounts::MOUNTINFO))
        .map_err(Unarmed::Mounts)?;
    table
        .iter()
        .filter(|mount| mount.device == device && mount.root == Path::new("/"))
        .filter_map(|mount| mount.point.to_str())
        .find(|point| device_at(machine, &format!("{point}/.")).as_ref() == Some(&device))
        .map(|point| Esp {
            point: point.to_owned(),
            device: device.clone(),
        })
        .ok_or(Unarmed::Unmounted(partition))
}

/// The records of udev's database, `b<major>:<minor>`, of the partitions it
/// knows by the PARTUUID `uuid`.
fn known_by(machine: &Machine, uuid: &str) -> Vec<String> {
    let line = format!("E:ID_PART_ENTRY_UUID={uuid}");
    machine
        .names(UDEV_DATA)
        .into_iter()
        .filter(|name| name.starts_with('b'))
        .filter(|name| {
            machine
                .text(&format!("{UDEV_DATA}/{name}"))
                .is_ok_and(|text| text.lines().any(|said| said.eq_ignore_ascii_case(&line)))
        })
        .collect()
}

/// A firmware boot entry's number, `Boot####`, of the first two bytes of
/// `value`.
fn boot_entry(value: &[u8]) -> Option<String> {
    let (&[low, high], _) = value.split_first_chunk::<2>()?;
    Some(format!("Boot{:04X}", u16::from_le_bytes([low, high])))
}

/// Whether the firmware starts this boot's entry again next: no
/// `BootNext`, and `BootOrder` led by `BootCurrent`.
fn starts_again(machine: &Machine) -> Result<(), Unarmed> {
    let global = |name: &str| variable(machine, &format!("{name}-{GLOBAL}"));
    if let Some(next) = global("BootNext") {
        return Err(Unarmed::NextBoot(
            boot_entry(&next).unwrap_or_else(|| "BootNext".to_owned()),
        ));
    }
    let current = global("BootCurrent").as_deref().and_then(boot_entry);
    let first = global("BootOrder").as_deref().and_then(boot_entry);
    match (current, first) {
        (Some(current), Some(first)) if current == first => Ok(()),
        (_, first) => Err(Unarmed::NextBoot(
            first.unwrap_or_else(|| "no entry of BootOrder".to_owned()),
        )),
    }
}

/// The names in the machine's directory `absolute`, sorted: none where it
/// is not there, and refused where it is and cannot be read.
fn listing(machine: &Machine, absolute: &str) -> Result<Vec<String>, Unarmed> {
    let unreadable = |why| Unarmed::Unreadable(absolute.to_owned(), why);
    let entries = match std::fs::read_dir(machine.path(absolute)) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other.map_err(unreadable)?,
    };
    let mut names = entries
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(unreadable)?;
    names.sort();
    Ok(names)
}

/// Whether what the machine falls back to, once the trial is spent, is the
/// running UKI `running` (`/EFI/Linux/<name>`): the loader told to start
/// nothing in particular, the running UKI first of the entries it listed
/// this boot, and nothing come onto the ESP since.
fn falls_back_to_running(machine: &Machine, esp: &Esp, running: &str) -> Result<(), Unarmed> {
    for told in ["LoaderEntryDefault", "LoaderEntryOneShot"] {
        if variable(machine, &format!("{told}-{LOADER}")).is_some() {
            return Err(Unarmed::Chosen(told.to_owned()));
        }
    }
    let conf = esp.at(LOADER_CONF);
    let configured = match std::fs::read_to_string(machine.path(&conf)) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => String::new(),
        other => other.map_err(|why| Unarmed::Unreadable(conf.clone(), why))?,
    };
    if configured
        .lines()
        .any(|line| line.split_whitespace().next() == Some("default"))
    {
        return Err(Unarmed::Chosen(format!("default in {conf}")));
    }
    let listed = loader_texts(machine, "LoaderEntries").unwrap_or_default();
    let name = Path::new(running)
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match listed.first() {
        Some(first) if first.eq_ignore_ascii_case(&name) => {}
        first => {
            return Err(Unarmed::First {
                first: first.cloned().unwrap_or_default(),
                running: name,
            });
        }
    }
    let present = |directory: String, ending: &str| -> Result<Vec<String>, Unarmed> {
        Ok(listing(machine, &directory)?
            .into_iter()
            .filter(|found| {
                Path::new(found)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case(ending))
            })
            .map(|found| format!("{directory}/{found}"))
            .collect())
    };
    let mut found = present(esp.at(UKIS), "efi")?;
    found.extend(present(esp.at(ENTRIES), "conf")?);
    match found.into_iter().find(|path| {
        let identifier = uncounted(
            &Path::new(path)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
        );
        !listed
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(&identifier))
    }) {
        Some(new) => Err(Unarmed::Unlisted(new)),
        None => Ok(()),
    }
}

/// An entry's file name `name` as the loader names the entry: its counter,
/// `+<left>[-<done>]` before the extension, taken off.
fn uncounted(name: &str) -> String {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return name.to_owned();
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match stem.rsplit_once('+') {
        Some((base, counts))
            if counts.split_once('-').map_or_else(
                || digits(counts),
                |(left, done)| digits(left) && digits(done),
            ) =>
        {
            format!("{base}.{extension}")
        }
        _ => name.to_owned(),
    }
}

/// The running UKI, as the trial's entry names it (`/EFI/Linux/<name>`).
fn running_uki(machine: &Machine, esp: &Esp) -> Result<String, Unarmed> {
    let selected = loader_text(machine, "LoaderEntrySelected").unwrap_or_default();
    machine
        .names(&esp.at(UKIS))
        .into_iter()
        .find(|name| {
            name.eq_ignore_ascii_case(&selected)
                && Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("efi"))
        })
        .map(|name| format!("/{UKIS}/{name}"))
        .ok_or(Unarmed::Uki(selected))
}

/// The sort key systemd-boot gives the system of the running UKI, `uki`
/// (`/EFI/Linux/<name>` on `esp`, [`running_uki`]): read out of the UKI
/// itself by the one model of systemd-boot's menu
/// ([`atomos_image::boot_entries::of_uki`]) -- of the file only what the
/// menu reads ([`atomos_image::uki::menu_part`]) -- so that the trial ranks
/// beside the system's entries, and above them by its version. An empty
/// one is none, which a `.conf` cannot write: its `sort-key` with no value
/// assigns none, and ranks after every key.
fn sort_key(machine: &Machine, esp: &Esp, uki: &str) -> Result<String, Unarmed> {
    use std::os::unix::fs::FileExt as _;
    let path = esp.at(uki.trim_start_matches('/'));
    let part = std::fs::File::open(machine.path(&path))
        .and_then(|file| file.metadata().map(|meta| (file, meta.len())))
        .and_then(|(file, length)| {
            atomos_image::uki::menu_part(length, |at, into| file.read_exact_at(into, at))
        })
        .map_err(|why| Unarmed::Unreadable(path.clone(), why))?;
    let name = uki.rsplit('/').next().unwrap_or(uki);
    atomos_image::boot_entries::of_uki(name, &part)
        .into_iter()
        .find(|entry| entry.profile == 0)
        .and_then(|entry| entry.sort_key)
        .filter(|key| !key.is_empty())
        .ok_or(Unarmed::SortKey(path))
}

/// The trial's names on the ESP's entries `names`.
fn trials(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|name| {
            name.strip_prefix(NAME)
                .is_some_and(|rest| rest.starts_with('+') || rest == ".conf")
        })
        .cloned()
        .collect()
}

/// The trial's entry: [`TEMPLATE`] filled in.
fn entry(sort_key: &str, uki: &str, options: &str) -> Result<String, Unarmed> {
    for (what, value) in [("sort key", sort_key), ("UKI", uki), ("options", options)] {
        if value.contains(['\n', '\r']) {
            return Err(Unarmed::Line(what));
        }
    }
    Ok(TEMPLATE
        .replace("@SORT_KEY@", sort_key)
        .replace("@UKI@", uki)
        .replace("@OPTIONS@", options))
}

/// `contents` written to the new file `name` of `directory` by the one
/// replacement (CONTRIBUTING.md §5d rule 52), staged under the ESP's one
/// prefix, which PID 1 forgets in the entries before the volume is mounted
/// (decision 0067), never over a file there, and
/// the file, its directory and each of `directories`, those it is in, put
/// on the medium: a restart follows at once, and a power cut leaves no file
/// or the whole one. A file named and not put on the medium with its
/// directories is taken away again.
fn durable(
    directory: &Path,
    name: &str,
    contents: &[u8],
    directories: &[&Path],
) -> Result<(), std::io::Error> {
    let path = directory.join(name);
    let replacement =
        Replacement::beside_with_prefix(&path, ATTRIBUTES, Existing::Refused, ESP_STAGING)?;
    replacement.file().write_all(contents)?;
    match replacement.commit() {
        Ok(()) => whole_or_none(&path, synced(directories)),
        // Named, and its directory not put on the medium.
        Err(error) if Unflushed::is(&error) => whole_or_none(&path, Err(error)),
        // Not named: what is at the name is as it was.
        Err(error) => Err(error),
    }
}

/// The file at `path`, as `wrote` says its writing went: taken away again
/// where it was not written whole and put on the medium with its
/// directories, so that no entry is left that the record says was not
/// armed.
fn whole_or_none(path: &Path, wrote: Result<(), std::io::Error>) -> Result<(), std::io::Error> {
    wrote.inspect_err(|_| {
        let _taken_away = std::fs::remove_file(path);
    })
}

/// Each of `directories` put on the medium by the one directory sync
/// (CONTRIBUTING.md §5d rule 52).
fn synced(directories: &[&Path]) -> Result<(), std::io::Error> {
    directories
        .iter()
        .try_for_each(|directory| directory_synced(Name::path(directory)))
}

/// The file `name` of `directory` taken away, and the directory put on the
/// medium.
fn taken_away(directory: &Path, name: &str) -> Result<(), std::io::Error> {
    std::fs::remove_file(directory.join(name))?;
    synced(&[directory])
}

/// The trial armed on `machine`: the entry's path and the UKI it names.
fn armed(machine: &Machine) -> Result<(String, String), Unarmed> {
    match variable(machine, SECURE_BOOT) {
        None => return Err(Unarmed::Firmware),
        Some(state) if state.first() != Some(&0) => return Err(Unarmed::SecureBoot),
        Some(_) => {}
    }
    if let Some(path) = counted(machine) {
        return Err(Unarmed::Counted(path));
    }
    starts_again(machine)?;
    let esp = esp(machine)?;
    let entries = esp.at(ENTRIES);
    if let Some(left) = trials(&listing(machine, &entries)?).first() {
        return Err(Unarmed::Left(format!("{entries}/{left}")));
    }
    let uki = running_uki(machine, &esp)?;
    falls_back_to_running(machine, &esp, &uki)?;
    let sort_key = sort_key(machine, &esp, &uki)?;
    let options = machine
        .text(COMMAND_LINE)
        .map_err(Unarmed::CommandLine)?
        .trim()
        .to_owned();
    let written = entry(&sort_key, &uki, &options)?;
    let loader = esp.at("loader");
    let places = [loader.as_str(), entries.as_str()];
    if let Some(covered) = places.iter().find(|place| !esp.holds(machine, place)) {
        return Err(Unarmed::Covered((*covered).to_owned()));
    }
    let path = format!("{entries}/{ARMED}");
    let unwritten = |source| Unarmed::Unwritten(path.clone(), source);
    let directory = machine.path(&entries);
    std::fs::create_dir_all(&directory).map_err(unwritten)?;
    durable(
        &directory,
        ARMED,
        written.as_bytes(),
        &[&machine.path(&loader), &machine.path(&esp.point)],
    )
    .map_err(unwritten)?;
    Ok((path, uki))
}

/// A record of `claim` with `verdict`, `measures` and `evidence`.
fn record(claim: &str, verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: claim.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// `rollback-trial` asked of the machine: the trial armed, or why not.
#[must_use]
pub fn trial(machine: &Machine, _settings: &Settings) -> Record {
    match armed(machine) {
        Ok((path, uki)) => record(
            TRIAL_CLAIM,
            Verdict::Held,
            Vec::new(),
            vec![
                format!(
                    "armed: {path}, one try of {uki} with the image's line and atomos.rollback-trial, which atomos-init refuses (decision 0102)"
                ),
                "the machine is to restart: systemd-boot starts the trial once, counted, and the version that runs now after it".to_owned(),
            ],
        ),
        Err(why) => record(
            TRIAL_CLAIM,
            why.verdict(),
            Vec::new(),
            vec![format!("no trial armed: {}", atomos_error::said(&why))],
        ),
    }
}

/// A trial entry's counter, `+<left>[-<done>]`, of its name.
fn counter(name: &str) -> Option<(u64, u64)> {
    let counts = name
        .strip_prefix(NAME)?
        .strip_suffix(".conf")?
        .strip_prefix('+')?;
    match counts.split_once('-') {
        Some((left, done)) => Some((left.parse().ok()?, done.parse().ok()?)),
        None => Some((counts.parse().ok()?, 0)),
    }
}

/// The UKI an entry's text names on its `efi` line.
fn named_uki(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("efi "))
        .map(str::trim)
}

/// What one trial entry, `name` with its text `text`, says of the restart
/// that came back on `selected`: whether it is the fallback, and why.
fn spent(name: &str, text: &str, selected: &str) -> (bool, Vec<String>) {
    let uki = named_uki(text).unwrap_or_default();
    let came_back = Path::new(uki)
        .file_name()
        .is_some_and(|file| file.to_string_lossy().eq_ignore_ascii_case(selected));
    let (once, counted) = match counter(name) {
        Some((0, 1)) => (
            true,
            format!("{name}: systemd-boot started the trial once and counted it off"),
        ),
        Some((1, 0)) => (
            false,
            format!("{name}: systemd-boot never started the trial, its try is still there"),
        ),
        other => (
            false,
            format!("{name}: the trial was counted {other:?}, not once"),
        ),
    };
    let back = if came_back {
        format!("the machine came back on {selected}, the UKI the trial named")
    } else {
        format!("the machine came back on {selected:?}, not on {uki:?}, the UKI the trial named")
    };
    (once && came_back, vec![counted, back])
}

/// `rollback` asked of the machine after its restart: whether the trial was
/// started once and the machine came back, uncounted, on the version it
/// ran; the trial taken away whatever was found.
#[must_use]
pub fn judged(machine: &Machine, _settings: &Settings) -> Record {
    let esp = match esp(machine) {
        Ok(esp) => esp,
        Err(why) => {
            return record(
                CLAIM,
                Verdict::Invalid,
                Vec::new(),
                vec![format!(
                    "the trial cannot be judged, and if one was armed its entry may still be on the ESP: {}",
                    atomos_error::said(&why)
                )],
            );
        }
    };
    let mut evidence = Vec::new();
    let uncounted = counted(machine).is_none_or(|path| {
        evidence.push(format!(
            "this boot is counted ({path}): the machine did not fall back to an uncounted version"
        ));
        false
    });
    let entries = esp.at(ENTRIES);
    let found = trials(&machine.names(&entries));
    let selected = loader_text(machine, "LoaderEntrySelected").unwrap_or_default();
    let fell_back = match &found[..] {
        [name] => {
            let text = machine
                .text(&format!("{entries}/{name}"))
                .unwrap_or_default();
            let (fell_back, said) = spent(name, &text, &selected);
            evidence.extend(said);
            fell_back
        }
        [] => {
            evidence.push(format!(
                "no trial is on the ESP ({entries}): none was armed"
            ));
            false
        }
        _ => {
            evidence.push(format!(
                "{} trials are on the ESP: {}",
                found.len(),
                found.join(", ")
            ));
            false
        }
    };
    let directory = machine.path(&entries);
    let mut removed = true;
    for name in &found {
        match taken_away(&directory, name) {
            Ok(()) => evidence.push(format!("{entries}/{name} taken away")),
            Err(why) => {
                removed = false;
                evidence.push(format!(
                    "{entries}/{name} could not be taken away: {}",
                    atomos_error::said(&why)
                ));
            }
        }
    }
    let done = match &found[..] {
        [name] => counter(name).map_or(0, |(_, done)| done),
        _ => 0,
    };
    let verdict = if uncounted && fell_back && removed {
        Verdict::Held
    } else {
        Verdict::Failed
    };
    record(
        CLAIM,
        verdict,
        vec![Measure::new(
            "tries-done",
            i64::try_from(done).unwrap_or(i64::MAX),
            Unit::Count,
        )],
        evidence,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::kept::ESP_STAGING;
    use atomos_syscall_process::replacement::{Existing, Name, Step, injected, moved};

    use super::{
        ARMED, EFIVARS, GLOBAL, LOADER, SECURE_BOOT, SPENT, TEMPLATE, UDEV_DATA, counter, durable,
        judged, numbers, trial, uncounted, whole_or_none,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Record, Verdict};

    /// The partition the loader started from, as the firmware names it.
    const PARTITION: &str = "3B599EEF-711F-4E85-848C-AEAF99AFC259";

    /// The running UKI's name on the ESP.
    const UKI: &str = "atomos_20261222t0304z.efi";

    /// Where the kernel says the ESP's device numbers.
    const SDA1_DEV: &str = "/sys/devices/pci0000:00/usb4/host0/block/sda/sda1/dev";

    fn put(root: &Path, absolute: &str, contents: &[u8]) {
        let path = root.join(absolute.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    /// The running UKI, [`UKI`], laid on the ESP saying `release` in its
    /// `.osrel`, as the build lays every UKI out.
    fn running(root: &Path, release: &str) {
        put(
            root,
            &format!("/efi/EFI/Linux/{UKI}"),
            &atomos_testkit::uki::with_release(release, "the running system"),
        );
    }

    fn link(root: &Path, absolute: &str, target: &str) {
        let path = root.join(absolute.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::os::unix::fs::symlink(target, path).expect("linked");
    }

    /// A firmware variable of `value`, behind its four bytes of attributes.
    fn variable(root: &Path, name: &str, value: &[u8]) {
        let mut bytes = vec![6, 0, 0, 0];
        bytes.extend_from_slice(value);
        put(root, &format!("{EFIVARS}/{name}"), &bytes);
    }

    /// A loader variable holding `text` in UTF-16, ended by a nul.
    fn loader(root: &Path, name: &str, text: &str) {
        listed(root, name, &[text]);
    }

    /// A loader variable holding `texts` in UTF-16, each ended by a nul.
    fn listed(root: &Path, name: &str, texts: &[&str]) {
        let bytes: Vec<u8> = texts
            .iter()
            .flat_map(|text| text.encode_utf16().chain([0]))
            .flat_map(u16::to_le_bytes)
            .collect();
        variable(root, &format!("{name}-{LOADER}"), &bytes);
    }

    /// The entries systemd-boot listed on the laptop, in its menu's order.
    const LISTED: [&str; 3] = [
        "atomos_20261222t0304z.efi",
        "atomos_20261220t0053z.efi",
        "auto-reboot-to-firmware-setup",
    ];

    /// The block device `name` under `/sys/class/block`, a link to where
    /// the kernel keeps it on `disk`, a partition of it unless it is it.
    fn block(root: &Path, disk: &str, name: &str, device: &str) {
        let kept = if name == disk {
            format!("/sys/devices/{device}/block/{disk}")
        } else {
            format!("/sys/devices/{device}/block/{disk}/{name}")
        };
        if name != disk {
            put(root, &format!("{kept}/partition"), b"1\n");
        }
        put(root, &format!("{kept}/uevent"), b"");
        link(
            root,
            &format!("/sys/class/block/{name}"),
            &format!("../..{}", &kept[4..]),
        );
    }

    /// The device numbers of the file system the test's directory is on:
    /// what the machine finds at the ESP's mount, mounted where the table
    /// says.
    fn here(root: &Path) -> String {
        use std::os::unix::fs::MetadataExt as _;
        let (major, minor) = numbers(std::fs::metadata(root).expect("there").dev());
        format!("{major}:{minor}")
    }

    /// udev's record of the ESP, the device `numbers`, by its PARTUUID.
    fn known(root: &Path, numbers: &str) {
        put(
            root,
            &format!("{UDEV_DATA}/b{numbers}"),
            format!(
                "S:disk/by-partuuid/{0}\nE:ID_PART_ENTRY_UUID={0}\nE:ID_PART_ENTRY_NAME=ESP\n",
                PARTITION.to_ascii_lowercase()
            )
            .as_bytes(),
        );
    }

    /// The laptop's mount table: its root, and `esp` at `/efi`.
    fn mounted(root: &Path, esp: &str) {
        put(
            root,
            atomos_mounts::MOUNTINFO,
            format!(
                "24 1 0:22 / / rw,relatime shared:1 - overlay overlay rw\n\
                 33 24 {esp} / /efi rw,nosuid,nodev,noexec,relatime shared:3 - vfat /dev/sda1 rw,fmask=0077\n"
            )
            .as_bytes(),
        );
    }

    /// The test laptop as the trial finds it: Secure Boot off, systemd-boot
    /// started from the USB disk's ESP (`sda1`, mounted at `/efi`), the root
    /// read from `sda5` and `sda6` by the verity device `root`, the internal
    /// disk's ESP beside it, two UKIs, the desktop's selected.
    fn a_laptop() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        variable(root, SECURE_BOOT, &[0]);
        loader(root, "LoaderDevicePartUUID", PARTITION);
        loader(root, "LoaderEntrySelected", &UKI.to_ascii_lowercase());
        link(
            root,
            &format!("/dev/disk/by-partuuid/{}", PARTITION.to_ascii_lowercase()),
            "../../sda1",
        );
        link(root, "/dev/disk/by-partuuid/0000-nvme", "../../nvme0n1p1");
        for name in ["sda", "sda1", "sda5", "sda6"] {
            block(root, "sda", name, "pci0000:00/usb4/host0");
        }
        block(root, "nvme0n1", "nvme0n1p1", "pci0000:00/nvme");
        put(root, SDA1_DEV, here(root).as_bytes());
        put(root, "/sys/block/dm-0/dm/name", b"root\n");
        put(root, "/sys/block/dm-0/slaves/sda5", b"");
        put(root, "/sys/block/dm-0/slaves/sda6", b"");
        put(root, "/sys/block/dm-1/dm/name", b"other\n");
        put(root, "/sys/block/dm-1/slaves/nvme0n1p1", b"");
        mounted(root, &here(root));
        known(root, &here(root));
        put(
            root,
            "/run/udev/data/b259:1",
            b"S:disk/by-partuuid/0000-nvme\nE:ID_PART_ENTRY_UUID=0000-nvme\n",
        );
        put(root, "/run/udev/data/c13:64", b"E:ID_INPUT=1\n");
        variable(root, &format!("BootCurrent-{GLOBAL}"), &[3, 0]);
        variable(root, &format!("BootOrder-{GLOBAL}"), &[3, 0, 6, 0, 4, 0]);
        listed(root, "LoaderEntries", &LISTED);
        running(root, &atomos_testkit::uki::release_of("20261222t0304z"));
        put(root, "/efi/EFI/Linux/atomos_20261220t0053z.efi", b"MZ");
        put(root, "/proc/cmdline", b"lockdown=integrity roothash=aaaa\n");
        directory
    }

    fn armed(root: &Path) -> Record {
        trial(&Machine::under(root), &Settings::default())
    }

    fn judgement(root: &Path) -> Record {
        judged(&Machine::under(root), &Settings::default())
    }

    fn entries(root: &Path) -> Vec<String> {
        Machine::under(root).names("/efi/loader/entries")
    }

    /// Positive: the trial is the running UKI with the image's line and one
    /// parameter more, sorted by the running UKI's key above every version,
    /// one try counted -- on the loader's own ESP, made where it was not.
    #[test]
    fn a_trial_is_armed_on_the_loader_s_own_esp_as_the_template_writes_it() {
        let laptop = a_laptop();
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "rollback-trial");
        assert_eq!(entries(laptop.path()), [ARMED]);
        let written = std::fs::read_to_string(laptop.path().join("efi/loader/entries").join(ARMED))
            .expect("written");
        assert_eq!(
            written,
            "title A version that cannot start: the hardware harness's rollback trial\n\
             sort-key atomos\n\
             version 99999999999999999999999999999999\n\
             efi /EFI/Linux/atomos_20261222t0304z.efi\n\
             options lockdown=integrity roothash=aaaa atomos.rollback-trial\n"
        );
        assert!(TEMPLATE.ends_with("atomos.rollback-trial\n"));
        assert!(record.evidence[0].starts_with(
            "armed: /efi/loader/entries/atomos-rollback-trial+1.conf, one try of /EFI/Linux/atomos_20261222t0304z.efi"
        ));
        // Armed twice: the first is left, and nothing is written over it.
        let again = armed(laptop.path());
        assert_eq!(again.verdict, Verdict::Unmet);
        assert!(
            again.evidence[0].contains("a trial from an earlier run is on the ESP"),
            "{again:?}"
        );
    }

    /// Verifies: REQ-BOOT-216. Technique: scenario. Oracle: relation.
    #[test]
    fn the_trial_armed_is_the_entry_systemd_boot_starts_first() {
        // Ranked by the one model of systemd-boot 257's order: the
        // trial's entry, as armed, above the running UKI's, the version
        // before and a newer version still on trial, whatever their
        // versions; and whatever key the running UKI's `.osrel` says -- the
        // one every image's says, another's, one assigned twice -- the
        // trial is given the sort key systemd-boot gives the UKI, the last.
        use atomos_image::boot_entries::{of_conf, of_uki, ranked};
        for release in [
            "NAME=\"atomos\"\nID=atomos\nIMAGE_ID=laptop\n",
            "NAME=\"atomos\"\nID=debian\nID=atomos\n",
            "NAME=\"atomos\"\nIMAGE_ID=one\nID=atomos\nIMAGE_ID=laptop\n",
        ] {
            let laptop = a_laptop();
            running(laptop.path(), release);
            assert_eq!(armed(laptop.path()).verdict, Verdict::Held, "{release}");
            let written = std::fs::read(laptop.path().join("efi/loader/entries").join(ARMED))
                .expect("written");
            let uki = |version: &str| {
                atomos_testkit::uki::with_release(
                    &format!("{release}IMAGE_VERSION={version}\n"),
                    version,
                )
            };
            let mut menu = Vec::new();
            for (file, version) in [
                (UKI, "20261222t0304z"),
                ("atomos_20261220t0053z.efi", "20261220t0053z"),
                ("atomos_99991231t2359z+3-0.efi", "99991231t2359z"),
            ] {
                menu.extend(of_uki(file, &uki(version)));
            }
            menu.extend(of_conf(ARMED, &written, |program| {
                program == format!("/EFI/Linux/{UKI}")
            }));
            let files: Vec<String> = ranked(menu).into_iter().map(|entry| entry.file).collect();
            assert_eq!(
                files,
                [
                    ARMED,
                    "atomos_99991231t2359z+3-0.efi",
                    UKI,
                    "atomos_20261220t0053z.efi"
                ],
                "{release}"
            );
        }
    }

    /// A change to the laid-out laptop.
    type Spoil = fn(&Path);

    /// Each of `cases`, its spoil made, leaves the trial unmet, said so,
    /// and the ESP untouched.
    fn unmet(cases: &[(Spoil, &str)]) {
        for (spoil, said) in cases {
            let laptop = a_laptop();
            spoil(laptop.path());
            let left = entries(laptop.path());
            let record = armed(laptop.path());
            assert_eq!(record.verdict, Verdict::Unmet, "{said}: {record:?}");
            assert!(
                record.evidence[0].starts_with("no trial armed: "),
                "{record:?}"
            );
            assert!(record.evidence[0].contains(said), "{said}: {record:?}");
            assert_eq!(entries(laptop.path()), left, "{said}");
        }
    }

    /// Negative: each thing the trial needs of the firmware, missing,
    /// leaves it unmet and the ESP untouched -- never under Secure Boot,
    /// never from a counted boot, never where the restart goes elsewhere.
    #[test]
    fn a_trial_is_not_armed_where_the_firmware_forbids_it() {
        unmet(&[
            (
                |root| {
                    std::fs::remove_file(root.join(&format!("{EFIVARS}/{SECURE_BOOT}")[1..]))
                        .expect("removed");
                },
                "the firmware says no Secure Boot state",
            ),
            (
                |root| variable(root, SECURE_BOOT, &[1]),
                "Secure Boot is on",
            ),
            (|root| variable(root, SECURE_BOOT, &[]), "Secure Boot is on"),
            (
                |root| loader(root, "LoaderBootCountPath", "/loader/entries/x+2-1.conf"),
                "this boot is itself counted (/loader/entries/x+2-1.conf)",
            ),
            (
                |root| {
                    std::fs::remove_file(
                        root.join(&format!("{EFIVARS}/LoaderDevicePartUUID-{LOADER}")[1..]),
                    )
                    .expect("removed");
                },
                "the boot loader did not say the partition it started from",
            ),
            (
                |root| variable(root, &format!("BootNext-{GLOBAL}"), &[6, 0]),
                "the firmware starts Boot0006 next, not this boot's entry",
            ),
            (
                |root| variable(root, &format!("BootNext-{GLOBAL}"), &[]),
                "the firmware starts BootNext next",
            ),
            (
                |root| variable(root, &format!("BootOrder-{GLOBAL}"), &[6, 0, 3, 0]),
                "the firmware starts Boot0006 next",
            ),
            (
                |root| {
                    std::fs::remove_file(
                        root.join(&format!("{EFIVARS}/BootCurrent-{GLOBAL}")[1..]),
                    )
                    .expect("removed");
                },
                "the firmware starts Boot0003 next, not this boot's entry",
            ),
            (
                |root| {
                    std::fs::remove_file(root.join(&format!("{EFIVARS}/BootOrder-{GLOBAL}")[1..]))
                        .expect("removed");
                },
                "the firmware starts no entry of BootOrder next",
            ),
        ]);
    }

    /// Negative: each thing the trial needs of the disks, missing, leaves
    /// it unmet and the ESP untouched -- never another disk's ESP, never
    /// one a copy shares its PARTUUID with, never one mounted over.
    #[test]
    fn a_trial_is_not_armed_where_it_would_touch_another_disk() {
        unmet(&[
            (
                // A copy of the disk beside it carries the same PARTUUID.
                |root| {
                    put(
                        root,
                        "/run/udev/data/b259:9",
                        b"E:ID_PART_ENTRY_UUID=3B599EEF-711F-4E85-848C-AEAF99AFC259\n",
                    );
                },
                "udev knows 2 partitions by the boot loader's PARTUUID 3b599eef-711f-4e85-848c-aeaf99afc259, and not sda1 alone",
            ),
            (
                |root| {
                    std::fs::remove_file(root.join(&format!("{UDEV_DATA}/b{}", here(root))[1..]))
                        .expect("removed");
                },
                "udev knows 0 partitions by the boot loader's PARTUUID",
            ),
            (
                |root| loader(root, "LoaderDevicePartUUID", "1234"),
                "the partition the boot loader started from, 1234, is not among",
            ),
            (
                // The root read from a whole disk: that disk is the root's.
                |root| {
                    std::fs::remove_dir_all(root.join("sys/block/dm-0/slaves")).expect("removed");
                    put(root, "/sys/block/dm-0/slaves/sdb", b"");
                },
                "the boot loader's ESP is on sda, the running root on sdb",
            ),
            (
                |root| loader(root, "LoaderDevicePartUUID", "0000-NVME"),
                "the boot loader's ESP is on nvme0n1, the running root on sda",
            ),
            (
                |root| {
                    link(root, "/dev/disk/by-partuuid/0000-whole", "../../sda");
                    loader(root, "LoaderDevicePartUUID", "0000-WHOLE");
                },
                "the partition the boot loader started from, 0000-whole, is not among",
            ),
            (
                |root| std::fs::remove_file(root.join(&SDA1_DEV[1..])).expect("removed"),
                "the partition the boot loader started from, 3b599eef",
            ),
            (
                |root| mounted(root, "8:9"),
                "the boot loader's ESP, sda1, is not mounted, or something else is mounted over it",
            ),
            (
                // The table says the ESP is at /efi, but what the machine
                // finds there is another file system: mounted over it.
                |root| {
                    std::fs::remove_file(root.join(&format!("{UDEV_DATA}/b{}", here(root))[1..]))
                        .expect("removed");
                    known(root, "8:1");
                    put(root, SDA1_DEV, b"8:1\n");
                    mounted(root, "8:1");
                },
                "the boot loader's ESP, sda1, is not mounted, or something else is mounted over it",
            ),
            (
                |root| {
                    std::os::unix::fs::symlink("/proc", root.join("efi/loader")).expect("linked");
                },
                "/efi/loader is not on the boot loader's ESP: something is mounted there",
            ),
        ]);
    }

    /// Negative: each way the machine would not fall back to the version
    /// that runs now, or the entry could not be made, leaves the trial
    /// unmet and the ESP untouched.
    #[test]
    fn a_trial_is_not_armed_where_the_machine_would_not_fall_back_to_this_version() {
        unmet(&[
            (
                |root| variable(root, &format!("LoaderEntryDefault-{LOADER}"), &[0, 0]),
                "the boot loader is told what to start (LoaderEntryDefault)",
            ),
            (
                |root| variable(root, &format!("LoaderEntryOneShot-{LOADER}"), &[0, 0]),
                "the boot loader is told what to start (LoaderEntryOneShot)",
            ),
            (
                |root| {
                    put(
                        root,
                        "/efi/loader/loader.conf",
                        b"timeout 3\ndefault @saved\n",
                    );
                },
                "the boot loader is told what to start (default in /efi/loader/loader.conf)",
            ),
            (
                |root| listed(root, "LoaderEntries", &[LISTED[1], LISTED[0]]),
                "the boot loader's first entry is \"atomos_20261220t0053z.efi\", not the running \"atomos_20261222t0304z.efi\"",
            ),
            (
                |root| {
                    std::fs::remove_file(
                        root.join(&format!("{EFIVARS}/LoaderEntries-{LOADER}")[1..]),
                    )
                    .expect("removed");
                },
                "the boot loader's first entry is \"\", not the running",
            ),
            (
                |root| put(root, "/efi/EFI/Linux/atomos_20261223t0000z.efi", b"MZ"),
                "/efi/EFI/Linux/atomos_20261223t0000z.efi came onto the ESP after this boot",
            ),
            (
                |root| put(root, "/efi/loader/entries/other.conf", b""),
                "/efi/loader/entries/other.conf came onto the ESP after this boot",
            ),
            (
                |root| loader(root, "LoaderEntrySelected", "auto-reboot-to-firmware-setup"),
                "the boot loader started \"auto-reboot-to-firmware-setup\", no UKI",
            ),
            (
                |root| running(root, "NAME=x\nID=\n"),
                "the running UKI /efi/EFI/Linux/atomos_20261222t0304z.efi says no sort key",
            ),
            (
                |root| running(root, "NAME=x\n"),
                "says no sort key in its .osrel",
            ),
            (
                |root| {
                    put(
                        root,
                        "/efi/loader/entries/atomos-rollback-trial+0-1.conf",
                        b"",
                    );
                },
                "a trial from an earlier run is on the ESP: /efi/loader/entries/atomos-rollback-trial+0-1.conf",
            ),
            (
                |root| put(root, "/proc/cmdline", b"quiet\nroothash=a\n"),
                "the entry's options holds a line end",
            ),
        ]);
    }

    /// The root's disk and the running UKI's sort key, as the trial reads
    /// them.
    #[test]
    fn a_trial_reads_the_root_s_disk_and_the_running_uki_s_key_as_they_are_written() {
        // No root found at all is said so, never taken for the ESP's disk.
        let laptop = a_laptop();
        std::fs::remove_dir_all(laptop.path().join("sys/block/dm-0")).expect("removed");
        assert!(armed(laptop.path()).evidence[0].contains("the running root on no disk found"));
        // The UKI's ID, where it names no image ID, quoted as os-release
        // may quote it.
        let laptop = a_laptop();
        running(laptop.path(), "ID=\"atomos\"\n");
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let written = std::fs::read_to_string(laptop.path().join("efi/loader/entries").join(ARMED))
            .expect("written");
        assert!(written.contains("\nsort-key atomos\n"), "{written}");
        // Indented and single-quoted, as os-release(5) allows: the key
        // the UKI says, whatever it is, so that the trial ranks beside it.
        let laptop = a_laptop();
        running(laptop.path(), "ID=atomos\n  IMAGE_ID='laptop'  \n");
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let written = std::fs::read_to_string(laptop.path().join("efi/loader/entries").join(ARMED))
            .expect("written");
        assert!(written.contains("\nsort-key laptop\n"), "{written}");
    }

    /// Positive: a configuration that names no default, and an entry the
    /// loader listed under its name without its counter, leave the trial
    /// armed.
    #[test]
    fn a_trial_is_armed_beside_what_the_loader_listed_and_a_configuration_naming_no_default() {
        let laptop = a_laptop();
        put(
            laptop.path(),
            "/efi/loader/loader.conf",
            b"timeout 3\n#default x\n",
        );
        put(
            laptop.path(),
            "/efi/EFI/Linux/atomos_20261221t0000z+2-1.efi",
            b"MZ",
        );
        put(laptop.path(), "/efi/EFI/Linux/README", b"");
        let mut also = LISTED.to_vec();
        also.push("atomos_20261221t0000z.efi");
        listed(laptop.path(), "LoaderEntries", &also);
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    }

    /// An entry's identifier is its file name without its counter, as the
    /// loader lists it; a name with no counter is its own.
    #[test]
    fn an_entry_s_identifier_is_its_name_without_its_counter() {
        for (name, identifier) in [
            ("atomos_a+3-1.efi", "atomos_a.efi"),
            ("atomos_a+3.efi", "atomos_a.efi"),
            ("atomos_a.efi", "atomos_a.efi"),
            ("atomos_a+.efi", "atomos_a+.efi"),
            ("atomos_a+x.efi", "atomos_a+x.efi"),
            ("atomos_a+1-y.conf", "atomos_a+1-y.conf"),
            ("atomos_a+3-.conf", "atomos_a+3-.conf"),
            ("no-extension+1", "no-extension+1"),
        ] {
            assert_eq!(uncounted(name), identifier, "{name}");
        }
    }

    /// A device number is split as the kernel's `MAJOR` and `MINOR` split
    /// it, the large numbers' high bits included.
    #[test]
    fn a_device_number_is_its_major_and_minor() {
        assert_eq!(numbers(0x0801), (8, 1));
        // makedev(3) of major 0x1022 and minor 0xfff01: each one's high
        // bits apart from the other's.
        assert_eq!(numbers(0x1000_fff0_2201), (0x1022, 0xfff01));
    }

    /// An entry not written whole is taken away again; one written whole is
    /// kept.
    #[test]
    fn an_entry_not_written_whole_is_taken_away() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(ARMED);
        std::fs::write(&path, b"title A ver").expect("written");
        let failed = whole_or_none(&path, Err(std::io::Error::other("no space")));
        assert_eq!(
            failed.map_err(|why| why.to_string()),
            Err("no space".to_owned())
        );
        assert!(!path.exists());
        std::fs::write(&path, b"title").expect("written");
        assert!(whole_or_none(&path, Ok(())).is_ok());
        assert!(path.exists());
    }

    /// Verifies: REQ-FILE-1. Technique: fault injection -- a crash before
    /// each step of the trial entry's write, both stagings, through the
    /// replacement's `fault-injection`. Oracle: specification -- the entry
    /// is not there or there whole, a file left beside it is a whole copy
    /// under the replacement's own prefix, and the next write lays it whole
    /// where none is and refuses it where one is.
    #[test]
    fn a_power_cut_at_any_step_of_the_entry_s_write_leaves_no_entry_or_the_whole_one() {
        const WHOLE: &[u8] = b"title the whole entry\n";
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let directory = tempfile::tempdir().expect("a directory");
                let path = directory.path().join(ARMED);
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = durable(directory.path(), ARMED, WHOLE, &[]);
                drop((crash, staging));
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                let laid = std::fs::read(&path).ok();
                match (&first, &laid) {
                    (Err(_), None) => {}
                    (_, Some(laid)) => assert_eq!(laid, WHOLE, "{case}"),
                    (Ok(()), None) => panic!("{case}: an entry written and not laid"),
                }
                for entry in std::fs::read_dir(directory.path()).expect("listed") {
                    let entry = entry.expect("an entry");
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name != ARMED {
                        assert!(name.starts_with(ESP_STAGING), "{case}: {name}");
                        assert_eq!(std::fs::read(entry.path()).expect("read"), WHOLE, "{case}");
                    }
                }
                let next = durable(directory.path(), ARMED, b"title another\n", &[]);
                if laid.is_some() {
                    assert_eq!(
                        next.map_err(|why| why.kind()),
                        Err(std::io::ErrorKind::AlreadyExists),
                        "{case}"
                    );
                    assert_eq!(std::fs::read(&path).expect("read"), WHOLE, "{case}");
                } else {
                    next.expect("the next write");
                    assert_eq!(
                        std::fs::read(&path).expect("read"),
                        b"title another\n",
                        "{case}"
                    );
                }
            }
        }
    }

    /// A trial that could not be written, or whose line could not be read,
    /// is invalid: to be armed again.
    #[test]
    fn a_trial_that_cannot_be_written_is_invalid() {
        // What a guard reads, there and unreadable, refuses the trial.
        let laptop = a_laptop();
        put(
            laptop.path(),
            "/efi/loader/entries",
            b"a file where the directory goes",
        );
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains("/efi/loader/entries could not be read"),
            "{record:?}"
        );
        let laptop = a_laptop();
        std::fs::create_dir_all(laptop.path().join("efi/loader/loader.conf")).expect("made");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains("/efi/loader/loader.conf could not be read"),
            "{record:?}"
        );
        // A directory for the entries that cannot be made.
        let laptop = a_laptop();
        std::fs::create_dir_all(laptop.path().join("efi/loader")).expect("made");
        std::os::unix::fs::symlink("nowhere", laptop.path().join("efi/loader/entries"))
            .expect("linked");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(record.evidence[0].contains(
            "the trial's entry could not be written to /efi/loader/entries/atomos-rollback-trial+1.conf"
        ), "{record:?}");
        // A running UKI that cannot be read.
        let laptop = a_laptop();
        let uki = laptop.path().join("efi/EFI/Linux").join(UKI);
        std::fs::remove_file(&uki).expect("removed");
        std::fs::create_dir(&uki).expect("made");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains(&format!("/efi/EFI/Linux/{UKI} could not be read")),
            "{record:?}"
        );
        // And one that cannot be opened.
        std::fs::remove_dir(&uki).expect("removed");
        std::os::unix::fs::symlink("nowhere", &uki).expect("linked");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains(&format!("/efi/EFI/Linux/{UKI} could not be read")),
            "{record:?}"
        );
        let laptop = a_laptop();
        std::fs::remove_file(laptop.path().join("proc/cmdline")).expect("removed");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].contains("the kernel's command line could not be read"));
        let laptop = a_laptop();
        std::fs::remove_file(Machine::under(laptop.path()).path(atomos_mounts::MOUNTINFO))
            .expect("removed");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].contains("the machine's mount table could not be read"));
    }

    /// Positive: the trial counted off once, the machine back on the UKI it
    /// named, uncounted -- held, and the trial taken away.
    #[test]
    fn a_trial_started_once_that_fell_back_holds_and_is_taken_away() {
        let laptop = a_laptop();
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let entries_at = laptop.path().join("efi/loader/entries");
        moved(
            Name::path(&entries_at.join(ARMED)),
            Name::path(&entries_at.join(SPENT)),
            Existing::Refused,
        )
        .expect("counted off");
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, "rollback");
        assert_eq!(record.measures[0].name, "tries-done");
        assert_eq!(record.measures[0].value, 1);
        assert_eq!(
            record.evidence,
            [
                "atomos-rollback-trial+0-1.conf: systemd-boot started the trial once and counted it off",
                "the machine came back on atomos_20261222t0304z.efi, the UKI the trial named",
                "/efi/loader/entries/atomos-rollback-trial+0-1.conf taken away",
            ]
        );
        assert_eq!(entries(laptop.path()), Vec::<String>::new());
    }

    /// Negative: every way the restart was not the fallback fails, and the
    /// trial is taken away all the same.
    #[test]
    fn a_trial_that_did_not_fall_back_fails_and_is_taken_away() {
        // Never started: its try is still there.
        let laptop = a_laptop();
        armed(laptop.path());
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].contains("never started the trial"),
            "{record:?}"
        );
        assert_eq!(entries(laptop.path()), Vec::<String>::new());
        // The trial came up: the boot is counted, and on another UKI.
        let laptop = a_laptop();
        put(
            laptop.path(),
            &format!("/efi/loader/entries/{SPENT}"),
            b"efi /EFI/Linux/atomos_20261222t0304z.efi\n",
        );
        loader(
            laptop.path(),
            "LoaderBootCountPath",
            "/loader/entries/atomos-rollback-trial+0-1.conf",
        );
        loader(
            laptop.path(),
            "LoaderEntrySelected",
            "atomos-rollback-trial",
        );
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].starts_with("this boot is counted ("),
            "{record:?}"
        );
        assert!(
            record.evidence[2].contains("came back on \"atomos-rollback-trial\", not on"),
            "{record:?}"
        );
        // Counted twice, two trials, none.
        let laptop = a_laptop();
        put(
            laptop.path(),
            "/efi/loader/entries/atomos-rollback-trial+0-2.conf",
            b"",
        );
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].contains("counted Some((0, 2)), not once"),
            "{record:?}"
        );
        assert_eq!(record.measures[0].value, 2);
        let laptop = a_laptop();
        put(
            laptop.path(),
            "/efi/loader/entries/atomos-rollback-trial+1.conf",
            b"",
        );
        put(
            laptop.path(),
            "/efi/loader/entries/atomos-rollback-trial.conf",
            b"",
        );
        put(laptop.path(), "/efi/loader/entries/other.conf", b"");
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].starts_with("2 trials are on the ESP: "),
            "{record:?}"
        );
        assert_eq!(entries(laptop.path()), ["other.conf"]);
        let laptop = a_laptop();
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence[0].starts_with("no trial is on the ESP"),
            "{record:?}"
        );
        // A trial that cannot be taken away fails, said.
        let laptop = a_laptop();
        std::fs::create_dir_all(laptop.path().join("efi/loader/entries").join(SPENT))
            .expect("made");
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .last()
                .is_some_and(|said| said.contains("could not be taken away")),
            "{record:?}"
        );
        // No ESP to look on: nothing can be judged, and the trial may be
        // left, said so.
        let laptop = a_laptop();
        mounted(laptop.path(), "8:9");
        let record = judgement(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence[0].starts_with(
            "the trial cannot be judged, and if one was armed its entry may still be on the ESP: "
        ));
    }

    #[test]
    fn a_trial_s_counter_is_read_as_systemd_boot_writes_it() {
        assert_eq!(counter(ARMED), Some((1, 0)));
        assert_eq!(counter(SPENT), Some((0, 1)));
        assert_eq!(counter("atomos-rollback-trial+3-12.conf"), Some((3, 12)));
        for none in [
            "atomos-rollback-trial.conf",
            "atomos-rollback-trial+x.conf",
            "atomos-rollback-trial+1-y.conf",
            "other+1.conf",
            "atomos-rollback-trial+1",
        ] {
            assert_eq!(counter(none), None, "{none}");
        }
    }
}
