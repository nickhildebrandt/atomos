// SPDX-License-Identifier: Apache-2.0

//! `rollback-trial` and `rollback`: a version that cannot start, put on
//! trial through the machine's own boot counting, falls back by itself to
//! the version the machine runs (Q-320: the previous boot image "booted
//! automatically when the new one does not come up"; roadmap M9.19's
//! fallback, M22.33; decision 0263). They are the two halves of `cargo
//! xtask machine restart --rollback`, which restarts the machine between
//! them.
//!
//! **The trial** (`rollback-trial`) writes one Boot Loader Specification
//! entry, [`TEMPLATE`], onto the ESP the boot loader started from, with
//! one try ([`ARMED`]): the UKI the running version's entry starts, with
//! the image's own command line and one parameter more,
//! `atomos.rollback-trial`. The boot loader is told to start it the next
//! time alone (`LoaderEntryOneShot`, [`TRIAL_ID`]), whatever its `default`
//! names, and counts its try off before. With Secure Boot off the stub hands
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
//!   `loader.conf` but one that takes every version's system entry and no
//!   Setup entry, as atomos's own does ([`atomos_image::entries::unpinned`]),
//!   so the first of them), the first of the
//!   entries it listed this boot
//!   (`LoaderEntries`, in the order of its menu) is the running entry --
//!   the version's system entry in `loader/entries/`, which names its UKI
//!   on its `efi` line (roadmap M8.32) -- and no entry, nor a UKI that is
//!   one of its own, came onto the ESP since.
//! - No trial is left from an earlier run.
//! - What it reads to know this, it reads: a directory or file that is
//!   there and cannot be read refuses the trial.
//!
//! The entry is written first, then the one-shot: where the firmware does
//! not take the variable, the entry is taken away again and nothing is
//! armed. systemd-boot spends the variable as it starts the trial; one
//! left by a restart that did not come to it names an entry the judgement
//! took away, and the boot loader starts its default.
//!
//! An XBOOTLDR partition's entries are not looked at: atomos keeps its
//! UKIs on the ESP, and its images have none.
//!
//! **The judgement** (`rollback`), after the restart: the machine runs an
//! uncounted boot of an entry that starts the UKI the trial named, and the
//! trial's entry was counted off once ([`SPENT`]). The entry is taken away, whatever was
//! found.

use std::io::Write as _;
use std::path::Path;

use atomos_syscall_process::kept::ESP_STAGING;
use atomos_syscall_process::replacement::{
    Attributes, Existing, Name, Replacement, Unflushed, directory_synced,
};
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{EFIVARS, Value, Variables};

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The trial's word.
pub const TRIAL_CLAIM: &str = "rollback-trial";

/// The judgement's word.
pub const CLAIM: &str = "rollback";

/// What both trace to.
pub const REQUIREMENTS: [&str; 5] = ["Q-320", "M9.19", "0102", "M22.33", "0263"];

/// The trial's entry, its sort key -- the running entry's -- UKI and the
/// image's command line to be filled in. The QEMU test that proves the mechanism reads the same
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

/// The trial's entry as systemd-boot names it, its counter taken off: the
/// entry `LoaderEntryOneShot` names ([`Variable::LOADER_ENTRY_ONE_SHOT`]).
pub const TRIAL_ID: &str = "atomos-rollback-trial.conf";

/// What the trial's entry is given: the mode the ESP's mount gives, as a
/// new file of the writer's is made -- FAT keeps no mode of its own, and
/// its driver refuses one set that it cannot show (CONTRIBUTING.md §5d rule
/// 52).
const ENTRY_ATTRIBUTES: Attributes = Attributes::masked(0o666);

/// Where systemd-boot finds UKIs that are entries of their own (Type #2):
/// atomos keeps none there -- its UKIs lie under `EFI/atomos/`, started by
/// its entries -- and one that came there is an entry the loader did not
/// list.
pub const TYPE_2_ENTRIES: &str = "EFI/Linux";

/// The kernel's command line, the image's own once the machine started
/// (atomos-init holds it to the image's).
pub const COMMAND_LINE: &str = "/proc/cmdline";

/// The boot loader's own configuration on its ESP.
pub const LOADER_CONF: &str = "loader/loader.conf";

atomos_error::error! {
    /// Why a trial was not armed.
    #[derive(Debug)]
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
        /// The ESP the loader started from is not known: not said, on no
        /// partition, on no disk the running root is read from, or on two
        /// there -- the trial is written only to the disk the machine runs
        /// from.
        #[error(transparent)]
        Started(#[from] atomos_hardware::esp::Unknown),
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
            /// The running entry.
            running: String,
        },
        /// The firmware starts another entry next.
        #[error(
            "the firmware starts {0} next, not this boot's entry: the restart would not come to this boot loader"
        )]
        NextBoot(String),
        /// The loader's PARTUUID is not one partition's alone: another disk
        /// carries it too.
        #[error(
            "udev knows {count} partitions by the boot loader's PARTUUID {uuid}, and not {partition} alone: which disk it started from is not known"
        )]
        Ambiguous {
            /// The PARTUUID.
            uuid: String,
            /// How many partitions udev knows by it.
            count: usize,
            /// The partition on the disk the running root is read from.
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
        /// The running entry is none of the ESP's entries that starts a UKI.
        #[error(
            "the boot loader started {0:?}, no entry of the ESP's {ENTRIES} that starts a UKI on its efi line"
        )]
        Uki(String),
        /// A trial is left.
        #[error(
            "a trial from an earlier run is on the ESP: {0}; `rollback` judges it and takes it away"
        )]
        Left(String),
        /// The running entry names no sort key.
        #[error("{0} names no sort-key to sort the trial by")]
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
        /// The boot loader could not be told to start the trial next.
        #[error(
            "the boot loader could not be told to start the trial next ({0}); its entry is taken away again"
        )]
        Unnamed(String, #[source] atomos_uefi_variables::Error),
        /// Somebody named the boot loader's next start while the trial was
        /// written.
        #[error(
            "the boot loader was told meanwhile to start another entry next ({0}), which is left; the trial's entry is taken away again"
        )]
        Raced(String),
    }
}

impl Unarmed {
    /// A trial not written for want of what it needs is unmet; one whose
    /// writing failed is invalid, to be made again.
    const fn verdict(&self) -> Verdict {
        match self {
            Self::CommandLine(_)
            | Self::Mounts(_)
            | Self::Unreadable(..)
            | Self::Unwritten(..)
            | Self::Unnamed(..)
            | Self::Raced(_) => Verdict::Invalid,
            _ => Verdict::Unmet,
        }
    }
}

/// The data of the firmware's `variable`, by the one reader of them:
/// none where it is not there or does not read.
fn variable(machine: &Machine, variable: &Variable) -> Option<Vec<u8>> {
    Variables::at(machine.path(EFIVARS))
        .read(variable)
        .ok()
        .flatten()
        .map(Value::into_data)
}

/// The boot loader's `variable`, UTF-16 texts each ended by a zero, read.
fn loader_texts(machine: &Machine, variable: &Variable) -> Option<Vec<String>> {
    let bytes = self::variable(machine, variable)?;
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

/// The boot loader's `variable`, a UTF-16 text, read.
fn loader_text(machine: &Machine, variable: &Variable) -> Option<String> {
    loader_texts(machine, variable).map(|texts| texts.into_iter().next().unwrap_or_default())
}

/// The path of the entry the loader counts this boot by, where it does.
fn counted(machine: &Machine) -> Option<String> {
    loader_text(machine, &Variable::LOADER_BOOT_COUNT_PATH)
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

/// The ESP the loader started from, as the machine mounts it: the one
/// carrier of its PARTUUID on the disk the running root is read from, by
/// the one judgement the test daemon's claim of the machine's ID holds a
/// machine to too ([`atomos_hardware::esp::started`]), and no other
/// partition carrying it -- never one a copy of the disk shares the
/// PARTUUID with.
fn esp(machine: &Machine) -> Result<Esp, Unarmed> {
    let started = atomos_hardware::esp::started(&machine.path("/"))?;
    if !started.others.is_empty() {
        return Err(Unarmed::Ambiguous {
            uuid: started.uuid,
            count: 1 + started.others.len(),
            partition: started.partition,
        });
    }
    let device = started.device;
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
        .ok_or(Unarmed::Unmounted(started.partition))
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
    let global = |global: &Variable| variable(machine, global);
    if let Some(next) = global(&Variable::BOOT_NEXT) {
        return Err(Unarmed::NextBoot(
            boot_entry(&next).unwrap_or_else(|| "BootNext".to_owned()),
        ));
    }
    let current = global(&Variable::BOOT_CURRENT)
        .as_deref()
        .and_then(boot_entry);
    let first = global(&Variable::BOOT_ORDER)
        .as_deref()
        .and_then(boot_entry);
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
/// running entry, `running` as the loader names it: the loader told to
/// start nothing in particular, the running entry first of the entries it
/// listed this boot, and nothing come onto the ESP since.
fn falls_back_to_running(machine: &Machine, esp: &Esp, running: &str) -> Result<(), Unarmed> {
    for told in [
        Variable::LOADER_ENTRY_DEFAULT,
        Variable::LOADER_ENTRY_ONE_SHOT,
    ] {
        if variable(machine, &told).is_some() {
            return Err(Unarmed::Chosen(told.name().to_string()));
        }
    }
    let conf = esp.at(LOADER_CONF);
    let configured = match std::fs::read(machine.path(&conf)) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        other => other.map_err(|why| Unarmed::Unreadable(conf.clone(), why))?,
    };
    // Its last `default`, as systemd-boot reads it -- the one reader of the
    // Boot Loader Specification's lines -- judged by the one judge of a
    // pin: every version's system entry and no Setup entry.
    let default = atomos_image::boot_entries::value(&configured, "default");
    if let Some(default) = default.filter(|default| !atomos_image::entries::unpinned(default)) {
        return Err(Unarmed::Chosen(format!("default {default:?} in {conf}")));
    }
    let listed = loader_texts(machine, &Variable::LOADER_ENTRIES).unwrap_or_default();
    match listed.first() {
        Some(first) if first.eq_ignore_ascii_case(running) => {}
        first => {
            return Err(Unarmed::First {
                first: first.cloned().unwrap_or_default(),
                running: running.to_owned(),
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
    let mut found = present(esp.at(TYPE_2_ENTRIES), "efi")?;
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

/// The entry this boot started, as the trial copies it.
#[derive(Debug)]
struct Running {
    /// Its identifier, as the loader names it (`LoaderEntrySelected`).
    entry: String,
    /// The UKI its `efi` line starts (`/EFI/atomos/atomos_<version>.efi`).
    uki: String,
    /// Its sort key.
    sort_key: String,
}

/// The file of the ESP's entries at `entries` (absolute) whose identifier
/// is `identifier` -- its name without its counter, in any case, as the
/// loader names it -- with its text: none where no `.conf` there is it.
fn entry_named(
    machine: &Machine,
    entries: &str,
    identifier: &str,
) -> Result<Option<(String, String)>, Unarmed> {
    let Some(name) = listing(machine, entries)?.into_iter().find(|name| {
        Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("conf"))
            && uncounted(name).eq_ignore_ascii_case(identifier)
    }) else {
        return Ok(None);
    };
    let path = format!("{entries}/{name}");
    let text = std::fs::read_to_string(machine.path(&path))
        .map_err(|why| Unarmed::Unreadable(path.clone(), why))?;
    Ok(Some((path, text)))
}

/// The entry this boot started: the one of the ESP's entries the loader
/// says it selected, the UKI its `efi` line starts, and its sort key.
fn running(machine: &Machine, esp: &Esp) -> Result<Running, Unarmed> {
    let selected = loader_text(machine, &Variable::LOADER_ENTRY_SELECTED).unwrap_or_default();
    let Some((path, text)) = entry_named(machine, &esp.at(ENTRIES), &selected)? else {
        return Err(Unarmed::Uki(selected));
    };
    let uki = value_of(&text, "efi").ok_or_else(|| Unarmed::Uki(selected.clone()))?;
    let sort_key = value_of(&text, "sort-key").ok_or(Unarmed::SortKey(path))?;
    Ok(Running {
        entry: selected,
        uki,
        sort_key,
    })
}

/// The value of `key` in an entry's text, as systemd-boot reads it -- its
/// last line that assigns it ([`atomos_image::boot_entries::value`], the
/// one reader of those lines); none where it is empty.
fn value_of(text: &str, key: &str) -> Option<String> {
    atomos_image::boot_entries::value(text.as_bytes(), key).filter(|value| !value.is_empty())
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
        Replacement::beside_with_prefix(&path, ENTRY_ATTRIBUTES, Existing::Refused, ESP_STAGING)?;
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
    match variable(machine, &Variable::SECURE_BOOT) {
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
    // Nothing read from, or written to, what is mounted over the ESP: the
    // running entry is read from where the trial goes.
    let loader = esp.at("loader");
    let places = [loader.as_str(), entries.as_str()];
    if let Some(covered) = places.iter().find(|place| !esp.holds(machine, place)) {
        return Err(Unarmed::Covered((*covered).to_owned()));
    }
    if let Some(left) = trials(&listing(machine, &entries)?).first() {
        return Err(Unarmed::Left(format!("{entries}/{left}")));
    }
    let running = running(machine, &esp)?;
    falls_back_to_running(machine, &esp, &running.entry)?;
    let options = machine
        .text(COMMAND_LINE)
        .map_err(Unarmed::CommandLine)?
        .trim()
        .to_owned();
    let written = entry(&running.sort_key, &running.uki, &options)?;
    let path = format!("{entries}/{ARMED}");
    let unwritten = |source| Unarmed::Unwritten(path.clone(), source);
    // There: the running entry was read from it.
    let directory = machine.path(&entries);
    durable(
        &directory,
        ARMED,
        written.as_bytes(),
        &[&machine.path(&loader), &machine.path(&esp.point)],
    )
    .map_err(unwritten)?;
    named_next(machine).inspect_err(|_| {
        let _taken_away = taken_away(&directory, ARMED);
    })?;
    Ok((path, running.uki))
}

/// The trial named the boot loader's next start alone:
/// `LoaderEntryOneShot` made new among the machine's firmware variables,
/// holding [`TRIAL_ID`] as systemd-boot's text, by the one writer of them
/// ([`Variables::make`]). Its path is said where it fails, or where
/// somebody named the next start since [`falls_back_to_running`] looked,
/// whose choice is left.
fn named_next(machine: &Machine) -> Result<(), Unarmed> {
    let one_shot = &Variable::LOADER_ENTRY_ONE_SHOT;
    let variable = format!("{EFIVARS}/{}", one_shot.file_name());
    let value = Value::text_of(
        atomos_uefi_variables::Attributes::PERSISTENT_RUNTIME,
        TRIAL_ID,
    );
    // Not spent: systemd-boot spends it as it starts the trial.
    match Variables::at(machine.path(EFIVARS)).make(one_shot, value.attributes(), value.data()) {
        Ok(Some(_made)) => Ok(()),
        Ok(None) => Err(Unarmed::Raced(variable)),
        Err(why) => Err(Unarmed::Unnamed(variable, why)),
    }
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
                format!(
                    "the machine is to restart: systemd-boot starts the trial once, as {} names it, counted, and the version that runs now after it",
                    Variable::LOADER_ENTRY_ONE_SHOT.name()
                ),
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

/// What one trial entry, `name` with its text `text`, says of the restart
/// that came back on the entry `selected`, which starts the UKI `started`
/// where it is one of the ESP's entries: whether it is the fallback, and
/// why.
fn spent(name: &str, text: &str, (selected, started): (&str, Option<&str>)) -> (bool, Vec<String>) {
    let uki = value_of(text, "efi").unwrap_or_default();
    let came_back =
        !uki.is_empty() && started.is_some_and(|started| started.eq_ignore_ascii_case(&uki));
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
        format!("the machine came back on {selected}, which starts {uki}, the UKI the trial named")
    } else {
        format!(
            "the machine came back on {selected:?}, not on an entry that starts {uki:?}, the UKI the trial named"
        )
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
    let selected = loader_text(machine, &Variable::LOADER_ENTRY_SELECTED).unwrap_or_default();
    let started = entry_named(machine, &entries, &selected)
        .ok()
        .flatten()
        .and_then(|(_, text)| value_of(&text, "efi"));
    let fell_back = match &found[..] {
        [name] => {
            let text = machine
                .text(&format!("{entries}/{name}"))
                .unwrap_or_default();
            let (fell_back, said) = spent(name, &text, (&selected, started.as_deref()));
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

    use atomos_image::disk;
    use atomos_image::entries::{DEFAULT, Kind, Version};
    use atomos_syscall_process::kept::ESP_STAGING;
    use atomos_syscall_process::replacement::{Existing, Name, Step, injected, moved};

    use super::{
        ARMED, ENTRIES, SPENT, TEMPLATE, TRIAL_ID, counter, durable, judged, numbers, trial,
        uncounted, whole_or_none,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Record, Verdict};

    /// Where udev records what it knows of each block device,
    /// `b<major>:<minor>`.
    const UDEV_DATA: &str = "/run/udev/data";

    /// Where the kernel keeps the ESP, `sda1`.
    const SDA1: &str = "../../devices/pci0000:00/usb4/host0/block/sda/sda1";

    /// Where the kernel shows the firmware's variables.
    const EFIVARS: &str = "/sys/firmware/efi/efivars";

    /// The vendor of the boot loader's variables (the Boot Loader
    /// Interface).
    const LOADER: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

    /// The vendor of the firmware's own variables (UEFI's global
    /// variables).
    const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

    /// The firmware's Secure Boot state.
    const SECURE_BOOT: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

    /// The boot loader's variable that names the entry it starts the next
    /// time alone, which it spends as it starts it.
    const ONE_SHOT: &str = "LoaderEntryOneShot";

    /// The partition the loader started from, as the firmware names it.
    const PARTITION: &str = "3B599EEF-711F-4E85-848C-AEAF99AFC259";

    /// The running version's system entry, its name on the ESP.
    const ENTRY: &str = "atomos_20261222t0304z.conf";

    /// The UKI it starts.
    const UKI: &str = "/EFI/ATOMOS/atomos_20261222t0304z.efi";

    /// Where the kernel says the ESP's device numbers.
    const SDA1_DEV: &str = "/sys/devices/pci0000:00/usb4/host0/block/sda/sda1/dev";

    fn put(root: &Path, absolute: &str, contents: &[u8]) {
        let path = root.join(absolute.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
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

    /// The entries systemd-boot listed on the laptop, in its menu's order:
    /// the versions' system entries, newest first, then their Setup's.
    const LISTED: [&str; 5] = [
        "atomos_20261222t0304z.conf",
        "atomos_20261220t0053z.conf",
        "atomos_20261222t0304z-setup.conf",
        "atomos_20261220t0053z-setup.conf",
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
    /// disk's ESP beside it, two versions, each its UKI and its two entries,
    /// the newer's system entry selected, and the `default` atomos writes
    /// into loader.conf.
    fn a_laptop() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        variable(root, SECURE_BOOT, &[0]);
        loader(root, "LoaderDevicePartUUID", PARTITION);
        loader(root, "LoaderEntrySelected", &ENTRY.to_ascii_lowercase());
        for name in ["sda", "sda1", "sda5", "sda6"] {
            block(root, "sda", name, "pci0000:00/usb4/host0");
        }
        block(root, "nvme0n1", "nvme0n1p1", "pci0000:00/nvme");
        put(root, SDA1_DEV, here(root).as_bytes());
        link(root, &format!("/sys/dev/block/{}", here(root)), SDA1);
        // The internal disk's ESP, as udev knows it.
        link(
            root,
            "/sys/dev/block/259:1",
            "../../devices/pci0000:00/nvme/block/nvme0n1/nvme0n1p1",
        );
        put(
            root,
            &format!("{UDEV_DATA}/b259:1"),
            b"E:ID_PART_ENTRY_UUID=0000-nvme\n",
        );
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
        for version in ["20261222t0304z", "20261220t0053z"] {
            let version = Version::new(version).expect("a version");
            put(
                root,
                &format!("/efi/{}", disk::boot_image(version.as_str())),
                b"MZ",
            );
            for kind in [Kind::System, Kind::Setup] {
                put(
                    root,
                    &format!("/efi/{}", atomos_image::entries::path(version, kind)),
                    atomos_image::entries::installed(version, kind).as_bytes(),
                );
            }
        }
        put(
            root,
            &format!("/efi/{}", atomos_image::entries::LOADER_CONF),
            atomos_image::entries::loader_conf().as_bytes(),
        );
        put(
            root,
            "/usr/lib/os-release",
            b"NAME=\"atomos\"\nID=atomos\nIMAGE_ID=laptop\n",
        );
        put(root, "/proc/cmdline", b"lockdown=integrity roothash=aaaa\n");
        directory
    }

    fn armed(root: &Path) -> Record {
        trial(&Machine::under(root), &Settings::default())
    }

    fn judgement(root: &Path) -> Record {
        judged(&Machine::under(root), &Settings::default())
    }

    /// The trial's entries on the ESP, beside the versions'.
    fn entries(root: &Path) -> Vec<String> {
        Machine::under(root)
            .names("/efi/loader/entries")
            .into_iter()
            .filter(|name| !name.starts_with("atomos_"))
            .collect()
    }

    /// Positive: the trial is the UKI the running entry starts, with the
    /// image's line and one parameter more, sorted by the running entry's
    /// key, one try counted, and named the loader's next start alone
    /// (`LoaderEntryOneShot`) -- on the loader's own ESP, whose loader.conf
    /// names atomos's default.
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
             efi /EFI/ATOMOS/atomos_20261222t0304z.efi\n\
             options lockdown=integrity roothash=aaaa atomos.rollback-trial\n"
        );
        assert!(TEMPLATE.ends_with("atomos.rollback-trial\n"));
        // Named the loader's next start alone, whatever its default: the
        // attributes, then the entry's ID in UTF-16 ended by a nought.
        let mut named = vec![7, 0, 0, 0];
        for unit in "atomos-rollback-trial.conf\0".encode_utf16() {
            named.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            std::fs::read(
                laptop
                    .path()
                    .join(&format!("{EFIVARS}/{ONE_SHOT}-{LOADER}")[1..])
            )
            .expect("named"),
            named
        );
        assert_eq!(uncounted(ARMED), TRIAL_ID);
        assert!(record.evidence[0].starts_with(
            "armed: /efi/loader/entries/atomos-rollback-trial+1.conf, one try of /EFI/ATOMOS/atomos_20261222t0304z.efi"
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
        // By the one model of systemd-boot 257's order and choice: the
        // trial's entry, as armed, is the one LoaderEntryOneShot names, and
        // ranks above every version's entries by its version; spent, the
        // loader's default -- atomos's, every version's system entry --
        // starts the running version's system entry again, never a Setup
        // entry and never the trial.
        use atomos_image::boot_entries::{of_conf, ranked, started};
        let laptop = a_laptop();
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let esp = laptop.path().join("efi");
        let menu = |esp: &Path| {
            let mut found: Vec<_> = std::fs::read_dir(esp.join(ENTRIES))
                .expect("the entries")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .into_string()
                        .expect("a name")
                })
                .collect();
            found.sort();
            ranked(
                found
                    .iter()
                    .filter_map(|file| {
                        let text = std::fs::read(esp.join(ENTRIES).join(file)).expect("read");
                        of_conf(file, &text, |program| {
                            esp.join(program.trim_start_matches('/')).is_file()
                        })
                    })
                    .collect(),
            )
        };
        let armed_menu = menu(&esp);
        assert_eq!(armed_menu[0].file, ARMED);
        let named = started(&armed_menu, Some(TRIAL_ID), |_, _| false)
            .expect("no tie")
            .expect("an entry");
        assert_eq!(named.file, ARMED);
        moved(
            Name::path(&esp.join(ENTRIES).join(ARMED)),
            Name::path(&esp.join(ENTRIES).join(SPENT)),
            Existing::Refused,
        )
        .expect("counted off");
        let spent_menu = menu(&esp);
        let fallen_back = started(&spent_menu, Some(DEFAULT), |_, _| false)
            .expect("no tie")
            .expect("an entry");
        assert_eq!(fallen_back.file, ENTRY);
        assert_eq!(
            spent_menu.last().map(|entry| entry.file.as_str()),
            Some(SPENT)
        );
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
                "the partition the boot loader started from, 3b599eef-711f-4e85-848c-aeaf99afc259, \
                 is not among the machine's partitions",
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
                // The whole disk udev knows by the PARTUUID: no partition.
                |root| {
                    put(
                        root,
                        &format!("{UDEV_DATA}/b8:0"),
                        b"E:ID_PART_ENTRY_UUID=0000-whole\n",
                    );
                    link(
                        root,
                        "/sys/dev/block/8:0",
                        "../../devices/pci0000:00/usb4/host0/block/sda",
                    );
                    loader(root, "LoaderDevicePartUUID", "0000-WHOLE");
                },
                "the boot loader's ESP is on b8:0, the running root on sda",
            ),
            (
                // A record of udev's the kernel shows no device for.
                |root| {
                    std::fs::remove_file(root.join(&format!("/sys/dev/block/{}", here(root))[1..]))
                        .expect("removed");
                },
                "the boot loader's ESP is on b",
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
                    link(root, "/sys/dev/block/8:1", SDA1);
                    mounted(root, "8:1");
                },
                "the boot loader's ESP, sda1, is not mounted, or something else is mounted over it",
            ),
            (
                |root| {
                    std::fs::remove_dir_all(root.join("efi/loader")).expect("taken away");
                    std::os::unix::fs::symlink("/proc", root.join("efi/loader")).expect("linked");
                },
                "/efi/loader is not on the boot loader's ESP: something is mounted there",
            ),
        ]);
    }

    /// Negative: a `default` in loader.conf that pins -- alone, or after
    /// atomos's, as the last is read; `*`, which takes Setup's entries too
    /// (review of setupentrylay, finding 1) -- leaves the trial unmet: the
    /// machine would fall back to what it names.
    #[test]
    fn a_trial_is_not_armed_where_loader_conf_names_another_default() {
        unmet(&[
            (
                |root| put(root, "/efi/loader/loader.conf", b"default *\n"),
                "the boot loader is told what to start (default \"*\" in /efi/loader/loader.conf)",
            ),
            (
                |root| {
                    put(
                        root,
                        "/efi/loader/loader.conf",
                        b"timeout 3\ndefault @saved\n",
                    );
                },
                "the boot loader is told what to start (default \"@saved\" in /efi/loader/loader.conf)",
            ),
            (
                // atomos's own, and another after it: the last is read.
                |root| {
                    put(
                        root,
                        "/efi/loader/loader.conf",
                        format!("default {DEFAULT}\ndefault atomos_*\n").as_bytes(),
                    );
                },
                "the boot loader is told what to start (default \"atomos_*\" in /efi/loader/loader.conf)",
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
                |root| listed(root, "LoaderEntries", &[LISTED[1], LISTED[0]]),
                "the boot loader's first entry is \"atomos_20261220t0053z.conf\", not the running \"atomos_20261222t0304z.conf\"",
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
                // A newer version put in place since: the next start's.
                |root| {
                    put(
                        root,
                        "/efi/loader/entries/atomos_20261223t0000z+3-0.conf",
                        b"",
                    );
                },
                "/efi/loader/entries/atomos_20261223t0000z+3-0.conf came onto the ESP after this boot",
            ),
            (
                |root| loader(root, "LoaderEntrySelected", "auto-reboot-to-firmware-setup"),
                "the boot loader started \"auto-reboot-to-firmware-setup\", no entry",
            ),
            (
                // The UKI it started, not one of the ESP's entries.
                |root| loader(root, "LoaderEntrySelected", "atomos_20261222t0304z.efi"),
                "the boot loader started \"atomos_20261222t0304z.efi\", no entry",
            ),
            (
                |root| {
                    put(
                        root,
                        &format!("/efi/loader/entries/{ENTRY}"),
                        b"title atomos\nsort-key atomos\n",
                    );
                },
                "the boot loader started \"atomos_20261222t0304z.conf\", no entry",
            ),
            (
                |root| {
                    put(
                        root,
                        &format!("/efi/loader/entries/{ENTRY}"),
                        format!("title atomos\nsort-key \nefi {UKI}\n").as_bytes(),
                    );
                },
                "/efi/loader/entries/atomos_20261222t0304z.conf names no sort-key",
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

    /// The root's disk and the running entry's sort key and UKI, as the
    /// trial reads them.
    #[test]
    fn a_trial_reads_the_root_s_disk_and_the_running_entry_as_they_are_written() {
        // No root found at all is said so, never taken for the ESP's disk.
        let laptop = a_laptop();
        std::fs::remove_dir_all(laptop.path().join("sys/block/dm-0")).expect("removed");
        assert!(armed(laptop.path()).evidence[0].contains("the running root on no disk found"));
        // Indented, by tabs, as systemd-boot reads a line; under its count,
        // in other case than the loader names it.
        let laptop = a_laptop();
        std::fs::remove_file(laptop.path().join("efi/loader/entries").join(ENTRY))
            .expect("taken away");
        put(
            laptop.path(),
            "/efi/loader/entries/ATOMOS_20261222T0304Z+2-0.CONF",
            format!("title atomos\n  sort-key\tlaptop  \nefi\t{UKI}\n").as_bytes(),
        );
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let written = std::fs::read_to_string(laptop.path().join("efi/loader/entries").join(ARMED))
            .expect("written");
        assert!(written.contains("\nsort-key laptop\n"), "{written}");
        assert!(written.contains(&format!("\nefi {UKI}\n")), "{written}");
        // Two `efi` lines and two sort keys: the last of each is the one
        // systemd-boot starts by and ranks by, and so the trial's.
        let laptop = a_laptop();
        std::fs::remove_file(laptop.path().join("efi/loader/entries").join(ENTRY))
            .expect("taken away");
        put(
            laptop.path(),
            "/efi/loader/entries/atomos_20261222t0304z+2-0.conf",
            format!(
                "title atomos\nsort-key first\nefi /EFI/ATOMOS/other.efi\nsort-key atomos\nefi {UKI}\n"
            )
            .as_bytes(),
        );
        assert_eq!(armed(laptop.path()).verdict, Verdict::Held);
        let written = std::fs::read_to_string(laptop.path().join("efi/loader/entries").join(ARMED))
            .expect("written");
        assert!(written.contains("\nsort-key atomos\n"), "{written}");
        assert!(written.contains(&format!("\nefi {UKI}\n")), "{written}");
        assert!(!written.contains("other.efi"), "{written}");
    }

    /// Positive: a `default` that takes every version's system entry and no
    /// Setup entry, as systemd-boot reads the line -- a tab before it,
    /// quoted, in capitals, which systemd-boot folds -- leaves the trial
    /// armed, as the writer and the claim `updates:unpinned` judge it
    /// (review of setupentrylay, findings 1 and 4). Oracle:
    /// `atomos_image::entries::unpinned` and `boot_entries::value`.
    #[test]
    fn a_trial_is_armed_where_loader_conf_s_default_leaves_the_choice_to_the_versions() {
        for conf in [
            "default\tATOMOS_*[0-9]Z.CONF\n",
            "default \"atomos_*z.conf\"\n",
            "default @saved\ndefault atomos_????????t????z.conf\n",
        ] {
            let laptop = a_laptop();
            put(laptop.path(), "/efi/loader/loader.conf", conf.as_bytes());
            let record = armed(laptop.path());
            assert_eq!(record.verdict, Verdict::Held, "{conf}: {record:?}");
        }
    }

    /// Positive: a configuration that names no default, atomos's own
    /// default (the laptop's), and an entry the loader listed under its name
    /// without its counter, leave the trial armed. Oracle for the default:
    /// `atomos_image::entries`, which writes it.
    #[test]
    fn a_trial_is_armed_beside_what_the_loader_listed_and_a_configuration_naming_no_default() {
        // The default atomos writes is atomos's one: every version's system
        // entry, never a Setup entry.
        assert!(atomos_image::entries::guarded(
            &atomos_image::entries::loader_conf()
        ));
        let laptop = a_laptop();
        put(
            laptop.path(),
            "/efi/loader/loader.conf",
            b"timeout 3\n#default x\n",
        );
        put(
            laptop.path(),
            "/efi/loader/entries/atomos_20261221t0000z+2-1.conf",
            b"",
        );
        put(laptop.path(), "/efi/EFI/Linux/other+1-1.efi", b"MZ");
        put(laptop.path(), "/efi/EFI/Linux/README", b"");
        let mut also = LISTED.to_vec();
        also.push("atomos_20261221t0000z.conf");
        also.push("other.efi");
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_trial_that_cannot_be_written_is_invalid() {
        // What a guard reads, there and unreadable, refuses the trial.
        let laptop = a_laptop();
        std::fs::remove_dir_all(laptop.path().join("efi/loader/entries")).expect("taken away");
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
        // The running entry itself not read: a directory under its name.
        let laptop = a_laptop();
        let running = laptop
            .path()
            .join("efi/loader/entries/atomos_20261222t0304z.conf");
        std::fs::remove_file(&running).expect("taken away");
        std::fs::create_dir(&running).expect("made");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0]
                .contains("/efi/loader/entries/atomos_20261222t0304z.conf could not be read"),
            "{record:?}"
        );
        let laptop = a_laptop();
        let conf = laptop.path().join("efi/loader/loader.conf");
        std::fs::remove_file(&conf).expect("taken away");
        std::fs::create_dir_all(&conf).expect("made");
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains("/efi/loader/loader.conf could not be read"),
            "{record:?}"
        );
        // A directory of entries the trial cannot be written into.
        let laptop = a_laptop();
        let entries = laptop.path().join("efi/loader/entries");
        let mode = |mode| {
            std::fs::set_permissions(&entries, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("its mode");
        };
        mode(0o555);
        let record = armed(laptop.path());
        mode(0o755);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(record.evidence[0].contains(
            "the trial's entry could not be written to /efi/loader/entries/atomos-rollback-trial+1.conf"
        ), "{record:?}");
        // The loader not told to start it next: the entry taken away again,
        // nothing armed.
        let laptop = a_laptop();
        let efivars = laptop.path().join(&EFIVARS[1..]);
        let mode = |mode| {
            std::fs::set_permissions(&efivars, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("its mode");
        };
        mode(0o555);
        let record = armed(laptop.path());
        mode(0o755);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains(&format!(
                "the boot loader could not be told to start the trial next \
                 ({EFIVARS}/{ONE_SHOT}-{LOADER}); its entry is taken away again"
            )),
            "{record:?}"
        );
        assert!(
            !laptop
                .path()
                .join("efi/loader/entries")
                .join(ARMED)
                .exists(),
            "the entry is left"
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

    /// The loader told to start another entry next while the trial was
    /// written -- an empty variable's file, which reads as none, is there
    /// when it is made: that choice is left, the entry taken away again,
    /// and the trial invalid, to be armed again.
    #[test]
    fn a_next_start_named_meanwhile_is_left_and_the_trial_is_invalid() {
        let laptop = a_laptop();
        put(
            laptop.path(),
            &format!("{EFIVARS}/{ONE_SHOT}-{LOADER}"),
            b"",
        );
        let record = armed(laptop.path());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].contains(&format!(
                "the boot loader was told meanwhile to start another entry next \
                 ({EFIVARS}/{ONE_SHOT}-{LOADER}), which is left"
            )),
            "{record:?}"
        );
        assert!(
            !laptop
                .path()
                .join("efi/loader/entries")
                .join(ARMED)
                .exists(),
            "the entry is left"
        );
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
                "the machine came back on atomos_20261222t0304z.conf, which starts /EFI/ATOMOS/atomos_20261222t0304z.efi, the UKI the trial named",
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
            b"efi /EFI/ATOMOS/atomos_20261222t0304z.efi\n",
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
            record.evidence[2].contains("came back on \"atomos-rollback-trial\", not on an entry"),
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
