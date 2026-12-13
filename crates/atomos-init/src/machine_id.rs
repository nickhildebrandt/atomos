// SPDX-License-Identifier: Apache-2.0

//! The machine's ID, from the ESP it booted from, into the new root (Q-130).
//!
//! What is decided is in [`atomos_init::esp`]; this is the doing of it, in
//! order: ask the firmware's variable which partition the UKI came from, load
//! the drivers that could show the disk it is on -- the image's own, by the
//! aliases its kernel's modules declare -- find the partition by reading each
//! disk's GPT, mount it, and read the ID there or make one.
//!
//! **Never a reason to stop the boot.** A machine that cannot keep its ID
//! starts with one systemd makes for the boot, which is what every machine
//! had before this existed, and says so on its console. A machine booted from
//! no disk -- over the network -- has no ESP to keep one on, and the same.

use std::collections::BTreeSet;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_init::esp;

use crate::sys;

/// How long the disk the firmware booted from is waited for once its drivers
/// are loaded: a USB stick takes seconds to be counted, a virtual disk none.
const PATIENCE: Duration = Duration::from_secs(15);

/// Where randomness that waits until the kernel's generator is seeded is read.
const RANDOM: &str = "/dev/random";

/// Why the ID, or the name from it, could not be kept.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A file could not be read.
    #[error("reading {}: {why}", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// A file could not be written.
    #[error("writing {}: {why}", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// A file could not be created.
    #[error("creating {}: {why}", path.display())]
    Uncreated {
        /// The file.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// A directory could not be made.
    #[error("making {}: {why}", path.display())]
    Unmade {
        /// The directory.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The kernel's release could not be read.
    #[error("reading the kernel's release: {why}")]
    Release {
        /// What the system said.
        why: std::io::Error,
    },
    /// The ESP could not be mounted.
    #[error("mounting {}: {why}", partition.display())]
    Unmounted {
        /// Its device.
        partition: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The ESP could not be let go of.
    #[error("unmounting {}: {why}", partition.display())]
    StillMounted {
        /// Its device.
        partition: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The ID under its earlier name could not be moved.
    #[error("moving {} to {}: {why}", from.display(), to.display())]
    Unmoved {
        /// Where it is.
        from: PathBuf,
        /// Where it goes.
        to: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The file holds no machine ID.
    #[error("{} is not a machine ID, and is left as it is", path.display())]
    NotAnId {
        /// The file.
        path: PathBuf,
    },
    /// The EFI variables could not be mounted.
    #[error("mounting the EFI variables: {why}")]
    VariablesUnmounted {
        /// What the system said.
        why: std::io::Error,
    },
    /// The EFI variables could not be let go of.
    #[error("unmounting the EFI variables: {why}")]
    VariablesStillMounted {
        /// What the system said.
        why: std::io::Error,
    },
    /// The firmware's variable could not be read.
    #[error("reading {}: {why}", esp::LOADER_DEVICE_PART_UUID)]
    VariableUnread {
        /// What the system said.
        why: std::io::Error,
    },
    /// The firmware's variable holds no partition's GUID.
    #[error("{} does not hold a partition's GUID", esp::LOADER_DEVICE_PART_UUID)]
    Unguided,
    /// No disk showed the partition in time.
    #[error(
        "no disk holds the partition the firmware booted from within {} s",
        PATIENCE.as_secs()
    )]
    NoPartition,
    /// A module could not be loaded.
    #[error("loading {file}: {why}")]
    Unloaded {
        /// The module's file.
        file: String,
        /// What the system said.
        why: std::io::Error,
    },
}

/// How the ID came to be.
enum Kept {
    /// It was on the ESP.
    Read { id: String, partition: String },
    /// There was none, and one was made and written there.
    Made { id: String, partition: String },
    /// The firmware named no partition: the machine did not boot from a
    /// disk.
    NoDisk,
}

/// Put the machine's ID into the new root, under `root`, and say what came of
/// it.
pub(crate) fn keep(lower: &Path, root: &Path) {
    use atomos_journal::Priority::{Info, Warning};
    let (said, priority, esp) = match kept(lower, root) {
        Ok(Kept::Read { id, partition }) => (
            format!("atomos-init: the machine ID is {id}, kept on {partition}\n"),
            Info,
            Some(partition),
        ),
        Ok(Kept::Made { id, partition }) => (
            format!("atomos-init: the machine ID is {id}, made now and kept on {partition}\n"),
            Info,
            Some(partition),
        ),
        Ok(Kept::NoDisk) => (
            "atomos-init: booted from no disk, so the machine ID is made for this boot\n"
                .to_owned(),
            Info,
            None,
        ),
        Err(error) => (
            format!(
                "atomos-init: the machine ID is made for this boot, because it could not be \
                 kept on the ESP: {error}\n"
            ),
            Warning,
            None,
        ),
    };
    crate::say(priority, &said);
    if let Some(partition) = esp
        && lower.join(esp::POOLS_PROGRAM).exists()
    {
        for_the_machine(root, &partition);
    }
}

/// The ESP at `partition`, the ID kept on it, mounted again under `root` at
/// [`esp::RUNNING_AT`] for the running machine, which keeps the GUID of each
/// pool it creates there (Q-370) -- one whose image carries `atomos-pools`,
/// and no other -- and said. One that is not is said too, and is never a
/// reason to stop: a machine without it creates no pool and imports none,
/// and says so then.
fn for_the_machine(root: &Path, partition: &str) {
    use atomos_journal::Priority::{Info, Warning};
    let at = root.join(esp::RUNNING_AT.trim_start_matches('/'));
    let mounted = std::fs::create_dir_all(&at)
        .and_then(|()| sys::mount_inert(partition, &at, "vfat", esp::RUNNING_OPTIONS));
    let (said, priority) = match mounted {
        Ok(()) => (
            format!(
                "atomos-init: {partition} is at {} for the machine\n",
                esp::RUNNING_AT
            ),
            Info,
        ),
        Err(why) => (
            format!(
                "atomos-init: {partition} is not at {} for the machine, which creates no pool \
                 and imports none without it: {why}\n",
                esp::RUNNING_AT
            ),
            Warning,
        ),
    };
    crate::say(priority, &said);
}

/// A class's device named from its ID (Q-273), under `root`: the `?` of the
/// host name the build wrote filled with the ID's digits, in `/etc/hostname`
/// and in the hosts file's line, before systemd reads either. A machine whose
/// ID could not be kept is given one for this boot, so that its name and its
/// ID agree. Nothing for a single machine, whose name is its own.
pub(crate) fn name(root: &Path) {
    use atomos_journal::Priority::{Info, Warning};
    match named(root) {
        Ok(Some(name)) => crate::say(
            Info,
            &format!(
                "atomos-init: the host name is {name}: the class's, with the first digits of its \
                 ID\n"
            ),
        ),
        Ok(None) => {}
        Err(error) => crate::say(
            Warning,
            &format!("atomos-init: the host name is the class's, unfilled, because {error}\n"),
        ),
    }
}

/// The machine's host ID, under `root`, from the machine ID `/etc/machine-id`
/// holds there once [`keep`] and [`name`] are done (decision 0054): written
/// to `/etc/hostid` before systemd starts, and so before any pool is
/// imported -- the same at every boot, as the ID is kept on the ESP. A
/// machine whose ID systemd makes for the boot has none: a pool it imported
/// at its last boot would look like another machine's, and its import says
/// so rather than takes it.
pub(crate) fn hostid(root: &Path) {
    use atomos_journal::Priority::{Info, Warning};
    let etc = root.join("etc/machine-id");
    let Some(hostid) = std::fs::read(&etc)
        .ok()
        .and_then(|kept| esp::machine_id(&kept))
        .and_then(|id| atomos_init::host::hostid(&id))
    else {
        crate::say(
            Info,
            "atomos-init: no host ID, as the machine ID is made by systemd for this boot\n",
        );
        return;
    };
    let file = root.join("etc/hostid");
    match std::fs::write(&file, atomos_init::host::hostid_file(hostid)) {
        Ok(()) => crate::say(
            Info,
            &format!("atomos-init: the host ID is {hostid:08x}, of the machine ID\n"),
        ),
        Err(why) => crate::say(
            Warning,
            &format!(
                "atomos-init: no host ID: {}\n",
                Error::Unwritten { path: file, why }
            ),
        ),
    }
}

/// [`name`]'s doing: the name filled, or none for a single machine.
fn named(root: &Path) -> Result<Option<String>, Error> {
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|why| Error::Unread {
            path: path.to_owned(),
            why,
        })
    };
    let hostname = root.join("etc/hostname");
    let Ok(written) = std::fs::read_to_string(&hostname) else {
        return Ok(None);
    };
    let template = written.trim();
    // A single machine's name is its own, and its ID is left to systemd
    // where it could not be kept.
    if !atomos_init::host::to_fill(template) {
        return Ok(None);
    }
    let etc = root.join("etc/machine-id");
    let id = if let Some(kept) = std::fs::read(&etc)
        .ok()
        .and_then(|kept| esp::machine_id(&kept))
    {
        kept
    } else {
        let mut random = [0u8; 16];
        std::fs::File::open(RANDOM)
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|why| Error::Unread {
                path: RANDOM.into(),
                why,
            })?;
        let made = esp::fresh_machine_id(random);
        if let Err(why) = std::fs::write(&etc, format!("{made}\n")) {
            return Err(Error::Unwritten { path: etc, why });
        }
        made
    };
    let Some(name) = atomos_init::host::filled(template, &id) else {
        return Ok(None);
    };
    if let Err(why) = std::fs::write(&hostname, format!("{name}\n")) {
        return Err(Error::Unwritten {
            path: hostname,
            why,
        });
    }
    let hosts = root.join("etc/hosts");
    if let Err(why) = std::fs::write(&hosts, read(&hosts)?.replace(template, &name)) {
        return Err(Error::Unwritten { path: hosts, why });
    }
    Ok(Some(name))
}

/// The ID, read or made, written to the new root's `/etc/machine-id`.
fn kept(lower: &Path, root: &Path) -> Result<Kept, Error> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|why| Error::Release { why })?;
    let modules = Modules::of(&lower.join("usr/lib/modules").join(release.trim()))?;

    let Some(wanted) = booted_from(&modules)? else {
        return Ok(Kept::NoDisk);
    };
    let partition = find(&modules, wanted)?;
    for module in esp::FAT_MODULES {
        modules.load(module)?;
    }
    let mounted = Path::new(esp::MOUNTED_AT);
    std::fs::create_dir_all(mounted).map_err(|why| Error::Unmade {
        path: mounted.to_owned(),
        why,
    })?;
    if let Err(error) = sys::mount(&partition.display().to_string(), mounted, "vfat", "") {
        return Err(Error::Unmounted {
            partition,
            why: error,
        });
    }
    let read_or_made = moved_on(mounted).and_then(|()| read_or_make(&mounted.join(esp::ID_FILE)));
    // Let go before anything else is said: what was written is on the disk
    // once the filesystem is unmounted, and not before.
    let unmounted = sys::unmount(mounted);
    let (id, made) = read_or_made?;
    if let Err(why) = unmounted {
        return Err(Error::StillMounted { partition, why });
    }

    let etc = root.join("etc/machine-id");
    if let Err(why) = std::fs::write(&etc, format!("{id}\n")) {
        return Err(Error::Unwritten { path: etc, why });
    }
    let partition = partition.display().to_string();
    Ok(if made {
        Kept::Made { id, partition }
    } else {
        Kept::Read { id, partition }
    })
}

/// The ID kept under its earlier name on the ESP mounted at `esp`, moved to
/// where it is kept now -- a machine keeps its ID across the change -- where
/// there is none there yet.
fn moved_on(esp: &Path) -> Result<(), Error> {
    let (earlier, now) = (esp.join(esp::EARLIER_ID_FILE), esp.join(esp::ID_FILE));
    if now.exists() || !earlier.exists() {
        return Ok(());
    }
    match std::fs::rename(&earlier, &now) {
        Ok(()) => Ok(()),
        Err(why) => Err(Error::Unmoved {
            from: earlier,
            to: now,
            why,
        }),
    }
}

/// The ID in the file, or a new one written there where there is no file;
/// and whether it was made.
fn read_or_make(file: &Path) -> Result<(String, bool), Error> {
    match std::fs::read(file) {
        Ok(content) => esp::machine_id(&content)
            .map(|id| (id, false))
            .ok_or_else(|| Error::NotAnId {
                path: file.to_owned(),
            }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut random = [0u8; 16];
            // /dev/random rather than urandom: it waits until the kernel's
            // generator is seeded, which an ID that is to last the machine's
            // life is worth the wait for -- none, on any kernel this boots.
            std::fs::File::open(RANDOM)
                .and_then(|mut source| source.read_exact(&mut random))
                .map_err(|why| Error::Unread {
                    path: RANDOM.into(),
                    why,
                })?;
            let id = esp::fresh_machine_id(random);
            if let Some(directory) = file.parent() {
                std::fs::create_dir_all(directory).map_err(|why| Error::Unmade {
                    path: directory.to_owned(),
                    why,
                })?;
            }
            let mut written = std::fs::File::create(file).map_err(|why| Error::Uncreated {
                path: file.to_owned(),
                why,
            })?;
            written
                .write_all(format!("{id}\n").as_bytes())
                .and_then(|()| written.sync_all())
                .map_err(|why| Error::Unwritten {
                    path: file.to_owned(),
                    why,
                })?;
            Ok((id, true))
        }
        Err(why) => Err(Error::Unread {
            path: file.to_owned(),
            why,
        }),
    }
}

/// The partition GUID the firmware's variable names, or nothing on a machine
/// that did not boot from a disk -- or not through EFI at all.
fn booted_from(modules: &Modules) -> Result<Option<[u8; 16]>, Error> {
    let efivars = Path::new(esp::EFIVARS);
    if !efivars.exists() {
        return Ok(None);
    }
    modules.load(esp::EFIVARS_MODULE)?;
    sys::mount("efivarfs", efivars, "efivarfs", "")
        .map_err(|why| Error::VariablesUnmounted { why })?;
    let variable = std::fs::read(efivars.join(esp::LOADER_DEVICE_PART_UUID));
    // systemd mounts them again itself, with the options it chooses.
    let unmounted = sys::unmount(efivars);
    let wanted = match variable {
        Ok(variable) => Some(esp::partition_guid(&variable).ok_or(Error::Unguided)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(why) => return Err(Error::VariableUnread { why }),
    };
    unmounted.map_err(|why| Error::VariablesStillMounted { why })?;
    Ok(wanted)
}

/// The partition with this GUID: the drivers for whatever stores data loaded
/// until a disk with it is there, or the patience is spent.
pub(crate) fn find(modules: &Modules, wanted: [u8; 16]) -> Result<PathBuf, Error> {
    let deadline = Instant::now() + PATIENCE;
    let mut loaded = BTreeSet::new();
    loop {
        // A driver loaded makes more devices appear -- a USB controller its
        // sticks, a stick its disk -- so each round looks again.
        for modalias in modaliases() {
            if !esp::holds_storage(&modalias) {
                continue;
            }
            for module in modules.for_device(&modalias) {
                if loaded.insert(module.clone()) {
                    modules.load(&module)?;
                }
            }
        }
        if let Some(partition) = partition_with(wanted) {
            return Ok(partition);
        }
        if Instant::now() > deadline {
            return Err(Error::NoPartition);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The modalias of every device on the buses a disk can be behind.
fn modaliases() -> Vec<String> {
    let mut found = Vec::new();
    for bus in ["pci", "virtio", "usb", "scsi", "mmc"] {
        let Ok(devices) = std::fs::read_dir(Path::new("/sys/bus").join(bus).join("devices")) else {
            continue;
        };
        for device in devices.flatten() {
            if let Ok(modalias) = std::fs::read_to_string(device.path().join("modalias")) {
                found.push(modalias.trim().to_owned());
            }
        }
    }
    found
}

/// The partition with this GUID on any disk the kernel shows, as its device.
fn partition_with(wanted: [u8; 16]) -> Option<PathBuf> {
    let disks = std::fs::read_dir("/sys/block").ok()?;
    for disk in disks.flatten() {
        let name = disk.file_name().to_string_lossy().into_owned();
        if ["loop", "ram", "zram"]
            .iter()
            .any(|kind| name.starts_with(kind))
        {
            continue;
        }
        let Some(number) = number_on(&name, wanted) else {
            continue;
        };
        // The partition is a directory of the disk's own, with its number in
        // it -- `vda1`, `nvme0n1p1`, `mmcblk0p1` -- whatever the naming.
        let Ok(children) = std::fs::read_dir(disk.path()) else {
            continue;
        };
        for child in children.flatten() {
            let is_it = std::fs::read_to_string(child.path().join("partition"))
                .is_ok_and(|partition| partition.trim() == number.to_string());
            if is_it {
                return Some(Path::new("/dev").join(child.file_name()));
            }
        }
    }
    None
}

/// The number of the partition with this GUID in the disk's GPT, read off the
/// disk itself.
fn number_on(disk: &str, wanted: [u8; 16]) -> Option<u32> {
    let block: u64 = std::fs::read_to_string(format!("/sys/block/{disk}/queue/logical_block_size"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let mut device = std::fs::File::open(Path::new("/dev").join(disk)).ok()?;
    let mut header = vec![0u8; usize::try_from(block).ok()?];
    device.seek(SeekFrom::Start(block)).ok()?;
    device.read_exact(&mut header).ok()?;
    let entries = esp::entries(&header, block)?;
    let mut table = vec![0u8; usize::try_from(entries.length()).ok()?];
    device.seek(SeekFrom::Start(entries.at)).ok()?;
    device.read_exact(&mut table).ok()?;
    esp::partition_number(&table, entries.size, wanted)
}

/// The image's kernel modules: where they are, and what `depmod` said of them.
pub(crate) struct Modules {
    directory: PathBuf,
    dependencies: String,
    aliases: Vec<(String, String)>,
}

impl Modules {
    /// The modules below `directory` and what its `modules.dep` and
    /// `modules.alias` say of them: the image's, or the initramfs's own for
    /// the disks (decision 0061).
    pub(crate) fn of(directory: &Path) -> Result<Self, Error> {
        let read = |name: &str| {
            let path = directory.join(name);
            match std::fs::read_to_string(&path) {
                Ok(text) => Ok(text),
                Err(why) => Err(Error::Unread { path, why }),
            }
        };
        Ok(Self {
            dependencies: read("modules.dep")?,
            aliases: esp::aliases(&read("modules.alias")?),
            directory: directory.to_owned(),
        })
    }

    /// The modules whose aliases match a device's modalias.
    fn for_device(&self, modalias: &str) -> Vec<String> {
        self.aliases
            .iter()
            .filter(|(pattern, _)| esp::matches(pattern, modalias))
            .map(|(_, module)| module.clone())
            .collect()
    }

    /// Load a module and what it needs. One built into the kernel is not in
    /// `modules.dep`, and is there already; one loaded already is too.
    pub(crate) fn load(&self, module: &str) -> Result<(), Error> {
        let Some(order) = esp::load_order(&self.dependencies, module) else {
            return Ok(());
        };
        for file in order {
            match sys::load_module(&self.directory.join(&file)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(why) => return Err(Error::Unloaded { file, why }),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{esp, moved_on};

    #[test]
    fn an_id_under_its_earlier_name_is_moved_and_one_under_its_name_kept() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-moved-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::create_dir_all(at.join("EFI/atomos")).expect("a directory");
        // Nothing there: nothing moved.
        moved_on(at).expect("nothing to move");
        assert!(!at.join(esp::ID_FILE).exists());
        // Under its earlier name: moved, the ID as it was.
        let id = "0123456789abcdef0123456789abcdef\n";
        std::fs::write(at.join(esp::EARLIER_ID_FILE), id).expect("written");
        moved_on(at).expect("moved");
        assert_eq!(
            std::fs::read_to_string(at.join(esp::ID_FILE)).expect("there"),
            id
        );
        assert!(!at.join(esp::EARLIER_ID_FILE).exists());
        // Both there: the one under its name is the machine's.
        std::fs::write(
            at.join(esp::EARLIER_ID_FILE),
            "ffffffffffffffffffffffffffffffff\n",
        )
        .expect("written");
        moved_on(at).expect("left");
        assert_eq!(
            std::fs::read_to_string(at.join(esp::ID_FILE)).expect("there"),
            id
        );
    }
}
