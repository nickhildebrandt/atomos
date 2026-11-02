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
    use crate::Priority::{Info, Warning};
    let (said, priority) = match kept(lower, root) {
        Ok(Kept::Read { id, partition }) => (
            format!("atomos-init: the machine ID is {id}, kept on {partition}\n"),
            Info,
        ),
        Ok(Kept::Made { id, partition }) => (
            format!("atomos-init: the machine ID is {id}, made now and kept on {partition}\n"),
            Info,
        ),
        Ok(Kept::NoDisk) => (
            "atomos-init: booted from no disk, so the machine ID is made for this boot\n"
                .to_owned(),
            Info,
        ),
        Err(why) => (
            format!(
                "atomos-init: the machine ID is made for this boot, because it could not be \
                 kept on the ESP: {why}\n"
            ),
            Warning,
        ),
    };
    crate::said(&said, priority);
}

/// A class's device named from its ID (Q-273), under `root`: the `?` of the
/// host name the build wrote filled with the ID's digits, in `/etc/hostname`
/// and in the hosts file's line, before systemd reads either. A machine whose
/// ID could not be kept is given one for this boot, so that its name and its
/// ID agree. Nothing for a single machine, whose name is its own.
pub(crate) fn name(root: &Path) {
    use crate::Priority::{Info, Warning};
    match named(root) {
        Ok(Some(name)) => crate::said(
            &format!(
                "atomos-init: the host name is {name}: the class's, with the first digits of its \
                 ID\n"
            ),
            Info,
        ),
        Ok(None) => {}
        Err(why) => crate::said(
            &format!("atomos-init: the host name is the class's, unfilled, because {why}\n"),
            Warning,
        ),
    }
}

/// [`name`]'s doing: the name filled, or none for a single machine.
fn named(root: &Path) -> Result<Option<String>, String> {
    let read = |path: &Path| {
        std::fs::read_to_string(path)
            .map_err(|error| format!("reading {}: {error}", path.display()))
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
        std::fs::File::open("/dev/random")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|error| format!("reading /dev/random: {error}"))?;
        let made = esp::fresh_machine_id(random);
        std::fs::write(&etc, format!("{made}\n"))
            .map_err(|error| format!("writing {}: {error}", etc.display()))?;
        made
    };
    let Some(name) = atomos_init::host::filled(template, &id) else {
        return Ok(None);
    };
    std::fs::write(&hostname, format!("{name}\n"))
        .map_err(|error| format!("writing {}: {error}", hostname.display()))?;
    let hosts = root.join("etc/hosts");
    std::fs::write(&hosts, read(&hosts)?.replace(template, &name))
        .map_err(|error| format!("writing {}: {error}", hosts.display()))?;
    Ok(Some(name))
}

/// The ID, read or made, written to the new root's `/etc/machine-id`.
fn kept(lower: &Path, root: &Path) -> Result<Kept, String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|error| format!("reading the kernel's release: {error}"))?;
    let modules = Modules::of(&lower.join("usr/lib/modules").join(release.trim()))?;

    let Some(wanted) = booted_from(&modules)? else {
        return Ok(Kept::NoDisk);
    };
    let partition = find(&modules, wanted)?;
    for module in esp::FAT_MODULES {
        modules.load(module)?;
    }
    let mounted = Path::new(esp::MOUNTED_AT);
    std::fs::create_dir_all(mounted)
        .map_err(|error| format!("making {}: {error}", mounted.display()))?;
    sys::mount(&partition.display().to_string(), mounted, "vfat", "")
        .map_err(|error| format!("mounting {}: {error}", partition.display()))?;
    let read_or_made = moved_on(mounted).and_then(|()| read_or_make(&mounted.join(esp::ID_FILE)));
    // Let go before anything else is said: what was written is on the disk
    // once the filesystem is unmounted, and not before.
    let unmounted = sys::unmount(mounted);
    let (id, made) = read_or_made?;
    unmounted.map_err(|error| format!("unmounting {}: {error}", partition.display()))?;

    let etc = root.join("etc/machine-id");
    std::fs::write(&etc, format!("{id}\n"))
        .map_err(|error| format!("writing {}: {error}", etc.display()))?;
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
fn moved_on(esp: &Path) -> Result<(), String> {
    let (earlier, now) = (esp.join(esp::EARLIER_ID_FILE), esp.join(esp::ID_FILE));
    if now.exists() || !earlier.exists() {
        return Ok(());
    }
    std::fs::rename(&earlier, &now)
        .map_err(|error| format!("moving {} to {}: {error}", earlier.display(), now.display()))
}

/// The ID in the file, or a new one written there where there is no file;
/// and whether it was made.
fn read_or_make(file: &Path) -> Result<(String, bool), String> {
    match std::fs::read(file) {
        Ok(content) => esp::machine_id(&content)
            .map(|id| (id, false))
            .ok_or_else(|| {
                format!(
                    "{} is not a machine ID, and is left as it is",
                    file.display()
                )
            }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut random = [0u8; 16];
            // /dev/random rather than urandom: it waits until the kernel's
            // generator is seeded, which an ID that is to last the machine's
            // life is worth the wait for -- none, on any kernel this boots.
            std::fs::File::open("/dev/random")
                .and_then(|mut source| source.read_exact(&mut random))
                .map_err(|error| format!("reading /dev/random: {error}"))?;
            let id = esp::fresh_machine_id(random);
            if let Some(directory) = file.parent() {
                std::fs::create_dir_all(directory)
                    .map_err(|error| format!("making {}: {error}", directory.display()))?;
            }
            let mut written = std::fs::File::create(file)
                .map_err(|error| format!("creating {}: {error}", file.display()))?;
            written
                .write_all(format!("{id}\n").as_bytes())
                .and_then(|()| written.sync_all())
                .map_err(|error| format!("writing {}: {error}", file.display()))?;
            Ok((id, true))
        }
        Err(error) => Err(format!("reading {}: {error}", file.display())),
    }
}

/// The partition GUID the firmware's variable names, or nothing on a machine
/// that did not boot from a disk -- or not through EFI at all.
fn booted_from(modules: &Modules) -> Result<Option<[u8; 16]>, String> {
    let efivars = Path::new(esp::EFIVARS);
    if !efivars.exists() {
        return Ok(None);
    }
    modules.load(esp::EFIVARS_MODULE)?;
    sys::mount("efivarfs", efivars, "efivarfs", "")
        .map_err(|error| format!("mounting the EFI variables: {error}"))?;
    let variable = std::fs::read(efivars.join(esp::LOADER_DEVICE_PART_UUID));
    // systemd mounts them again itself, with the options it chooses.
    let unmounted = sys::unmount(efivars);
    let wanted = match variable {
        Ok(variable) => Some(esp::partition_guid(&variable).ok_or_else(|| {
            format!(
                "{} does not hold a partition's GUID",
                esp::LOADER_DEVICE_PART_UUID
            )
        })?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!("reading {}: {error}", esp::LOADER_DEVICE_PART_UUID));
        }
    };
    unmounted.map_err(|error| format!("unmounting the EFI variables: {error}"))?;
    Ok(wanted)
}

/// The partition with this GUID: the drivers for whatever stores data loaded
/// until a disk with it is there, or the patience is spent.
fn find(modules: &Modules, wanted: [u8; 16]) -> Result<PathBuf, String> {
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
            return Err(format!(
                "no disk holds the partition the firmware booted from within {} s",
                PATIENCE.as_secs()
            ));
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
struct Modules {
    directory: PathBuf,
    dependencies: String,
    aliases: Vec<(String, String)>,
}

impl Modules {
    fn of(directory: &Path) -> Result<Self, String> {
        let read = |name: &str| {
            std::fs::read_to_string(directory.join(name))
                .map_err(|error| format!("reading {}: {error}", directory.join(name).display()))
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
    fn load(&self, module: &str) -> Result<(), String> {
        let Some(order) = esp::load_order(&self.dependencies, module) else {
            return Ok(());
        };
        for file in order {
            match sys::load_module(&self.directory.join(&file)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("loading {file}: {error}")),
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
        let at = std::env::temp_dir().join(format!("atomos-init-moved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(at.join("EFI/atomos")).expect("a directory");
        // Nothing there: nothing moved.
        moved_on(&at).expect("nothing to move");
        assert!(!at.join(esp::ID_FILE).exists());
        // Under its earlier name: moved, the ID as it was.
        let id = "0123456789abcdef0123456789abcdef\n";
        std::fs::write(at.join(esp::EARLIER_ID_FILE), id).expect("written");
        moved_on(&at).expect("moved");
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
        moved_on(&at).expect("left");
        assert_eq!(
            std::fs::read_to_string(at.join(esp::ID_FILE)).expect("there"),
            id
        );
        let _ = std::fs::remove_dir_all(&at);
    }
}
