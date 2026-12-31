// SPDX-License-Identifier: Apache-2.0

//! The partition behind a mounted ESP: what a writer of the ESP's machine
//! record reaches the ESP's raw sectors by (decision 0304 §3), from a path
//! on the mounted volume -- the device the file system's device number
//! names, as the kernel shows it under `/sys/dev/block`, its disk and its
//! number there, its length, and its unique GUID read off the disk's GPT.

use std::path::{Path, PathBuf};

use atomos_fat::medium::Source;

/// The major and minor numbers of a device number `dev` as Linux encodes
/// them (`makedev(3)`, glibc's `<bits/sysmacros.h>`): 32 bits of major and
/// 32 of minor, each in two pieces.
#[must_use]
pub fn numbers(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    (major, minor)
}

/// A partition as the kernel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// Its device's name: `vda1`, `nvme0n1p1`.
    pub name: String,
    /// Its disk's name: `vda`, `nvme0n1`.
    pub disk: String,
    /// Its number on the disk, from one.
    pub number: u32,
    /// Its length in bytes.
    pub length: u64,
}

/// Why no partition is found.
#[derive(Debug, thiserror::Error)]
pub enum Unfound {
    /// The kernel shows no partition of the device number: the path is on
    /// no partition's file system.
    #[error("{} is no partition's", .path.display())]
    NoPartition {
        /// What was read.
        path: PathBuf,
        /// What the file system said.
        #[source]
        why: std::io::Error,
    },
    /// What the kernel shows of it does not read.
    #[error("{} does not read as the kernel writes it", .path.display())]
    Unreadable {
        /// What was read.
        path: PathBuf,
    },
    /// The disk could not be read: what it said.
    #[error("its disk could not be read")]
    Disk(#[from] std::io::Error),
    /// The disk holds no GPT, or none with an entry of its number.
    #[error("its disk holds no GPT with an entry numbered {0}")]
    NoEntry(u32),
}

/// The partition whose device number is `dev`, as the kernel shows it
/// below `sys`, `/sys` on a running machine: the directory
/// `dev/block/<major>:<minor>` leads to, its `partition` and its `size`
/// in sectors of 512 bytes, and the disk's directory above it.
///
/// # Errors
///
/// [`Unfound::NoPartition`] where the kernel shows no partition of it,
/// [`Unfound::Unreadable`] where what it shows does not read.
pub fn of_device(sys: &Path, dev: u64) -> Result<Partition, Unfound> {
    let (major, minor) = numbers(dev);
    let link = sys.join(format!("dev/block/{major}:{minor}"));
    let shown = |path: PathBuf| match std::fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| Unfound::Unreadable { path }),
        Err(why) => Err(Unfound::NoPartition { path, why }),
    };
    let directory = std::fs::canonicalize(&link).map_err(|why| Unfound::NoPartition {
        path: link.clone(),
        why,
    })?;
    let number = shown(directory.join("partition"))?;
    let sectors = shown(directory.join("size"))?;
    let name = |path: Option<&Path>| {
        path.and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .map(str::to_owned)
    };
    let unreadable = || Unfound::Unreadable {
        path: directory.clone(),
    };
    Ok(Partition {
        name: name(Some(&directory)).ok_or_else(unreadable)?,
        disk: name(directory.parent()).ok_or_else(unreadable)?,
        number: u32::try_from(number).map_err(|_| unreadable())?,
        length: sectors.checked_mul(512).ok_or_else(unreadable)?,
    })
}

/// The unique GUID of the partition numbered `number` of `disk`, whose
/// logical blocks are `block` bytes: its GPT entry's, as the header at the
/// disk's second block places the entries ([`super::entries`]).
///
/// # Errors
///
/// [`Unfound::Disk`] where the disk could not be read,
/// [`Unfound::NoEntry`] where it holds no GPT with such an entry.
pub fn guid(disk: &impl Source, block: u64, number: u32) -> Result<[u8; 16], Unfound> {
    let mut header = vec![0; usize::try_from(block).map_err(|_| Unfound::NoEntry(number))?];
    disk.load(&mut header, block)?;
    let entries = super::entries(&header, block).ok_or(Unfound::NoEntry(number))?;
    if number == 0 || number > entries.count {
        return Err(Unfound::NoEntry(number));
    }
    let at = entries.at + u64::from(number - 1) * u64::from(entries.size);
    let mut guid = [0; 16];
    disk.load(&mut guid, at + 16)?;
    Ok(guid)
}

/// The partition behind a mounted volume, opened.
#[derive(Debug)]
pub struct Behind {
    /// Its device.
    pub device: PathBuf,
    /// Its device opened for reading and writing by position.
    pub file: std::fs::File,
    /// Its unique GUID.
    pub guid: [u8; 16],
    /// Its length in bytes.
    pub length: u64,
}

/// The partition whose file system holds `place`, as the kernel shows it
/// below `sys` and names its devices below `dev` -- `/sys` and `/dev` on a
/// running machine --: its device opened, its unique GUID read off its
/// disk's GPT in the disk's logical blocks, and its length.
///
/// # Errors
///
/// [`Unfound`]: `place` not there or on no partition, what the kernel
/// shows not read, the disk or the partition not opened or read, or no
/// GPT entry of it.
pub fn behind(place: &Path, sys: &Path, dev: &Path) -> Result<Behind, Unfound> {
    use std::os::unix::fs::MetadataExt as _;
    let number = std::fs::metadata(place)
        .map_err(|why| Unfound::NoPartition {
            path: place.to_owned(),
            why,
        })?
        .dev();
    let partition = of_device(sys, number)?;
    let sized = sys.join(format!("block/{}/queue/logical_block_size", partition.disk));
    let block = std::fs::read_to_string(&sized)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .ok_or(Unfound::Unreadable { path: sized })?;
    let disk = std::fs::File::open(dev.join(&partition.disk))?;
    let guid = guid(&disk, block, partition.number)?;
    let device = dev.join(&partition.name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&device)?;
    Ok(Behind {
        device,
        file,
        guid,
        length: partition.length,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_fat::medium::Source;

    use super::{Partition, Unfound, behind, guid, numbers, of_device};

    /// Verifies: REQ-BOOT-251. Technique: boundary (numbers past twelve
    /// and twenty bits). Oracle: reference (glibc's `gnu_dev_makedev`,
    /// whose encoding is written out here).
    #[test]
    fn a_device_number_is_split_as_linux_encodes_it() {
        let made = |major: u64, minor: u64| {
            ((major & 0xfff) << 8)
                | ((major & 0xffff_f000) << 32)
                | (minor & 0xff)
                | ((minor & 0xffff_ff00) << 12)
        };
        for (major, minor) in [
            (254, 1),
            (8, 0),
            (259, 3),
            (4095, 255),
            (4096, 1 << 19),
            (u64::from(u32::MAX), u64::from(u32::MAX)),
        ] {
            assert_eq!(numbers(made(major, minor)), (major, minor));
        }
    }

    /// A stand-in for `/sys`: `vda1`, the first partition of `vda`, at
    /// `254:1`, `sectors` long.
    fn sys(root: &Path, partition: &str, sectors: &str) {
        let directory = root.join("devices/pci0000:00/virtio2/block/vda/vda1");
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join("partition"), partition).expect("written");
        std::fs::write(directory.join("size"), sectors).expect("written");
        std::fs::create_dir_all(root.join("dev/block")).expect("made");
        std::os::unix::fs::symlink(
            "../../devices/pci0000:00/virtio2/block/vda/vda1",
            root.join("dev/block/254:1"),
        )
        .expect("linked");
    }

    /// Verifies: REQ-BOOT-251. Technique: partition (a partition; a device
    /// of none; a count that does not read). Oracle: specification (the
    /// kernel's `/sys/dev/block` and a partition's `partition` and `size`,
    /// Documentation/ABI/stable/sysfs-block).
    #[test]
    fn a_partition_is_found_as_the_kernel_shows_it() {
        let dev = (254 << 8) | 1;
        let root = tempfile::tempdir().expect("a directory");
        sys(root.path(), "1\n", "18432\n");
        assert_eq!(
            of_device(root.path(), dev).expect("found"),
            Partition {
                name: "vda1".to_owned(),
                disk: "vda".to_owned(),
                number: 1,
                length: 18432 * 512,
            }
        );
        let none = of_device(root.path(), 7 << 8).expect_err("none");
        assert!(matches!(none, Unfound::NoPartition { .. }));
        let said = atomos_error::said(&none);
        assert!(
            said.ends_with("is no partition's: No such file or directory (os error 2)"),
            "{said}"
        );
        let other = tempfile::tempdir().expect("a directory");
        sys(other.path(), "one\n", "8\n");
        let unread = of_device(other.path(), dev).expect_err("unread");
        assert!(matches!(unread, Unfound::Unreadable { .. }));
        assert!(
            unread
                .to_string()
                .ends_with("does not read as the kernel writes it")
        );
        let whole = tempfile::tempdir().expect("a directory");
        sys(whole.path(), "1\n", "8\n");
        std::fs::remove_file(
            whole
                .path()
                .join("devices/pci0000:00/virtio2/block/vda/vda1/size"),
        )
        .expect("taken away");
        assert!(matches!(
            of_device(whole.path(), dev),
            Err(Unfound::NoPartition { .. })
        ));
    }

    /// A disk in memory.
    struct Disk(Vec<u8>);

    impl Source for Disk {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            self.0.load(bytes, at)
        }
    }

    /// Verifies: REQ-BOOT-251. Technique: partition (the first and the
    /// last entry, one past it, none, a disk without a GPT, one cut
    /// short). Oracle: specification (UEFI 2.10, §5.3.2-5.3.3: the
    /// header at LBA 1, its entries' LBA, count and size; the unique GUID
    /// at byte 16 of an entry).
    #[test]
    fn a_partition_s_guid_is_its_gpt_entry_s() {
        let block = 512;
        let mut bytes = vec![0; 4 * 512];
        bytes[512..520].copy_from_slice(b"EFI PART");
        bytes[512 + 72..512 + 80].copy_from_slice(&2_u64.to_le_bytes());
        bytes[512 + 80..512 + 84].copy_from_slice(&4_u32.to_le_bytes());
        bytes[512 + 84..512 + 88].copy_from_slice(&128_u32.to_le_bytes());
        for number in 0..4 {
            let at = 1024 + number * 128 + 16;
            bytes[at..at + 16].fill(u8::try_from(number + 1).expect("small"));
        }
        let disk = Disk(bytes.clone());
        assert_eq!(guid(&disk, block, 1).expect("an entry"), [1; 16]);
        assert_eq!(guid(&disk, block, 4).expect("an entry"), [4; 16]);
        assert!(matches!(guid(&disk, block, 5), Err(Unfound::NoEntry(5))));
        assert!(matches!(guid(&disk, block, 0), Err(Unfound::NoEntry(0))));
        assert_eq!(
            Unfound::NoEntry(5).to_string(),
            "its disk holds no GPT with an entry numbered 5"
        );
        let mut plain = bytes.clone();
        plain[512..520].fill(0);
        assert!(matches!(
            guid(&Disk(plain), block, 1),
            Err(Unfound::NoEntry(1))
        ));
        let cut = Disk(bytes[..600].to_vec());
        let short = guid(&cut, block, 1).expect_err("cut");
        assert!(matches!(short, Unfound::Disk(_)));
        assert!(atomos_error::said(&short).starts_with("its disk could not be read: "));
    }

    /// Verifies: REQ-BOOT-251. Technique: scenario (a place on the volume
    /// of a stand-in partition, the kernel's view and the devices beside
    /// it; then each part of it missing). Oracle: specification (the
    /// partition the place's device number names, its disk's GPT entry).
    #[test]
    fn the_partition_behind_a_place_is_opened_with_its_guid_and_length() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().expect("a directory");
        let place = root.path().join("place");
        std::fs::create_dir(&place).expect("made");
        let (major, minor) = numbers(std::fs::metadata(&place).expect("there").dev());
        let sys = root.path().join("sys");
        let directory = sys.join("devices/virtual/block/vda/vda1");
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join("partition"), "2\n").expect("written");
        std::fs::write(directory.join("size"), "16\n").expect("written");
        std::fs::create_dir_all(sys.join("dev/block")).expect("made");
        std::os::unix::fs::symlink(&directory, sys.join(format!("dev/block/{major}:{minor}")))
            .expect("linked");
        let dev = root.path().join("dev");
        std::fs::create_dir(&dev).expect("made");
        let found = behind(&place, &sys, &dev).expect_err("no block size");
        assert!(
            matches!(found, Unfound::Unreadable { .. }),
            "{}",
            atomos_error::said(&found)
        );
        std::fs::create_dir_all(sys.join("block/vda/queue")).expect("made");
        std::fs::write(sys.join("block/vda/queue/logical_block_size"), "512\n").expect("written");
        assert!(matches!(behind(&place, &sys, &dev), Err(Unfound::Disk(_))));
        let mut disk = vec![0; 4 * 512];
        disk[512..520].copy_from_slice(b"EFI PART");
        disk[512 + 72..512 + 80].copy_from_slice(&2_u64.to_le_bytes());
        disk[512 + 80..512 + 84].copy_from_slice(&2_u32.to_le_bytes());
        disk[512 + 84..512 + 88].copy_from_slice(&128_u32.to_le_bytes());
        disk[1024 + 128 + 16..1024 + 128 + 32].fill(9);
        std::fs::write(dev.join("vda"), &disk).expect("written");
        assert!(matches!(behind(&place, &sys, &dev), Err(Unfound::Disk(_))));
        std::fs::write(dev.join("vda1"), vec![0; 16 * 512]).expect("written");
        let found = behind(&place, &sys, &dev).expect("found");
        assert_eq!(
            (found.device, found.guid, found.length),
            (dev.join("vda1"), [9; 16], 16 * 512)
        );
        assert!(matches!(
            behind(&root.path().join("none"), &sys, &dev),
            Err(Unfound::NoPartition { .. })
        ));
    }
}
