// SPDX-License-Identifier: Apache-2.0

//! A disk admitted to be written: held, once, to every rule of the command
//! that writes it, and opened as what is written (decision 0133).
//!
//! **Admission comes before the first step.** `atomos install` admits every
//! disk it writes before its build and before it asks for anything, `atomos
//! install --beside` its disk before its build, and `atomos installer
//! write` its destination before it reads a build: whatever would stop the
//! writing -- not root, no disk, a partition, a disk in use, one something
//! else holds -- is said while nothing has been written, for every disk at
//! once (CLI-055 of the command-line standard's draft: what a command would
//! ask is checked before its first step). What was admitted is what is
//! written: the descriptor opened at admission, kept until the disk is
//! written and read back -- never the name again -- so that nothing can take
//! a disk between its admission and its writing. "Nothing has been written"
//! is then true by construction: no disk is written before the last one is
//! admitted.
//!
//! **The policy is a type** ([`Policy`]): what a command may do to the
//! device it names, read by the one admission function, [`admitted`], and
//! [`Found::of`] beneath it.
//!
//! - [`WholeDiskExclusive`], `atomos install` and `atomos installer write`:
//!   the disk is written over whole. Root, a block device, a whole disk --
//!   no partition -- nothing of it mounted, and opened for this program
//!   alone (`O_EXCL`), which the kernel refuses where anything else holds
//!   it: a swap, a RAID, a volume group.
//! - [`SharedDiskBeside`], `atomos install --beside`: the disk holds another
//!   system, whose partitions may be mounted from it -- this machine's root
//!   among them. Root, a block device and a whole disk, opened to be read
//!   and written beside them, never alone: the kernel refuses a disk alone
//!   while a partition of it is mounted.
//! - [`EspExclusive`], the one partition of that disk written beneath a
//!   filesystem, its ESP, admitted once the disk's own table says where it
//!   is, before the build too: the partition the kernel lists there -- what
//!   was opened, by its numbers, never what its name leads to by then --
//!   nothing of it mounted, and opened for this program alone (`O_EXCL`).
//! - A file standing for a disk, under every policy
//!   ([`Disk::FileStandIn`]): a regular file, never one under `/dev`, where
//!   the kernel names its disks; a FIFO or anything else is refused, never
//!   waited on. A file is a disk of 512-byte sectors, or of those
//!   `--sector-size` says; a device says its own and is refused
//!   `--sector-size`.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_image::sector;
use atomos_syscall::fs::{FileType, Mode, OFlags};

use crate::device::Device;

/// Where the kernel names its disks: a file there is no disk.
const DEVICES: &str = "/dev";

/// What a command may do to the device it names: how a block device is
/// held and opened ([`admitted`]). A file standing for a disk is admitted
/// the same under every policy.
pub(crate) trait Policy {
    /// A device admitted under the policy, opened as it is written.
    type Device;

    /// The block device `found`, opened as a path at `at`, of the kernel's
    /// `numbers`, held to the policy and opened as it is written, with what
    /// it is: its size and its sectors.
    ///
    /// # Errors
    ///
    /// Why it will not be written, said before anything is.
    fn device(
        &self,
        at: &Path,
        found: &OwnedFd,
        numbers: (u32, u32),
    ) -> Result<Admitted<Self::Device>, Error>;
}

/// `atomos install` and `atomos installer write`: a whole disk written
/// over, by this program alone ([`Device::admitted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WholeDiskExclusive;

impl Policy for WholeDiskExclusive {
    type Device = Device;

    fn device(
        &self,
        at: &Path,
        found: &OwnedFd,
        numbers: (u32, u32),
    ) -> Result<Admitted<Device>, Error> {
        Device::admitted(at, found, numbers)
    }
}

/// `atomos install --beside`: a whole disk another system lives on, written
/// beside its partitions ([`crate::device::shared`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SharedDiskBeside;

impl Policy for SharedDiskBeside {
    type Device = std::fs::File;

    fn device(
        &self,
        at: &Path,
        found: &OwnedFd,
        numbers: (u32, u32),
    ) -> Result<Admitted<std::fs::File>, Error> {
        crate::device::shared(at, found, numbers)
    }
}

/// `atomos install --beside`'s ESP, the one partition of the shared disk
/// written beneath a filesystem: the partition the kernel lists where the
/// disk's own table puts the ESP, by its numbers, nothing of it mounted,
/// and opened for this program alone ([`crate::device::esp_alone`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct EspExclusive<'a> {
    /// The disk it is the ESP of, as it was named.
    pub(crate) disk: &'a Path,
    /// Its numbers, as the kernel lists the partition where the disk's
    /// table puts the ESP.
    pub(crate) numbers: (u32, u32),
    /// What is mounted, as the mount table says.
    pub(crate) mounts: &'a [atomos_mounts::Mount],
}

impl Policy for EspExclusive<'_> {
    type Device = std::fs::File;

    fn device(
        &self,
        at: &Path,
        found: &OwnedFd,
        numbers: (u32, u32),
    ) -> Result<Admitted<std::fs::File>, Error> {
        crate::device::esp_alone(self, at, found, numbers)
    }
}

/// What an admitted disk is: a device, as its policy opened it, or a file
/// standing for a disk.
#[derive(Debug)]
pub(crate) enum Disk<D> {
    /// A block device, held to the policy and opened as it says.
    Device(D),
    /// A regular file standing for a disk, opened to be read and written.
    FileStandIn(std::fs::File),
}

/// A disk admitted: what is written, opened as it is written, and what it
/// is, read once as it was admitted.
#[derive(Debug)]
pub(crate) struct Admitted<D> {
    /// What is written.
    pub(crate) disk: Disk<D>,
    /// How large it is: a device's size, as the kernel says it to a seek to
    /// its end, or a file's length.
    pub(crate) bytes: u64,
    /// The size of its logical sector, which it is laid out in: a device's,
    /// as the kernel says it (`BLKSSZGET`), or the one a file stands for.
    pub(crate) sector: sector::Size,
    /// Its major and minor numbers, by which `/sys/dev/block` names it:
    /// nought for a file.
    pub(crate) numbers: (u32, u32),
}

impl<D> Admitted<D> {
    /// Whether it is a block device rather than a file.
    pub(crate) const fn is_device(&self) -> bool {
        matches!(self.disk, Disk::Device(_))
    }
}

/// What is at a disk's name, found -- opened as a path once and asked what
/// it is in the same step -- and not yet admitted: what tells it from every
/// other disk named beside it, read of what was opened, never of the name.
#[derive(Debug)]
pub(crate) struct Found {
    at: PathBuf,
    opened: OwnedFd,
    stat: atomos_syscall::fs::Stat,
}

/// What a disk found is, whatever name it was reached by: a block device
/// by the kernel's number for it, anything else by its file system and
/// inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Identity {
    /// A block device, by its device number (`st_rdev`).
    Device(u64),
    /// Anything else, by its file system's device number and its inode.
    Node(u64, u64),
}

impl Found {
    /// What is at `at`, opened as a path with `flags` beside `O_PATH` --
    /// `O_NOFOLLOW`, where a link is not followed -- and asked what it is
    /// (`fstat`) in the same step: what is asked is what was opened. None
    /// where nothing is there.
    ///
    /// # Errors
    ///
    /// A name that cannot be looked at.
    pub(crate) fn opened(at: &Path, flags: OFlags) -> Result<Option<Self>, Error> {
        match atomos_syscall::fs::open(at, OFlags::PATH | OFlags::CLOEXEC | flags, Mode::empty())
            .and_then(|opened| atomos_syscall::fs::fstat(&opened).map(|stat| (opened, stat)))
        {
            Ok((opened, stat)) => Ok(Some(Self {
                at: at.to_path_buf(),
                opened,
                stat,
            })),
            Err(atomos_syscall_process::Errno::NOENT) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("cannot look at {}", at.display())),
        }
    }

    /// What is at `at`, a disk's name, opened as a path, a link followed --
    /// `/dev/disk/by-id` names a disk by a link.
    ///
    /// # Errors
    ///
    /// Nothing there -- under `/dev`, a disk the kernel has not made -- or
    /// a name that cannot be looked at.
    pub(crate) fn at(at: &Path) -> Result<Self, Error> {
        match Self::opened(at, OFlags::empty())? {
            Some(found) => Ok(found),
            None if under_devices(at, u64::MAX) => Err(not_made(at)),
            None => anyhow::bail!(
                "{} is not there, and nothing has been written: name a disk, or a file made the \
                 disk's size",
                at.display()
            ),
        }
    }

    /// What it is, whatever name it was reached by.
    pub(crate) fn identity(&self) -> Identity {
        match FileType::from_raw_mode(self.stat.st_mode) {
            FileType::BlockDevice => Identity::Device(self.stat.st_rdev),
            _ => Identity::Node(self.stat.st_dev, self.stat.st_ino),
        }
    }

    /// Where it was found.
    pub(crate) fn path(&self) -> &Path {
        &self.at
    }

    /// It admitted under the policy `P` as a disk to be written whole or
    /// beside ([`Found::of`]): a file standing for one taken as a disk of
    /// its size.
    ///
    /// # Errors
    ///
    /// An empty file -- a disk's size is a file's -- or what [`Found::of`]
    /// refuses.
    pub(crate) fn admitted<P: Policy>(
        self,
        policy: &P,
        files: Option<sector::Size>,
    ) -> Result<Admitted<P::Device>, Error> {
        let at = self.at.clone();
        let admitted = self.of(policy, files)?;
        if !admitted.is_device() && admitted.bytes == 0 {
            anyhow::bail!(
                "{} is an empty file, and nothing has been written: a file standing for a disk \
                 is made the disk's size first",
                at.display()
            );
        }
        Ok(admitted)
    }

    /// What it is, admitted under the policy `P`: a block device held to
    /// `P` ([`Policy::device`]), or a regular file standing for a disk of
    /// the sectors `files` says -- 512 where it says none -- opened to be
    /// read and written through what was found, whatever is at its name
    /// now.
    ///
    /// # Errors
    ///
    /// A device told its sectors, or what `P` refuses of it; a file under
    /// `/dev`, or one that cannot be written; a link, where it was found
    /// without following one, said with where it leads; or what is neither
    /// a disk nor a file -- a directory, a FIFO -- each before anything is
    /// written.
    pub(crate) fn of<P: Policy>(
        self,
        policy: &P,
        files: Option<sector::Size>,
    ) -> Result<Admitted<P::Device>, Error> {
        let (at, stat) = (&self.at, &self.stat);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::BlockDevice => match files {
                None => policy.device(
                    at,
                    &self.opened,
                    (
                        atomos_syscall::fs::major(stat.st_rdev),
                        atomos_syscall::fs::minor(stat.st_rdev),
                    ),
                ),
                Some(_) => anyhow::bail!(
                    "{} is a device, whose sectors the kernel says: --sector-size is for a disk \
                     that is a file, and nothing has been written",
                    at.display()
                ),
            },
            FileType::RegularFile if under_devices(at, stat.st_dev) => anyhow::bail!(
                "{} is a file under {DEVICES}, where the kernel names its disks: no disk, and \
                 nothing has been written to it -- name the disk the kernel made",
                at.display()
            ),
            FileType::RegularFile => {
                let file = reopened(&self.opened, OFlags::RDWR).with_context(|| {
                    format!(
                        "cannot write {}, and nothing has been written",
                        at.display()
                    )
                })?;
                Ok(Admitted {
                    disk: Disk::FileStandIn(file),
                    // Its length as its file system says it: the file is
                    // written from its start.
                    bytes: stat.st_size.cast_unsigned(),
                    sector: files.unwrap_or(sector::Size::Bytes512),
                    numbers: (0, 0),
                })
            }
            FileType::Symlink => {
                let leads = std::fs::read_link(at)
                    .map_or_else(|_| "somewhere".to_owned(), |to| to.display().to_string());
                anyhow::bail!(
                    "{} is a link to {leads}, and a disk is written by its own name: name what it \
                     leads to -- nothing has been written",
                    at.display()
                )
            }
            _ => anyhow::bail!(
                "{} is neither a disk nor a file, and nothing has been written: name the disk, \
                 /dev/sdb for example, or a file",
                at.display()
            ),
        }
    }
}

/// The disk at `at` found ([`Found::at`]) and admitted under the policy
/// `P` ([`Found::admitted`]).
///
/// # Errors
///
/// As [`Found::at`] and [`Found::admitted`].
pub(crate) fn admitted<P: Policy>(
    at: &Path,
    policy: &P,
    files: Option<sector::Size>,
) -> Result<Admitted<P::Device>, Error> {
    Found::at(at)?.admitted(policy, files)
}

/// Why nothing is at `at`, under `/dev`, where only the kernel makes a
/// disk: it has made none there.
pub(crate) fn not_made(at: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{} is not there, and a disk under {DEVICES} is one the kernel made: is the disk in? \
         Nothing has been written -- `lsblk` lists the disks it has made",
        at.display()
    )
}

/// Whether `at`, on the file system numbered `filesystem`, lies where the
/// kernel names its disks: under `/dev` by its name, or on the file system
/// `/dev` is however it is reached -- a link to a directory of it among the
/// way, a mount of it elsewhere -- where `/dev` is a file system of its own.
pub(crate) fn under_devices(at: &Path, filesystem: u64) -> bool {
    let number = |path: &str| atomos_syscall::fs::stat(path).ok().map(|stat| stat.st_dev);
    under(at, filesystem, (number(DEVICES), number("/")))
}

/// Whether `at`, on the file system numbered `filesystem`, lies under
/// `/dev`, whose file system is numbered `devices` and the root's `root`:
/// by its name, or on `/dev`'s file system where that is not the root's --
/// a system without a `/dev` of its own, a chroot's, has its files there.
fn under(at: &Path, filesystem: u64, (devices, root): (Option<u64>, Option<u64>)) -> bool {
    std::path::absolute(at).is_ok_and(|at| at.starts_with(DEVICES))
        || (devices != root && devices == Some(filesystem))
}

/// What `found`, opened as a path, is, opened again through its descriptor
/// with `flags`: the same file, whatever is at its name now.
///
/// # Errors
///
/// What the kernel refuses: a file this user may not write, a device
/// something else holds (`EBUSY`, under `O_EXCL`).
pub(crate) fn reopened(
    found: &OwnedFd,
    flags: OFlags,
) -> Result<std::fs::File, atomos_syscall_process::Errno> {
    atomos_syscall::fs::open(
        format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(found)),
        flags | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    use atomos_image::sector;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Admitted, Disk, Found, SharedDiskBeside, WholeDiskExclusive, admitted};

    /// The first whole disk this machine's kernel names under `/dev`, where
    /// there is one: what a test that is not root is refused.
    pub(crate) fn a_disk_of_this_machine() -> Option<PathBuf> {
        disks_of_this_machine().next()
    }

    /// Every disk of this machine that has its node in `/dev`.
    pub(crate) fn disks_of_this_machine() -> impl Iterator<Item = PathBuf> {
        std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| Path::new("/dev").join(entry.file_name()))
            .filter(|path| path.exists())
    }

    /// What admitting `at` under either policy says, refused.
    fn refused_by_either(at: &Path, files: Option<sector::Size>) -> [String; 2] {
        [
            admitted(at, &WholeDiskExclusive, files)
                .map(drop)
                .map_err(|error| atomos_error::said(error.as_ref()))
                .expect_err("refused for the whole disk"),
            admitted(at, &SharedDiskBeside, files)
                .map(drop)
                .map_err(|error| atomos_error::said(error.as_ref()))
                .expect_err("refused beside"),
        ]
    }

    /// The file a file stand-in was opened as.
    fn stand_in<D>(admitted: Admitted<D>) -> std::fs::File {
        match admitted.disk {
            Disk::FileStandIn(file) => file,
            Disk::Device(_) => panic!("a file was admitted as a device"),
        }
    }

    #[test]
    fn a_file_standing_for_a_disk_is_admitted_under_either_policy_as_a_disk_of_its_size() {
        // Partition: a regular file of a disk's size, under each policy and
        // of each sector size a disk has (decision 0133: 512 unless
        // --sector-size says 4096).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("disk.raw");
        std::fs::File::create(&at)
            .and_then(|file| file.set_len(3 << 20))
            .expect("a disk");
        for (files, sector) in [
            (None, sector::Size::Bytes512),
            (Some(sector::Size::Bytes4096), sector::Size::Bytes4096),
        ] {
            let whole = admitted(&at, &WholeDiskExclusive, files).expect("admitted");
            assert_eq!(
                (whole.bytes, whole.sector, whole.numbers, whole.is_device()),
                (3 << 20, sector, (0, 0), false)
            );
            let beside = admitted(&at, &SharedDiskBeside, files).expect("admitted");
            assert_eq!(
                (
                    beside.bytes,
                    beside.sector,
                    beside.numbers,
                    beside.is_device()
                ),
                (3 << 20, sector, (0, 0), false)
            );
        }
    }

    #[test]
    fn a_disk_reached_by_a_link_is_admitted_as_what_it_opens_never_by_the_link_s_name() {
        // QA's `install --beside /dev/disk/by-id/usb-...`: the size read by
        // the link's name, which names no device -- or, named like one,
        // another -- once was; every fact is the opened file's.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let disk = at.join("stand-in.raw");
        std::fs::File::create(&disk)
            .and_then(|file| file.set_len(3 << 20))
            .expect("a disk");
        let by_id = at.join("disk/by-id");
        std::fs::create_dir_all(&by_id).expect("made");
        for name in ["usb-SanDisk_Extreme_55AE_323334-0:0", "sda", "nvme0n1"] {
            let link = by_id.join(name);
            std::os::unix::fs::symlink(&disk, &link).expect("a link");
            let admitted = admitted(&link, &WholeDiskExclusive, None).expect("admitted");
            assert_eq!(
                (admitted.bytes, admitted.numbers, admitted.is_device()),
                (3 << 20, (0, 0), false),
                "{name}"
            );
        }
    }

    #[test]
    fn what_is_written_is_what_was_admitted_whatever_is_put_at_its_name_after() {
        // State transition: admitted, then another file put at the name --
        // what is written is the file admitted, and the one put there is
        // left as it was.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("disk.raw");
        std::fs::write(&at, [0u8; 4096]).expect("a disk");
        let admitted = admitted(&at, &WholeDiskExclusive, None).expect("admitted");
        moved(
            Name::path(&at),
            Name::path(&directory.path().join("admitted.raw")),
            Existing::Refused,
        )
        .expect("moved");
        std::fs::write(&at, b"put there after").expect("written");
        let mut file = stand_in(admitted);
        std::io::Write::write_all(&mut file, b"written").expect("written");
        assert_eq!(std::fs::read(&at).expect("there"), b"put there after");
        assert_eq!(
            &std::fs::read(directory.path().join("admitted.raw")).expect("there")[..7],
            b"written"
        );
    }

    #[test]
    fn what_is_no_disk_of_a_size_is_refused_by_either_policy_before_anything_is_written() {
        // Partition of what may be at a name: nothing, an empty file, a
        // directory, a FIFO -- refused, never waited on -- and a file this
        // user may not write; each said with "nothing has been written".
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let empty = at.join("empty.raw");
        std::fs::write(&empty, b"").expect("written");
        let fifo = at.join("fifo");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &fifo,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        for (path, why) in [
            (at.join("missing"), "is not there"),
            (empty, "is an empty file"),
            (at.to_path_buf(), "is neither a disk nor a file"),
            (fifo, "is neither a disk nor a file"),
        ] {
            for said in refused_by_either(&path, None) {
                assert!(
                    said.starts_with(&format!("{} {why}", path.display()))
                        && said.contains("nothing has been written"),
                    "{said}"
                );
            }
        }
        // Root writes any file: only where this is not root.
        if !atomos_syscall::process::geteuid().is_root() {
            let fixed = at.join("fixed.raw");
            std::fs::write(&fixed, b"x").expect("written");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes the file it just wrote to provoke a refusal"
            )]
            std::fs::set_permissions(&fixed, std::os::unix::fs::PermissionsExt::from_mode(0o444))
                .expect("read-only");
            for said in refused_by_either(&fixed, None) {
                assert!(
                    said.starts_with(&format!("cannot write {}", fixed.display())),
                    "{said}"
                );
            }
            assert_eq!(std::fs::read(&fixed).expect("there"), b"x");
        }
    }

    #[test]
    fn a_name_that_cannot_be_looked_at_is_said_with_why() {
        // Under a file, which nothing is under (ENOTDIR): said as what was
        // asked, not as a disk not there.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(&file, b"x").expect("written");
        for said in refused_by_either(&file.join("disk"), None) {
            assert!(said.starts_with("cannot look at "), "{said}");
        }
    }

    #[test]
    fn a_link_found_without_following_it_is_refused_with_where_it_leads() {
        // `atomos installer write` opens its destination without following
        // a link (decision 0133): a link is said, and where it leads.
        let directory = tempfile::tempdir().expect("a directory");
        let link = directory.path().join("link.img");
        std::os::unix::fs::symlink(directory.path().join("gone"), &link).expect("a link");
        let found = || {
            Found::opened(&link, atomos_syscall::fs::OFlags::NOFOLLOW)
                .expect("looked at")
                .expect("there")
        };
        let said = atomos_error::said(
            found()
                .of(&WholeDiskExclusive, None)
                .map(drop)
                .expect_err("a link")
                .as_ref(),
        );
        assert!(
            said.starts_with(&format!(
                "{} is a link to {}",
                link.display(),
                directory.path().join("gone").display()
            )),
            "{said}"
        );
        // Taken away since it was found: said all the same.
        let before = found();
        std::fs::remove_file(&link).expect("removed");
        let said = atomos_error::said(
            before
                .of(&WholeDiskExclusive, None)
                .map(drop)
                .expect_err("a link")
                .as_ref(),
        );
        // Nothing there now: none found.
        assert!(
            Found::opened(&link, atomos_syscall::fs::OFlags::NOFOLLOW)
                .expect("looked at")
                .is_none()
        );
        assert!(said.contains("is a link to somewhere"), "{said}");
    }

    #[test]
    fn a_device_is_refused_its_sectors_and_to_anybody_but_root_before_anything_is_written() {
        // Boundary of who may write a device: root, under either policy --
        // asked first, as the one a person can do something about at once;
        // and a device says its sectors itself, under either policy.
        let Some(disk) = a_disk_of_this_machine() else {
            return;
        };
        for said in refused_by_either(&disk, Some(sector::Size::Bytes512)) {
            assert!(
                said.contains("--sector-size is for a disk that is a file")
                    && said.contains("nothing has been written"),
                "{said}"
            );
        }
        // Only where this is not root: as root the refusal would not come,
        // and no test writes onto a real disk.
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        for said in refused_by_either(&disk, None) {
            assert!(
                said.starts_with(&format!("writing onto {} needs root", disk.display()))
                    && said.contains("nothing has been written")
                    && said.contains("root never builds"),
                "{said}"
            );
        }
    }

    #[test]
    fn a_file_under_dev_is_no_disk_and_is_refused() {
        // Decision 0133: under /dev only a device is written. /dev/shm is a
        // file system of its own on every Linux system, so a file there is
        // under /dev by its name alone.
        let Ok(directory) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let at = directory.path().join("disk.raw");
        std::fs::write(&at, [0u8; 512]).expect("written");
        for said in refused_by_either(&at, None) {
            assert!(
                said.starts_with(&format!("{} is a file under /dev", at.display())),
                "{said}"
            );
        }
        assert!(super::under_devices(Path::new("/dev/sdb"), 0));
        assert!(!super::under_devices(Path::new("/srv/disk.raw"), u64::MAX));
    }

    #[test]
    fn a_file_is_under_dev_by_its_name_or_on_dev_s_own_file_system_alone() {
        // Partition: by the name; on /dev's file system where it is one of
        // its own; and on a system whose /dev is no file system of its own
        // -- a chroot's -- every file is on the root's, and none under /dev
        // for it.
        let at = Path::new("/srv/disk.raw");
        assert!(super::under(Path::new("/dev/sdb"), 1, (Some(5), Some(1))));
        assert!(super::under(at, 5, (Some(5), Some(1))));
        assert!(!super::under(at, 1, (Some(5), Some(1))));
        assert!(!super::under(at, 1, (Some(1), Some(1))));
        assert!(!super::under(at, 5, (None, Some(1))));
    }

    #[test]
    fn a_disk_found_is_told_apart_by_what_it_is_never_by_its_name() {
        // Equivalence: a file found by its name, by a link to it and by a
        // hard link to it is one disk; another file is another.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let disk = at.join("disk.raw");
        std::fs::write(&disk, [0u8; 512]).expect("a disk");
        let other = at.join("other.raw");
        std::fs::write(&other, [0u8; 512]).expect("a disk");
        std::os::unix::fs::symlink(&disk, at.join("link.raw")).expect("a link");
        std::fs::hard_link(&disk, at.join("hard.raw")).expect("a hard link");
        let identity = |name: &str| Found::at(&at.join(name)).expect("found").identity();
        let node = |path: &Path| {
            let metadata = std::fs::metadata(path).expect("there");
            super::Identity::Node(
                std::os::unix::fs::MetadataExt::dev(&metadata),
                std::os::unix::fs::MetadataExt::ino(&metadata),
            )
        };
        for name in ["disk.raw", "link.raw", "hard.raw"] {
            assert_eq!(identity(name), node(&disk), "{name}");
        }
        assert_eq!(identity("other.raw"), node(&other));
        assert_eq!(
            Found::at(&at.join("link.raw")).expect("found").path(),
            at.join("link.raw")
        );
        // A device by the kernel's number for it, whatever its name.
        if let Some(device) = a_disk_of_this_machine() {
            assert!(matches!(
                Found::at(&device).expect("found").identity(),
                super::Identity::Device(_)
            ));
        }
        // Nothing under /dev: the kernel made no such disk.
        let said = atomos_error::said(
            Found::at(Path::new("/dev/atomos-no-such-disk"))
                .expect_err("not there")
                .as_ref(),
        );
        assert!(
            said.starts_with(
                "/dev/atomos-no-such-disk is not there, and a disk under /dev is one the kernel \
                 made: is the disk in?"
            ),
            "{said}"
        );
    }
}
