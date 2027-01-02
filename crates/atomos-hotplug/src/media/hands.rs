// SPDX-License-Identifier: Apache-2.0

//! What the media service does to the machine: a volume mounted below
//! `/run/media/<person>/` by the kernel's own driver, a mount taken down,
//! a drive let go and its port turned off. [`Hands`] is the seam a test
//! records the acts at; [`Machine`] does them.
//!
//! **Every mount** takes the file system's kernel type from the owner's
//! list ([`atomos_media_interface::FILE_SYSTEMS`]), never a type the
//! kernel finds for itself, with `nosuid`, `nodev`, `noexec` and
//! `nosymfollow` ([`atomos_media_interface::FLAGS`]), read-only where the
//! list says so, and the list's own options -- the person's numbers as
//! the owners of a file system that has none. **Read-only is not written**
//! (acts-r9): a read-only mount is handed the option that keeps its
//! journal from being replayed (`FileSystem::unreplayed`: ext4's
//! `noload`, XFS's `norecovery`, Btrfs's `rescue=nologreplay`). Its block
//! device is not set read-only (`BLKROSET`), which atomos-syscall does not
//! make yet: until it does, ext4's clean-up of the orphans its last writer
//! left (`ext4_orphan_cleanup`) still writes beneath a read-only mount of
//! a writable device. The device mounted is the
//! one the round found: `/dev/<name>` is mounted only while it is the
//! block device of the volume's number.
//!
//! **The person's directory**, `/run/media/<person>`, is root's and the
//! person's group's, `0750`, as udisks makes it with an ACL: the person
//! reaches what is mounted for them, and nobody else does. A mount's own
//! directory is named for the volume's label, else its UUID, else the
//! device, made safe -- no `/`, no leading `.` that would hide it -- and
//! numbered where the name is taken, as udisks numbers it.
//!
//! **Taken down**, a mount is unmounted -- the kernel writes what it holds
//! first -- and its directory removed; a volume gone is detached at once,
//! whatever still holds it open. **A drive let go** after its volumes:
//! a SCSI disk's `delete` makes the kernel write the disk's cache and stop
//! it, and a USB device's `remove` turns its port off, where the kernel
//! offers either.

use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use atomos_media_interface::{FLAGS, FileSystem, Flag};
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall_process::Errno;

use super::volumes::{Drive, Volume};
use crate::presence::Person;

/// Why an act failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// A directory could not be made, given or removed.
    #[error("{} could not be made ready", path.display())]
    Directory {
        /// The directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// `/dev/<name>` is not the block device the round found.
    #[error("{} is not the block device {}:{}", path.display(), number.0, number.1)]
    Device {
        /// The device's path.
        path: PathBuf,
        /// The number it was found with.
        number: (u32, u32),
    },
    /// The kernel refused the mount.
    #[error("the kernel refused to mount {} as {kind}", path.display())]
    Mount {
        /// The device.
        path: PathBuf,
        /// The kernel's type it was mounted as.
        kind: &'static str,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// The kernel refused the unmount: [`Errno::BUSY`] where something
    /// uses it.
    #[error("the kernel refused to unmount {place}")]
    Unmount {
        /// Where it is mounted.
        place: String,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// The mounter could not be reached, or did not answer.
    #[error("the mounter at {} could not be asked", socket.display())]
    Mounter {
        /// Its socket.
        socket: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The mounter refused.
    #[error("the mounter refused to {asked}: {why}")]
    Refused {
        /// What it was asked.
        asked: String,
        /// Why it refused.
        why: String,
    },
    /// A switch of the drive's could not be written.
    #[error("{} could not be written", path.display())]
    PowerOff {
        /// The switch.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// What the service does to the machine, where a test records it.
pub trait Hands {
    /// `volume` mounted as `file_system` for `person`, read-only where
    /// `read_only` -- and then its journal or log not replayed
    /// ([`FileSystem::read_only`], acts-r9 item 1): where.
    ///
    /// # Errors
    ///
    /// [`Failure`], nothing left behind.
    fn mount(
        &mut self,
        volume: &Volume,
        file_system: &'static FileSystem,
        read_only: bool,
        person: &Person,
    ) -> Result<String, Failure>;

    /// The mount at `place` taken down, detached where its volume is
    /// `gone`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unmount`], the mount left as it was.
    fn unmount(&mut self, place: &str, gone: bool) -> Result<(), Failure>;

    /// `drive` let go and its port turned off, its volumes unmounted
    /// first.
    ///
    /// # Errors
    ///
    /// [`Failure::PowerOff`].
    fn power_off(&mut self, drive: &Drive) -> Result<(), Failure>;
}

/// The machine whose `/dev` is `devices` and whose people's media are
/// mounted below `media` (`/run/media`).
#[derive(Debug, Clone)]
pub struct Machine {
    /// `/dev`.
    pub devices: PathBuf,
    /// [`atomos_media_interface::PLACE`].
    pub media: PathBuf,
}

/// The flags of every mount: [`FLAGS`], and read-only where the list says.
#[must_use]
pub fn flags(file_system: &FileSystem) -> MountFlags {
    let mut flags = FLAGS
        .iter()
        .map(|flag| match flag {
            Flag::NoSetIds => MountFlags::NOSUID,
            Flag::NoDevices => MountFlags::NODEV,
            Flag::NoExecution => MountFlags::NOEXEC,
            Flag::NoSymbolicLinks => MountFlags::NOSYMFOLLOW,
        })
        .fold(MountFlags::empty(), |flags, flag| flags | flag);
    if !file_system.writable {
        flags |= MountFlags::RDONLY;
    }
    flags
}

/// The name of `volume`'s directory: its label, else its UUID, else its
/// device's name, made safe to be one part of a path that nothing hides.
#[must_use]
pub fn directory_name(volume: &Volume) -> String {
    let name = volume
        .label
        .as_deref()
        .or(volume.uuid.as_deref())
        .unwrap_or(&volume.name);
    let mut safe: String = name
        .chars()
        .map(|character| match character {
            '/' | '\0' => '_',
            other => other,
        })
        .collect();
    if safe.starts_with('.') {
        safe.replace_range(..1, "_");
    }
    if safe.is_empty() {
        volume.name.clone()
    } else {
        safe
    }
}

/// Whether the kernel's answer `errno` to an unmount says that what was
/// asked holds already: nothing mounted at the place (`EINVAL`), or no
/// place (`ENOENT`).
fn unmounted_already(errno: Errno) -> bool {
    errno == Errno::INVAL || errno == Errno::NOENT
}

/// The device number `rdev` as its major and minor.
const fn split(rdev: u64) -> (u32, u32) {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the kernel's device numbers are 12 and 20 bits"
    )]
    (major as u32, minor as u32)
}

/// `path` made as a directory of `mode` -- the service's, root's --, where
/// it is not, and given `mode` and `group` as it is made; one that is there
/// already of another mode, group or owner is refused, never given either: a
/// person's directory is not handed to whoever is named next, and what
/// another put in the way is said, not mended (the service alone makes
/// them, below `/run`, anew at each start of the machine).
fn ready(path: &Path, mode: u32, group: Option<u32>) -> Result<(), Failure> {
    let failed = |source| Failure::Directory {
        path: path.to_path_buf(),
        source,
    };
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the directory just made gets the group it is made for"
            )]
            std::os::unix::fs::chown(path, None, group).map_err(failed)?;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the directory just made gets its mode whatever the umask \
                          took from it"
            )]
            let given =
                std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode));
            given.map_err(failed)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let directory = std::fs::symlink_metadata(path).map_err(failed)?;
            if !directory.is_dir() {
                return Err(failed(std::io::ErrorKind::NotADirectory.into()));
            }
            if group.is_some_and(|group| group != directory.gid())
                || directory.mode() & 0o7777 != mode
                || directory.uid() != atomos_syscall::process::geteuid().as_raw()
            {
                return Err(failed(std::io::ErrorKind::PermissionDenied.into()));
            }
            Ok(())
        }
        Err(error) => Err(failed(error)),
    }
}

impl Hands for Machine {
    fn mount(
        &mut self,
        volume: &Volume,
        file_system: &'static FileSystem,
        read_only: bool,
        person: &Person,
    ) -> Result<String, Failure> {
        let file_system = &if read_only {
            file_system.read_only()
        } else {
            *file_system
        };
        let device = self.devices.join(&volume.name);
        let is_it = std::fs::metadata(&device).is_ok_and(|metadata| {
            metadata.file_type().is_block_device() && split(metadata.rdev()) == volume.number
        });
        if !is_it {
            return Err(Failure::Device {
                path: device,
                number: volume.number,
            });
        }
        ready(&self.media, 0o755, None)?;
        let people = self.media.join(&person.name);
        ready(&people, 0o750, Some(person.gid))?;
        let name = directory_name(volume);
        let mut place = people.join(&name);
        let mut count = 1;
        loop {
            match std::fs::DirBuilder::new().mode(0o700).create(&place) {
                Ok(()) => break,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    place = people.join(format!("{name}{count}"));
                    count += 1;
                }
                Err(source) => {
                    return Err(Failure::Directory {
                        path: place,
                        source,
                    });
                }
            }
        }
        let data = file_system.data(person.uid, person.gid);
        if let Err(source) = atomos_syscall::mount::mount(
            &device,
            &place,
            file_system.kernel,
            flags(file_system),
            data.as_str(),
        ) {
            // The directory goes with the mount that failed; were it to
            // stay, it would only be an empty name in the person's way.
            let _ = std::fs::remove_dir(&place);
            return Err(Failure::Mount {
                path: device,
                kind: file_system.kernel,
                source,
            });
        }
        Ok(place.to_string_lossy().into_owned())
    }

    fn unmount(&mut self, place: &str, gone: bool) -> Result<(), Failure> {
        let mut flags = UnmountFlags::NOFOLLOW;
        if gone {
            flags |= UnmountFlags::DETACH;
        }
        match atomos_syscall::mount::unmount(place, flags) {
            // Not mounted there, or not there at all: what was asked holds
            // already -- a mount taken down by another, or a detach asked
            // again after one that the kernel did and its answer missed.
            Ok(()) => {}
            Err(source) if unmounted_already(source) => {}
            Err(source) => {
                return Err(Failure::Unmount {
                    place: place.to_owned(),
                    source,
                });
            }
        }
        // Its directory goes with it; where something else was put there
        // meanwhile, it stays as that is.
        let _ = std::fs::remove_dir(place);
        Ok(())
    }

    fn power_off(&mut self, drive: &Drive) -> Result<(), Failure> {
        let switches = [
            drive.scsi.as_ref().map(|scsi| scsi.join("delete")),
            drive.usb.as_ref().map(|usb| usb.join("remove")),
        ];
        for switch in switches.into_iter().flatten() {
            std::fs::write(&switch, "1").map_err(|source| Failure::PowerOff {
                path: switch,
                source,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_media_interface::of;
    use atomos_syscall::mount::MountFlags;
    use atomos_syscall_process::Errno;

    use super::{Failure, Hands, Machine, directory_name, flags, split};
    use crate::media::volumes::{Drive, Volume};

    fn volume(label: Option<&str>, uuid: Option<&str>) -> Volume {
        Volume {
            name: "sdb1".to_owned(),
            disk: "sdb".to_owned(),
            number: (8, 17),
            signature: Some("vfat".to_owned()),
            label: label.map(str::to_owned),
            uuid: uuid.map(str::to_owned),
            first_handled: None,
            port: None,
            serial: None,
        }
    }

    /// Verifies: REQ-PERIPHERAL-139. Technique: partition. Oracle: specification.
    /// The flags of each file system of the owner's list: `nosuid`,
    /// `nodev`, `noexec` and `nosymfollow` on every one, read-only on
    /// NTFS, UDF and ISO 9660 alone (D-20261223-0532-2, Q-636); the
    /// breaker: a mount without `nosuid` is no mount the service makes.
    #[test]
    fn every_mount_is_nosuid_nodev_noexec_nosymfollow_and_read_only_as_listed() {
        let always =
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::NOSYMFOLLOW;
        for (signature, read_only) in [
            ("vfat", false),
            ("exfat", false),
            ("ext4", false),
            ("btrfs", false),
            ("xfs", false),
            ("ntfs", true),
            ("udf", true),
            ("iso9660", true),
        ] {
            let file_system = of(signature).expect("on the list");
            let made = flags(file_system);
            assert!(made.contains(always), "{signature}");
            assert_eq!(made.contains(MountFlags::RDONLY), read_only, "{signature}");
            assert_eq!(
                made.difference(always | MountFlags::RDONLY),
                MountFlags::empty()
            );
        }
    }

    /// Verifies: REQ-PERIPHERAL-139. Technique: partition. Oracle: specification.
    /// A mount's directory: the label, else the UUID, else the device's
    /// name; a `/` or a NUL made `_`, a leading `.` -- which hides a path
    /// from Files' sidebar (GIO's first rule) -- made `_`, and an empty
    /// label the device's name.
    #[test]
    fn a_mount_s_directory_is_named_for_its_label_made_safe() {
        assert_eq!(
            directory_name(&volume(Some("FOTOS"), Some("1A2B"))),
            "FOTOS"
        );
        assert_eq!(
            directory_name(&volume(None, Some("1A2B-3C4D"))),
            "1A2B-3C4D"
        );
        assert_eq!(directory_name(&volume(None, None)), "sdb1");
        assert_eq!(directory_name(&volume(Some("a/../b\0"), None)), "a_.._b_");
        assert_eq!(directory_name(&volume(Some(".hidden"), None)), "_hidden");
        assert_eq!(directory_name(&volume(Some(""), None)), "sdb1");
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: boundary. Oracle: specification.
    /// The kernel's device numbers (`include/linux/kdev_t.h`'s
    /// `new_decode_dev`, glibc's `gnu_dev_major` and `gnu_dev_minor`): the
    /// small ones of SCSI disks, and a major and a minor past their old
    /// eight bits.
    #[test]
    fn a_device_number_splits_into_its_major_and_minor() {
        assert_eq!(split(0x0811), (8, 17));
        assert_eq!(split(0xb300), (179, 0));
        assert_eq!(
            split((0x0000_0103 << 8) | (0x12_345 & 0xff) | ((0x12_345 & !0xff) << 12)),
            (259, 0x12_345)
        );
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: fault-injection. Oracle: specification.
    /// A device that is not the block device found -- a plain file in its
    /// place -- is never mounted, and nothing is left behind of the try;
    /// a directory where the person's should be made is a failure said.
    #[test]
    fn a_device_that_is_not_the_one_found_is_never_mounted() {
        let root = tempfile::tempdir().expect("a directory");
        let devices = root.path().join("dev");
        std::fs::create_dir(&devices).expect("its /dev");
        std::fs::write(devices.join("sdb1"), "").expect("not a device");
        let mut machine = Machine {
            devices,
            media: root.path().join("media"),
        };
        let person = crate::presence::Person {
            uid: atomos_syscall::process::getuid().as_raw(),
            gid: atomos_syscall::process::getgid().as_raw(),
            name: "anna".to_owned(),
        };
        let failed = machine
            .mount(
                &volume(Some("FOTOS"), None),
                of("vfat").expect("listed"),
                false,
                &person,
            )
            .expect_err("not the device");
        assert!(
            failed.to_string().ends_with("is not the block device 8:17"),
            "{}",
            atomos_error::said(&failed)
        );
        assert!(!root.path().join("media/anna/FOTOS").exists());
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: fault-injection. Oracle: specification.
    /// A mount the kernel refuses -- the test's account may mount nothing
    /// -- of the very block device found, read-only as asked, is said, and
    /// its directory goes with it, made beside a name taken already; and a
    /// directory the kernel cannot make, its name too long, is said, nothing
    /// mounted.
    #[test]
    fn a_mount_the_kernel_refuses_leaves_no_directory_and_one_it_cannot_make_is_said() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        // A block device of the machine's own whose mount fails for root
        // too: a loop device the kernel holds no backing for, its size 0 --
        // never a disk or a loop device another has attached, which root
        // could mount.
        let devices = Path::new("/dev");
        let unattached = |name: &str| {
            std::fs::read_to_string(Path::new("/sys/block").join(name).join("size"))
                .is_ok_and(|size| size.trim() == "0")
        };
        let mut block: Vec<(String, u64)> = std::fs::read_dir(devices)
            .expect("/dev")
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let metadata = entry.metadata().ok()?;
                let name = entry.file_name().into_string().ok()?;
                (metadata.file_type().is_block_device()
                    && name.starts_with("loop")
                    && unattached(&name))
                .then_some((name, metadata.rdev()))
            })
            .collect();
        block.sort();
        let (name, rdev) = block.first().cloned().expect("an unattached loop device");
        let root = tempfile::tempdir().expect("a directory");
        let mut machine = Machine {
            devices: devices.to_path_buf(),
            media: root.path().join("media"),
        };
        let person = crate::presence::Person {
            uid: atomos_syscall::process::getuid().as_raw(),
            gid: atomos_syscall::process::getgid().as_raw(),
            name: "anna".to_owned(),
        };
        // Her directory as the service makes it: one it finds in another
        // mode is refused before any mount is asked.
        super::ready(&machine.media, 0o755, None).expect("made");
        super::ready(&machine.media.join("anna"), 0o750, Some(person.gid)).expect("made");
        let taken = root.path().join("media/anna/FOTOS");
        std::fs::create_dir(&taken).expect("a name taken");
        let found = |label: &str| Volume {
            name: name.clone(),
            number: split(rdev),
            ..volume(Some(label), None)
        };
        let failed = machine
            .mount(&found("FOTOS"), of("vfat").expect("listed"), true, &person)
            .expect_err("refused");
        assert!(
            matches!(&failed, Failure::Mount { kind: "vfat", .. }),
            "{}",
            atomos_error::said(&failed)
        );
        assert!(taken.exists(), "another's directory left as it was");
        assert!(!root.path().join("media/anna/FOTOS1").exists());
        let failed = machine
            .mount(
                &found(&"x".repeat(300)),
                of("vfat").expect("listed"),
                false,
                &person,
            )
            .expect_err("no directory");
        assert!(
            matches!(&failed, Failure::Directory { .. }),
            "{}",
            atomos_error::said(&failed)
        );
    }

    /// Verifies: REQ-PERIPHERAL-139. Technique: fault-injection. Oracle: specification.
    /// The people's directory, then the person's, made as the service makes
    /// them -- `0755`, and `0750` the person's group's --, the person's
    /// never given to another group, one found in another mode refused and
    /// left as it was, and a file where one of them belongs said as a
    /// failure, nothing mounted.
    #[test]
    fn the_person_s_directory_is_made_theirs_and_a_file_in_its_way_is_said() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = tempfile::tempdir().expect("a directory");
        let media = root.path().join("media");
        let gid = atomos_syscall::process::getgid().as_raw();
        super::ready(&media, 0o755, None).expect("made");
        super::ready(&media.join("anna"), 0o750, Some(gid)).expect("made");
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o7777
        };
        assert_eq!(mode(&media), 0o755);
        assert_eq!(mode(&media.join("anna")), 0o750);
        super::ready(&media, 0o755, None).expect("as it was made");
        let other = root.path().join("other");
        std::fs::create_dir(&other).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own directory, in a mode not the service's"
        )]
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).expect("changed");
        assert!(
            super::ready(&other, 0o755, None).is_err(),
            "a directory of another mode taken as it is"
        );
        assert_eq!(mode(&other), 0o700, "left as it was");
        assert_eq!(
            std::fs::metadata(media.join("anna")).expect("there").gid(),
            gid
        );
        super::ready(&media.join("anna"), 0o750, Some(gid)).expect("hers again");
        assert!(
            super::ready(&media.join("anna"), 0o750, Some(gid.wrapping_add(1))).is_err(),
            "her directory handed to another group"
        );
        assert_eq!(
            std::fs::metadata(media.join("anna")).expect("there").gid(),
            gid,
            "still hers"
        );
        std::fs::write(root.path().join("file"), "").expect("a file");
        let failed = super::ready(&root.path().join("file"), 0o755, None).expect_err("a file");
        assert!(
            failed.to_string().ends_with("file could not be made ready"),
            "{}",
            atomos_error::said(&failed)
        );
        assert!(super::ready(&root.path().join("file/below"), 0o755, None).is_err());
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// A drive let go writes `1` to its SCSI device's `delete`, then its
    /// USB device's `remove`; one that has neither writes nothing, and a
    /// switch that cannot be written is said.
    #[test]
    fn a_drive_let_go_writes_its_scsi_and_usb_switches_in_turn() {
        let root = tempfile::tempdir().expect("a directory");
        let scsi = root.path().join("scsi");
        let usb = root.path().join("usb");
        std::fs::create_dir(&scsi).expect("a device");
        std::fs::create_dir(&usb).expect("a device");
        let mut machine = Machine {
            devices: root.path().join("dev"),
            media: root.path().join("media"),
        };
        let drive = Drive {
            disk: "sdb".to_owned(),
            scsi: Some(scsi.clone()),
            usb: Some(usb.clone()),
        };
        machine.power_off(&drive).expect("let go");
        assert_eq!(
            std::fs::read_to_string(scsi.join("delete")).expect("written"),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(usb.join("remove")).expect("written"),
            "1"
        );
        let card = Drive {
            disk: "mmcblk0".to_owned(),
            scsi: None,
            usb: None,
        };
        machine.power_off(&card).expect("nothing to write");
        let gone = Drive {
            usb: Some(root.path().join("nowhere")),
            ..card
        };
        let failed = machine.power_off(&gone).expect_err("no such switch");
        assert!(
            failed
                .to_string()
                .ends_with("nowhere/remove could not be written"),
            "{}",
            atomos_error::said(&failed)
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: fault-injection. Oracle: specification.
    /// An unmount the kernel refuses -- the test's account may unmount
    /// nothing -- is said with the place, and the directory stays; the
    /// kernel's word that nothing is mounted there, or that there is no
    /// such place, is the unmount done.
    #[test]
    fn an_unmount_the_kernel_refuses_is_said() {
        assert!(super::unmounted_already(Errno::INVAL));
        assert!(super::unmounted_already(Errno::NOENT));
        assert!(!super::unmounted_already(Errno::BUSY));
        assert!(!super::unmounted_already(Errno::PERM));
        let root = tempfile::tempdir().expect("a directory");
        let place = root.path().join("FOTOS");
        std::fs::create_dir(&place).expect("a directory");
        let mut machine = Machine {
            devices: root.path().join("dev"),
            media: root.path().to_path_buf(),
        };
        let place = place.to_string_lossy().into_owned();
        let failed = machine.unmount(&place, false).expect_err("nothing mounted");
        assert_eq!(
            failed.to_string(),
            format!("the kernel refused to unmount {place}")
        );
        assert!(std::path::Path::new(&place).exists());
        assert!(machine.unmount(&place, true).is_err());
    }
}
