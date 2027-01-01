// SPDX-License-Identifier: Apache-2.0

//! The device a pod is handed, as the kernel has it: `/dev/kvm`, the
//! character device of the misc driver's minor the kernel fixes for KVM
//! (`KVM_MINOR`, 232, in `include/linux/miscdevice.h`; the kernel's
//! `Documentation/admin-guide/devices.txt`). udev makes the node when the
//! kernel registers the device -- the processor's virtualisation enabled
//! and `kvm_intel` or `kvm_amd` loaded -- and a file of another kind or
//! number at its path is not the device, whatever its name. A node made
//! before any module, from `modules.devname` by systemd's
//! `kmod-static-nodes.service`, would stand where the module may not load;
//! atomos's images do not start that service (its condition, `/usr/bin/kmod`,
//! does not hold: `atomos-config`'s `program-behaviour.tab`), so on them the
//! node is there exactly where the kernel has KVM.
//!
//! The plugin only looks at the node, by `lstat(2)`, which asks no
//! permission on the file: it never opens the device, and needs neither
//! its group nor any capability for it (decision 0386).
//!
//! ```
//! use atomos_device_plugin::kvm::{Absence, Presence};
//!
//! // /dev/null is a character device, of the memory driver's major.
//! assert_eq!(
//!     Presence::of(std::path::Path::new("/dev/null")),
//!     Presence::Absent(Absence::OtherDevice { major: 1, minor: 3 })
//! );
//! ```

use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;

/// Where the device is, on the node and in the container alike.
pub const PATH: &str = "/dev/kvm";

/// The misc driver's major, which KVM's device is of.
pub const MAJOR: u32 = 10;

/// KVM's minor of the misc driver (`KVM_MINOR`).
pub const MINOR: u32 = 232;

/// Whether the device is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Presence {
    /// The kernel's KVM device is at [`PATH`].
    Present,
    /// It is not, and why.
    Absent(Absence),
}

atomos_error::error! {
    /// Why the device is not there.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Absence {
        /// Nothing is at the path: the kernel has no KVM.
        #[error("{PATH} is not there: the kernel has no KVM")]
        Missing,
        /// What is at the path could not be looked at.
        #[error("{PATH} cannot be looked at: {0}")]
        Unreadable(std::io::ErrorKind),
        /// What is at the path is no character device.
        #[error("{PATH} is no character device")]
        NoCharacterDevice,
        /// What is at the path is a character device of another number.
        #[error("{PATH} is the character device {major}:{minor}, not KVM's {MAJOR}:{MINOR}")]
        OtherDevice {
            /// Its major.
            major: u32,
            /// Its minor.
            minor: u32,
        },
    }
}

impl Presence {
    /// Whether the device is at `path`, as `lstat(2)` finds what is there:
    /// a link is not followed, as udev makes the device itself.
    #[must_use]
    pub fn of(path: &Path) -> Self {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => Self::judged(metadata.file_type().is_char_device(), metadata.rdev()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Self::Absent(Absence::Missing)
            }
            Err(error) => Self::Absent(Absence::Unreadable(error.kind())),
        }
    }

    /// Whether a file, a character device or not, of the device number
    /// `device`, is the kernel's KVM device.
    #[must_use]
    pub const fn judged(character: bool, device: u64) -> Self {
        if !character {
            return Self::Absent(Absence::NoCharacterDevice);
        }
        let major = atomos_syscall::fs::major(device);
        let minor = atomos_syscall::fs::minor(device);
        if major == MAJOR && minor == MINOR {
            Self::Present
        } else {
            Self::Absent(Absence::OtherDevice { major, minor })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Absence, MAJOR, MINOR, Presence};

    /// A device number of `major` and `minor`, as `makedev(3)` makes it.
    fn device(major: u32, minor: u32) -> u64 {
        let (major, minor) = (u64::from(major), u64::from(minor));
        ((major & 0xffff_f000) << 32)
            | ((major & 0x0000_0fff) << 8)
            | ((minor & 0xffff_ff00) << 12)
            | (minor & 0x0000_00ff)
    }

    /// Verifies: REQ-DEVICEPLUGIN-2. Technique: partition, the one valid
    /// class and each class of absence. Oracle: specification, the
    /// kernel's devices.txt: KVM is the character device 10:232.
    #[test]
    fn the_device_is_present_only_as_the_character_device_10_232() {
        assert_eq!(Presence::judged(true, device(10, 232)), Presence::Present);
        assert_eq!((MAJOR, MINOR), (10, 232));
        assert_eq!(
            Presence::judged(false, device(10, 232)),
            Presence::Absent(Absence::NoCharacterDevice)
        );
        for (major, minor) in [(10, 231), (10, 233), (11, 232), (1, 3), (0, 0), (4095, 232)] {
            assert_eq!(
                Presence::judged(true, device(major, minor)),
                Presence::Absent(Absence::OtherDevice { major, minor }),
                "{major}:{minor}"
            );
        }
    }

    /// Verifies: REQ-DEVICEPLUGIN-2. Technique: partition, what a path
    /// may hold on a node: another character device, a file, a link to
    /// a character device, nothing, and what cannot be looked at. Oracle:
    /// specification, lstat(2).
    #[test]
    fn what_is_at_the_path_is_looked_at_as_it_is() {
        assert_eq!(
            Presence::of(Path::new("/dev/null")),
            Presence::Absent(Absence::OtherDevice { major: 1, minor: 3 })
        );
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("kvm");
        std::fs::write(&file, b"").expect("written");
        assert_eq!(
            Presence::of(&file),
            Presence::Absent(Absence::NoCharacterDevice)
        );
        // A link is not the device it points at.
        let link = directory.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).expect("linked");
        assert_eq!(
            Presence::of(&link),
            Presence::Absent(Absence::NoCharacterDevice)
        );
        assert_eq!(
            Presence::of(&directory.path().join("absent")),
            Presence::Absent(Absence::Missing)
        );
        // A file below a file cannot be looked at.
        assert_eq!(
            Presence::of(&file.join("below")),
            Presence::Absent(Absence::Unreadable(std::io::ErrorKind::NotADirectory))
        );
    }

    /// Verifies: REQ-DEVICEPLUGIN-2. Technique: exhaustive, every
    /// absence. Oracle: specification, each says the path and what is
    /// there.
    #[test]
    fn each_absence_says_what_is_at_the_path() {
        for (absence, said) in [
            (
                Absence::Missing,
                "/dev/kvm is not there: the kernel has no KVM",
            ),
            (
                Absence::Unreadable(std::io::ErrorKind::PermissionDenied),
                "/dev/kvm cannot be looked at: permission denied",
            ),
            (
                Absence::NoCharacterDevice,
                "/dev/kvm is no character device",
            ),
            (
                Absence::OtherDevice { major: 1, minor: 3 },
                "/dev/kvm is the character device 1:3, not KVM's 10:232",
            ),
        ] {
            assert_eq!(absence.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEVICEPLUGIN-2. Technique: property, every
        /// device number glibc's `makedev(3)` encodes, written out here as
        /// glibc writes it. Oracle: invariant, a character device is the
        /// device exactly where its major and minor are KVM's.
        #[test]
        fn a_character_device_is_kvm_exactly_where_its_number_is(
            major in any::<u32>(),
            minor in any::<u32>(),
        ) {
            let judged = Presence::judged(true, device(major, minor));
            if (major, minor) == (MAJOR, MINOR) {
                prop_assert_eq!(judged, Presence::Present);
            } else {
                prop_assert_eq!(judged, Presence::Absent(Absence::OtherDevice { major, minor }));
            }
        }
    }
}
