// SPDX-License-Identifier: Apache-2.0

//! What the running machine is told of the slot it booted from ([decision
//! 0061]): each a pure function, so that what PID 1 writes is tested without
//! a machine.
//!
//! - **The version** (Q-325): the name of the slot's partition,
//!   `atomos_20261209T0130Z`, which the kernel shows as the partition's
//!   `PARTNAME`, is the version the machine runs -- never in the image's
//!   bytes, which stay the same for the same inputs. It goes into
//!   `/etc/os-release` as `IMAGE_VERSION=`, beside `IMAGE_ID=atomos`, where
//!   `os-release(5)` says it, `hostnamectl` shows it, and an update protects
//!   the running version by it (`systemd-sysupdate`'s `%A`).
//! - **The device the root came from**: the root is an overlay over the
//!   system read through dm-verity, which no program can trace to a disk.
//!   `/run/systemd/volatile-root` names the slot's partition by its numbers,
//!   as `systemd-volatile-root` writes it for a root it lays over, and every
//!   program of systemd's that asks for the root's disk reads it -- an
//!   update's `Path=auto` among them.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use std::path::PathBuf;

/// Why the running machine could not be told of its slot: never a reason to
/// stop the boot, and said as a warning.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's or of the image's that could not be read.
    #[error("{path} could not be read: {why}")]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// A partition whose name is no slot's.
    #[error("its partition is named as no slot is")]
    Unnamed,
    /// A file or a link in the new root that could not be made.
    #[error("{path} could not be written: {why}")]
    Unwritten {
        /// The file or the link.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// Numbers of a device that are none.
    #[error("the kernel gives the partition's numbers as {numbers:?}")]
    Unnumbered {
        /// What it gives.
        numbers: String,
    },
    /// `/run` in the new root, not mounted.
    #[error("/run could not be mounted in the new root: {why}")]
    Unmounted {
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// Where systemd looks for the device the root was laid over.
pub const VOLATILE_ROOT: &str = "run/systemd/volatile-root";

/// What every name of a slot's partition begins with, as the build writes
/// it (`atomos_image::disk::system_name`).
const NAMED: &str = "atomos_";

/// What the image is, beside its version, in its `os-release`.
const IMAGE_ID: &str = "atomos";

/// The version the partition whose `uevent` the kernel shows as `uevent`
/// holds: what follows `atomos_` in its `PARTNAME`, letters and digits as a
/// moment is written. Nothing for a partition of no slot's name.
#[must_use]
pub fn version(uevent: &str) -> Option<&str> {
    uevent
        .lines()
        .find_map(|line| line.strip_prefix("PARTNAME="))?
        .strip_prefix(NAMED)
        .filter(|version| {
            !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

/// The `os-release` of the running machine: the image's own, `image`, with
/// what it said of an image's identity and version replaced by the slot's
/// `version`.
#[must_use]
pub fn os_release(image: &str, version: &str) -> String {
    let kept: String = image
        .lines()
        .filter(|line| !line.starts_with("IMAGE_ID=") && !line.starts_with("IMAGE_VERSION="))
        .flat_map(|line| [line, "\n"])
        .collect();
    format!("{kept}IMAGE_ID={IMAGE_ID}\nIMAGE_VERSION={version}\n")
}

/// What `/run/systemd/volatile-root` points at for the partition whose
/// numbers the kernel shows as `numbers` (`8:3`): its node by them, as
/// systemd reads it back. Nothing for numbers that are none.
#[must_use]
pub fn volatile_root(numbers: &str) -> Option<String> {
    let (major, minor) = numbers.trim().split_once(':')?;
    let number = |text: &str| text.parse::<u32>().ok();
    Some(format!("/dev/block/{}:{}", number(major)?, number(minor)?))
}

#[cfg(test)]
mod tests {
    use super::{os_release, version, volatile_root};

    #[test]
    fn a_slot_s_version_is_read_from_its_partition_s_name() {
        let uevent = "MAJOR=8\nMINOR=3\nDEVNAME=sda3\nDEVTYPE=partition\nPARTN=3\n\
                      PARTNAME=atomos_20261209T0130Z\n";
        assert_eq!(version(uevent), Some("20261209T0130Z"));
        for none in [
            "PARTN=3\n",
            "PARTNAME=_empty\n",
            "PARTNAME=atomos_\n",
            "PARTNAME=atomos_20261209T0130Z_verity\n",
            "PARTNAME=Basic data partition\n",
        ] {
            assert_eq!(version(none), None, "{none}");
        }
    }

    #[test]
    fn the_running_os_release_says_the_image_and_its_version_once() {
        let image = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n\
                     IMAGE_VERSION=stale\nIMAGE_ID=other\n";
        assert_eq!(
            os_release(image, "20261209T0130Z"),
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nIMAGE_ID=atomos\n\
             IMAGE_VERSION=20261209T0130Z\n"
        );
    }

    #[test]
    fn the_volatile_root_names_the_partition_by_its_numbers() {
        assert_eq!(volatile_root("8:3\n").as_deref(), Some("/dev/block/8:3"));
        for none in ["", "8", "8:", "a:3", "8:3:1"] {
            assert_eq!(volatile_root(none), None, "{none}");
        }
    }
}
