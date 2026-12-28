// SPDX-License-Identifier: Apache-2.0

//! Where the machine shows what the pools read -- its disks, its host ID,
//! the files on its ESP, its ARC's parameter and the variable that names
//! the disk it started from -- in one place, which a test points at a
//! directory of its own.

use std::path::{Path, PathBuf};

use crate::{arc, laid, members, record};

/// Where the machine shows its disks -- the kernel's block devices, and the
/// devices' own files -- its host ID, and where it keeps the GUID of each
/// pool it created.
#[derive(Debug, Clone)]
pub struct Machine {
    /// `/sys/class/block`.
    pub block: PathBuf,
    /// `/dev`.
    pub dev: PathBuf,
    /// `/etc/hostid`, which `atomos-init` writes at every start, of the
    /// machine's ID, and which ZFS writes into every label of a pool the
    /// machine creates or imports.
    pub hostid: PathBuf,
    /// [`crate::record::FILE`].
    pub record: PathBuf,
    /// [`crate::members::FILE`].
    pub members: PathBuf,
    /// [`crate::arc::SHARE`].
    pub arc_share: PathBuf,
    /// [`crate::arc::PARAMETER`].
    pub arc_parameter: PathBuf,
    /// [`crate::laid::FILE`].
    pub laid: PathBuf,
    /// The variable that names the partition the machine started from,
    /// [`atomos_init::esp::LOADER_DEVICE_PART_UUID`] under efivarfs.
    pub started_from: PathBuf,
}

impl Machine {
    /// The machine this runs on.
    #[must_use]
    pub fn this() -> Self {
        Self {
            block: PathBuf::from("/sys/class/block"),
            dev: PathBuf::from("/dev"),
            hostid: PathBuf::from("/etc/hostid"),
            record: PathBuf::from(record::FILE),
            members: PathBuf::from(members::FILE),
            arc_share: PathBuf::from(arc::SHARE),
            arc_parameter: PathBuf::from(arc::PARAMETER),
            laid: PathBuf::from(laid::FILE),
            started_from: Path::new(atomos_init::esp::EFIVARS)
                .join(atomos_init::esp::LOADER_DEVICE_PART_UUID),
        }
    }
}
