// SPDX-License-Identifier: Apache-2.0

//! The machine's firmware, as an installation finds it before it writes its
//! boot entries (decision 0102): whether UEFI started the machine and its
//! variables are at hand ([`Firmware`]), the boot entries among them
//! ([`boot_entry::BootEntries`]) and the path each entry names its disk by
//! ([`device_path`]).

pub mod boot_entry;
pub mod device_path;

use std::path::{Path, PathBuf};

use atomos_uefi_variables::Variables;

/// The type efivarfs is mounted as, in the mount table.
const EFIVARFS: &str = "efivarfs";

/// The machine's firmware, by where efivarfs would have its variables.
#[derive(Debug, Clone)]
pub enum Firmware {
    /// Started by UEFI, its variables through efivarfs.
    Variables(Variables),
    /// Started by UEFI -- the kernel made the place -- and efivarfs not
    /// mounted there.
    Unmounted(PathBuf),
    /// Not started by UEFI: the kernel made no such place.
    Absent,
    /// Not known: the mount table, which says whether efivarfs holds the
    /// variables, did not read -- why, as said.
    Unread(String),
}

impl Firmware {
    /// The machine's firmware, where its `variables` would be --
    /// [`atomos_uefi_variables::EFIVARS`] -- as the mount table at `mounts`
    /// -- `atomos_mounts::MOUNTINFO` -- says them: a table that does not
    /// read is said ([`Firmware::Unread`]), never taken for an empty one.
    #[must_use]
    pub fn read(variables: &Variables, mounts: &Path) -> Self {
        match atomos_mounts::table_at(mounts) {
            Ok(table) => Self::found(variables, &table),
            Err(error) => Self::Unread(atomos_error::said(&error)),
        }
    }

    /// Why no boot entry is written into a firmware whose mount table did
    /// not read, `why`.
    #[must_use]
    pub fn unread(why: &str) -> String {
        format!(
            "the mount table, which says whether the firmware's variables are there, does not \
             read ({why})"
        )
    }

    /// The machine's firmware, where its `variables` would be and `mounts`
    /// is its mount table.
    fn found(variables: &Variables, mounts: &[atomos_mounts::Mount]) -> Self {
        let at = variables.place();
        if mounts
            .iter()
            .any(|mount| mount.point == at && mount.kind == EFIVARFS)
        {
            Self::Variables(variables.clone())
        } else if at.is_dir() {
            Self::Unmounted(at.to_path_buf())
        } else {
            Self::Absent
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_uefi_variables::Variables;

    use super::Firmware;

    #[test]
    fn the_firmware_is_its_variables_where_efivarfs_is_mounted() {
        // Requirement: boot entries are written only where UEFI started the
        // machine and efivarfs holds its variables (decision 0102).
        // Technique: partition -- no directory, a directory of another
        // filesystem, efivarfs mounted. Oracle: the mount table's type.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("efivars");
        let variables = Variables::at(&at);
        assert!(matches!(Firmware::found(&variables, &[]), Firmware::Absent));
        std::fs::create_dir(&at).expect("made");
        assert!(matches!(
            Firmware::found(&variables, &[]),
            Firmware::Unmounted(unmounted) if unmounted == at
        ));
        let mount = |kind: &str| atomos_mounts::Mount {
            id: 1,
            device: "efivarfs".to_owned(),
            root: std::path::PathBuf::from("/"),
            point: at.clone(),
            options: Vec::new(),
            kind: kind.to_owned(),
            source: "efivarfs".into(),
            file_system_options: vec!["rw".to_owned()],
        };
        assert!(
            matches!(
                Firmware::found(&variables, &[mount("tmpfs")]),
                Firmware::Unmounted(unmounted) if unmounted == at
            ),
            "another filesystem there"
        );
        assert!(matches!(
            Firmware::found(&variables, &[mount("efivarfs")]),
            Firmware::Variables(found) if found.place() == at
        ));
    }

    #[test]
    fn the_firmware_is_read_from_the_mount_table_and_one_that_does_not_read_is_said() {
        // Requirement: whether the variables are there is never guessed
        // from a table that did not read (setupinstall review, finding 2).
        // Technique: partition -- the kernel's table naming efivarfs there,
        // no table. Oracle: mountinfo's fields (proc_pid_mountinfo(5)) and
        // the mounts crate's words.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("efivars");
        std::fs::create_dir(&at).expect("made");
        let table = directory.path().join("mountinfo");
        std::fs::write(
            &table,
            format!(
                "30 22 0:26 / {} rw,nosuid,nodev,noexec,relatime shared:9 - efivarfs efivarfs rw\n",
                at.display()
            ),
        )
        .expect("written");
        let variables = Variables::at(&at);
        assert!(matches!(
            Firmware::read(&variables, &table),
            Firmware::Variables(found) if found.place() == at
        ));
        let missing = directory.path().join("missing");
        let why = atomos_error::said(&atomos_mounts::table_at(&missing).expect_err("no table"));
        assert!(matches!(
            Firmware::read(&variables, &missing),
            Firmware::Unread(unread) if unread == why
        ));
        assert_eq!(
            Firmware::unread(&why),
            format!(
                "the mount table, which says whether the firmware's variables are there, does \
                 not read ({why})"
            )
        );
    }
}
