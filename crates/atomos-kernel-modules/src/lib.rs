// SPDX-License-Identifier: Apache-2.0

//! The kernel's modules as `depmod` and the modules themselves describe
//! them, read by one pure reader for both sides of the workspace (roadmap
//! M15.71, decision 0264): what each module needs (`modules.dep`), what it
//! wants loaded around it and may ask for (`modules.softdep`,
//! `modules.weakdep`), the devices and names it answers to
//! (`modules.alias`), what is built into the kernel (`modules.builtin`), and
//! what a module says of itself in its `.modinfo` -- among it the firmware
//! it may ask for.
//!
//! ## Why it is a crate of its own
//!
//! The build reads these files to lay the initramfs's modules, `atomos-init`
//! reads the same files in the initramfs to load them, the kernel step
//! proves a module tree whole by each module's `.modinfo`, and the
//! composition model draws a module's edges from them. Four readers with
//! four rules -- one ignored soft dependencies, one matched no alias, one
//! listed a soft dependency by hand -- were three too many, and no crate
//! both sides may reach held them (§5d rule 28). It depends on nothing of
//! this project but `atomos-elf`, the one reader of ELF and a leaf, by
//! which it finds a module's `.modinfo`, so that PID 1 links it as the
//! build does.
//!
//! - [`Name`]: a module's name, as kmod compares one.
//! - [`dependencies`], [`soft`], [`aliases`], [`builtin`]: one reader and
//!   one writer each of `depmod`'s files.
//! - [`modinfo`]: a module's `.modinfo`, read from its ELF object.
//! - [`tree`]: the files together -- what a name resolves to, the order
//!   `modprobe` loads a module in, and the modules a set of roots carries.
//! - [`ModuleTable`]: each table a reader of the target side reads below a
//!   module directory, by the file `depmod` writes it to.

#![forbid(unsafe_code)]

pub mod aliases;
pub mod builtin;
pub mod dependencies;
pub mod modinfo;
pub mod soft;
pub mod tree;

use std::fmt;

/// A table of the kernel's modules a reader of the target side -- PID 1,
/// and the USB admission's decision PID 1 and atomos-hotplug share --
/// reads below a module directory, the initramfs's or the image's own, by
/// the file `depmod` writes it to. Every such reader names a table by this,
/// and PID 1's list of what it reads from the initramfs lists
/// [`ModuleTable::ALL`], so that a table read is one the image's own
/// archive is held to lay (REQ-BOOT-255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleTable {
    /// `modules.dep`: each module's place and what it needs loaded first.
    Dependencies,
    /// `modules.softdep`: what a module asks loaded beside it.
    SoftDependencies,
    /// `modules.alias`: the devices each module drives.
    Aliases,
    /// `modules.builtin`: the modules built into the kernel.
    Builtin,
    /// `modules.builtin.alias`: the devices the built-in modules drive.
    BuiltinAliases,
}

impl ModuleTable {
    /// Every table, each once.
    pub const ALL: [Self; 5] = [
        Self::Dependencies,
        Self::SoftDependencies,
        Self::Aliases,
        Self::Builtin,
        Self::BuiltinAliases,
    ];

    /// The table's file in a module directory, as `depmod` names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dependencies => dependencies::FILE,
            Self::SoftDependencies => soft::SOFTDEP_FILE,
            Self::Aliases => aliases::FILE,
            Self::Builtin => builtin::FILE,
            Self::BuiltinAliases => aliases::BUILTIN_FILE,
        }
    }
}

/// A module's name, as kmod compares one (`modname_normalize`): what is
/// written up to its first `.`, each `-` an `_`. `dm-verity`, `dm_verity`
/// and `kernel/drivers/md/dm-verity.ko.zst` name one module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// The module `written` names: a name as a person or a module writes
    /// it, or a module file's name.
    #[must_use]
    pub fn new(written: &str) -> Self {
        Self(
            written
                .split('.')
                .next()
                .unwrap_or_default()
                .replace('-', "_"),
        )
    }

    /// The module whose file is at `path`: its last component's name.
    #[must_use]
    pub fn of_path(path: &str) -> Self {
        Self::new(path.rsplit('/').next().unwrap_or(path))
    }

    /// The name's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Whether `path` is a module's place below the kernel's module directory,
/// as `depmod` writes it: relative, no component empty, `.` or `..`, its
/// file a module object (`.ko`, compressed or not) of a name.
pub(crate) fn module_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    !path.starts_with('/')
        && path
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
        && file
            .find(".ko")
            .is_some_and(|at| at > 0 && (file.len() == at + 3 || file[at + 3..].starts_with('.')))
        && !Name::new(file).0.is_empty()
}

#[cfg(test)]
mod tests {
    use super::{Name, module_path};

    #[test]
    fn a_name_is_the_same_however_it_is_written() {
        for written in [
            "dm-verity",
            "dm_verity",
            "dm-verity.ko",
            "dm-verity.ko.zst",
            "dm_verity.ko.xz",
        ] {
            assert_eq!(Name::new(written).as_str(), "dm_verity", "{written}");
        }
        assert_eq!(
            Name::of_path("kernel/drivers/md/dm-verity.ko.zst").to_string(),
            "dm_verity"
        );
        assert_eq!(Name::of_path("nls_cp437.ko").as_str(), "nls_cp437");
    }

    #[test]
    fn a_module_path_is_relative_and_ends_in_a_module_object() {
        for good in [
            "kernel/fs/ext4/ext4.ko",
            "kernel/fs/ext4/ext4.ko.zst",
            "updates/dkms/zfs.ko.xz",
            "crc16.ko.gz",
        ] {
            assert!(module_path(good), "{good}");
        }
        for bad in [
            "/kernel/fs/ext4/ext4.ko",
            "kernel//ext4.ko",
            "kernel/../ext4.ko",
            "kernel/./ext4.ko",
            "kernel/fs/ext4/ext4",
            "kernel/fs/ext4/ext4.kox",
            "kernel/fs/.ko",
            "kernel/fs/ext4/",
            "",
        ] {
            assert!(!module_path(bad), "{bad}");
        }
    }
}
