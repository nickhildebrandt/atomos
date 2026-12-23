// SPDX-License-Identifier: Apache-2.0

//! `modules.builtin`: the modules built into the kernel itself, each by the
//! place its file would have below the module directory (`modules.builtin(5)`,
//! written by the kernel's build). A module built in has no file and no line
//! of `modules.dep`, and is there whenever the kernel runs: nothing to load
//! and nothing to carry.

use std::collections::BTreeSet;

use crate::{Name, module_path};

/// The file's name in the kernel's module directory.
pub const FILE: &str = "modules.builtin";

/// The modules built into a kernel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Builtin {
    names: BTreeSet<Name>,
}

/// Why a text is no `modules.builtin`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of modules.builtin is no module's place below the module directory")]
pub struct Error {
    /// The line, from 1.
    pub line: usize,
}

/// Read a `modules.builtin`. An empty line says nothing.
///
/// # Errors
///
/// [`Error`] for a line that is no module's place.
pub fn read(input: &str) -> Result<Builtin, Error> {
    let mut builtin = Builtin::default();
    for (at, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !module_path(line) {
            return Err(Error { line: at + 1 });
        }
        builtin.names.insert(Name::of_path(line));
    }
    Ok(builtin)
}

impl Builtin {
    /// Whether the module `name` is built into the kernel.
    #[must_use]
    pub fn contains(&self, name: &Name) -> bool {
        self.names.contains(name)
    }

    /// Every module built in, by name.
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.names.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, read};
    use crate::Name;

    #[test]
    fn every_line_names_a_module_built_in() {
        let builtin =
            read("kernel/fs/efivarfs/efivarfs.ko\nkernel/drivers/md/dm-mod.ko\n\n").expect("read");
        assert!(builtin.contains(&Name::new("dm_mod")));
        assert!(builtin.contains(&Name::new("efivarfs")));
        assert!(!builtin.contains(&Name::new("dm_verity")));
        assert_eq!(builtin.names().count(), 2);
        assert_eq!(read("").expect("empty").names().count(), 0);
    }

    #[test]
    fn a_line_that_is_no_module_s_place_is_refused_by_its_number() {
        assert_eq!(read("kernel/a.ko\n/kernel/b.ko\n"), Err(Error { line: 2 }));
        assert_eq!(read("efivarfs\n"), Err(Error { line: 1 }));
    }
}
