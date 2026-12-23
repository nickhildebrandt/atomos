// SPDX-License-Identifier: Apache-2.0

//! Who wrote what, so that a package cannot take it without anybody noticing.
//!
//! A module writes a file; a package installed afterwards replaces it; nothing
//! says so. That happened — Debian's `tmpfiles` rules replace
//! `/etc/vconsole.conf` with a symbolic link on every package install, and a
//! keymap written into it disappeared without a word. Every test in this
//! repository agreed with the module, because they all look at the tree before
//! the next `apt` run.
//!
//! So the build keeps a record of which module wrote which path, and the
//! module that runs somebody else's software compares what came back against
//! it ([§12](../../../CONTRIBUTING.md)).
//!
//! **Some replacements are expected**, and they are declared in the module that
//! wrote the file — [`crate::module::Module::replaceable`] — because that is where
//! somebody reading the code asks why this path is special.

use std::collections::{BTreeMap, BTreeSet};

use crate::module::ModuleId;

/// Which module wrote which path, and which paths may be taken.
#[derive(Debug, Default)]
pub struct Written {
    /// Path to the module that wrote it. The last writer wins, which is what
    /// "who would notice if it changed" means.
    by: BTreeMap<String, ModuleId>,
    /// Paths a module said may be replaced, and by which module they were
    /// declared.
    allowed: BTreeMap<String, ModuleId>,
}

impl Written {
    /// Nothing written yet, and these paths declared replaceable.
    #[must_use]
    pub fn expecting(allowed: impl IntoIterator<Item = (String, ModuleId)>) -> Self {
        Self {
            by: BTreeMap::new(),
            allowed: allowed.into_iter().collect(),
        }
    }

    /// Record that a module wrote these paths.
    pub fn wrote(&mut self, module: ModuleId, paths: &BTreeSet<String>) {
        for path in paths {
            self.by.insert(path.clone(), module);
        }
    }

    /// Which module wrote a path, if one did and it may not be replaced.
    ///
    /// A path somebody declared replaceable answers `None`: it is still ours,
    /// and losing it is still expected.
    #[must_use]
    pub fn guards(&self, path: &str) -> Option<ModuleId> {
        if self.allowed.contains_key(path) {
            return None;
        }
        self.by.get(path).copied()
    }

    /// Every path this record is guarding.
    #[must_use]
    pub fn guarded(&self) -> Vec<&str> {
        self.by
            .keys()
            .map(String::as_str)
            .filter(|path| !self.allowed.contains_key(*path))
            .collect()
    }

    /// Which module said a path may be replaced.
    #[must_use]
    pub fn permitted_by(&self, path: &str) -> Option<ModuleId> {
        self.allowed.get(path).copied()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Written;
    use crate::module::ModuleId;

    fn paths(of: &[&str]) -> BTreeSet<String> {
        of.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn a_path_answers_with_the_module_that_wrote_it() {
        let mut written = Written::default();
        written.wrote(
            ModuleId::new("hostname"),
            &paths(&["etc/hostname", "etc/hosts"]),
        );

        assert_eq!(
            written.guards("etc/hostname"),
            Some(ModuleId::new("hostname"))
        );
        assert_eq!(written.guards("etc/passwd"), None, "nobody wrote that");
    }

    #[test]
    fn the_last_writer_is_the_one_who_would_notice() {
        let mut written = Written::default();
        written.wrote(ModuleId::new("locale"), &paths(&["etc/locale.conf"]));
        written.wrote(ModuleId::new("identity"), &paths(&["etc/locale.conf"]));
        assert_eq!(
            written.guards("etc/locale.conf"),
            Some(ModuleId::new("identity"))
        );
    }

    #[test]
    fn a_path_somebody_expects_to_lose_is_not_guarded() {
        let mut written =
            Written::expecting([("etc/vconsole.conf".to_owned(), ModuleId::new("keyboard"))]);
        written.wrote(
            ModuleId::new("keyboard"),
            &paths(&["etc/vconsole.conf", "etc/default/keyboard"]),
        );

        assert_eq!(written.guards("etc/vconsole.conf"), None);
        assert_eq!(
            written.permitted_by("etc/vconsole.conf"),
            Some(ModuleId::new("keyboard"))
        );
        assert_eq!(
            written.guards("etc/default/keyboard"),
            Some(ModuleId::new("keyboard"))
        );
        assert_eq!(written.guarded(), ["etc/default/keyboard"]);
    }
}
