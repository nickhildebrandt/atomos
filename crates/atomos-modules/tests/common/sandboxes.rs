// SPDX-License-Identifier: Apache-2.0

//! The sandboxes a test builds with that run nothing: one that does nothing
//! at all, and one that keeps what it was asked. A sandbox that leaves
//! behind what a package would is its test's own, as what it leaves is.
//!
//! Both give the build facility that builds nothing ([`StandIn`]): a machine
//! with a pool has a step that builds OpenZFS, and a test that is not about
//! it builds through it the way it installs through apt -- what a real build
//! makes is `tests/zfs_built.rs`'s.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use atomos_modulekit::facility::{Facility, Package, Pinned};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Sandbox};

/// A sandbox that runs nothing and hands the image straight back.
///
/// Every image installs at least one package -- the firewall is always on and
/// `nftables` is not in the base image -- so every build needs a sandbox, and a
/// test that is not about installing needs one that does nothing. What a
/// module asks a sandbox for is checked where that is the point.
pub(crate) struct Nothing;

impl Sandbox for Nothing {
    fn run(
        &self,
        _: &mut Rootfs,
        _: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&StandIn)
    }
}

/// A build facility that builds nothing: every package named is there, and
/// what is asked to be built was built already -- the two modules and a
/// program, a few bytes each -- and is signed by a mark at its end.
pub(crate) struct StandIn;

impl Facility for StandIn {
    fn base(&self) -> Result<Rootfs, Refusal> {
        Ok(Rootfs::new())
    }

    fn packages(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Package>, Refusal> {
        Ok(names
            .iter()
            .map(|name| Package {
                name: name.clone(),
                version: "1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: String::new(),
            })
            .collect())
    }

    fn holds_only(&self, _: &Rootfs, _: &[Package]) -> Result<(), Refusal> {
        Ok(())
    }

    fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
        Ok(Vec::new())
    }

    fn built(&self, _: &[u8; 32]) -> Option<Rootfs> {
        let mut built = Rootfs::new();
        for (path, contents) in [
            ("/modules/spl.ko", &b"\x7fELF spl"[..]),
            ("/modules/zfs.ko", b"\x7fELF zfs"),
            ("/usr/sbin/zpool", b"\x7fELF zpool"),
        ] {
            built.write(path, contents, 0o755).ok()?;
        }
        Some(built)
    }

    fn keep(&self, _: &[u8; 32], _: &Rootfs) {}

    fn sign_module(&self, module: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
        Ok(Some([module, b"~Module signature appended~\n"].concat()))
    }

    fn environment(&self) -> &dyn Sandbox {
        &Nothing
    }
}

/// A sandbox that installs nothing and keeps every command it was asked to
/// run, in order: what a module asked apt for is a question of what it asked.
///
/// It keeps them as it was asked, one list of commands each time, so that a
/// test reads them back as the question needs: command by command, word by
/// word, or each time it was asked.
#[derive(Default)]
pub(crate) struct Recording {
    asked: Mutex<Vec<Vec<Vec<String>>>>,
}

impl Recording {
    /// Every command it was asked to run, in order.
    pub(crate) fn commands(&self) -> Vec<Vec<String>> {
        self.asked().iter().flatten().cloned().collect()
    }

    /// Every word of every command it was asked to run, in order, as one
    /// list.
    pub(crate) fn words(&self) -> Vec<String> {
        self.asked().iter().flatten().flatten().cloned().collect()
    }

    /// Each time it was asked: every word of the commands it was given at
    /// once, as one list.
    pub(crate) fn calls(&self) -> Vec<Vec<String>> {
        self.asked()
            .iter()
            .map(|call| call.iter().flatten().cloned().collect())
            .collect()
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Vec<Vec<Vec<String>>>> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.asked().push(commands.to_vec());
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&StandIn)
    }
}
