// SPDX-License-Identifier: Apache-2.0

//! The sandboxes a test builds with that run nothing: one that does nothing
//! at all, and one that keeps what it was asked. A sandbox that leaves
//! behind what a package would is its test's own, as what it leaves is.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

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
}
