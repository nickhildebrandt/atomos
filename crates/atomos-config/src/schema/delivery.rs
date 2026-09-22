// SPDX-License-Identifier: Apache-2.0

//! Where the system is going, and what a build run produces.
//!
//! `target` decides first-boot behaviour, because the two cases differ in
//! whether there is anywhere to remember that first boot already happened.
//! `output` sits last in the file on purpose: it is the last thing a reader
//! wants to know, after what the system *is*.

use serde::Deserialize;
use serde_saphyr::Spanned;

/// How this system reaches the machine it runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Installed to a local disk. First-boot work runs once and is remembered
    /// by a marker on that disk.
    #[default]
    Installation,

    /// Booted over the network, with no local state. First-boot work runs on
    /// every boot, because there is nowhere to record that it did not need to.
    NetworkBoot,
}

/// An artefact a build run produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Artefact {
    /// The Unified Kernel Image: the system itself, in one file.
    Uki,

    /// A bootable medium carrying the installer and this system's UKI.
    ///
    /// The UKI inside it is bit-identical to the one shipped on its own: one
    /// build run, one cache tree, not two builds of the same thing.
    LiveInstaller,
}

impl Artefact {
    /// The name as the configuration spells it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uki => "uki",
            Self::LiveInstaller => "live_installer",
        }
    }
}

/// The artefacts produced when `output` is not written.
pub const DEFAULT_OUTPUT: &[Artefact] = &[Artefact::Uki];

/// The artefacts this configuration produces, declared or defaulted.
#[must_use]
pub fn artefacts(output: &[Spanned<Artefact>]) -> Vec<Artefact> {
    if output.is_empty() {
        return DEFAULT_OUTPUT.to_vec();
    }
    output.iter().map(|a| a.value).collect()
}
