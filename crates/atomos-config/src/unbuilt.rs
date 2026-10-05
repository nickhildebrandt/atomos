// SPDX-License-Identifier: Apache-2.0

//! What a configuration says that nothing builds yet.
//!
//! The schema is ahead of the build in a few places, by design: a field is
//! settled before the module that acts on it, so that a configuration written
//! today still means the same thing when it does. But a field accepted and
//! then not acted on is a decision made silently — the machine simply lacks
//! what the file says it has — and that is what §6a forbids. So every such part
//! of a configuration is listed here, and both commands say so: `validate` with
//! the rest of what it found, `build` as a warning, which the manifest keeps.
//!
//! An entry goes when the part it names is built; the acceptance test's list
//! of claims that may fail for the same reason goes with it.

use crate::schema::{Artefact, Config, artefacts};

/// One part of a configuration that nothing builds yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unbuilt {
    /// What the configuration says, as it says it.
    pub about: &'static str,
    /// What the image has instead, and what it waits for.
    pub instead: &'static str,
}

/// Every part of this configuration that nothing builds yet, in a settled
/// order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Unbuilt> {
    let mut out = Vec::new();
    if artefacts(&config.output, config.target_or_default()).contains(&Artefact::LiveInstaller) {
        out.push(Unbuilt {
            about: "output: live_installer",
            instead: "this build writes the UKI alone; the installer that would carry it is \
                      the installer phase",
        });
    }
    if config
        .storage
        .as_ref()
        .is_some_and(|storage| !storage.pools.is_empty())
    {
        out.push(Unbuilt {
            about: "storage",
            instead: "no pool is made, encrypted or mounted yet, so what is written under a \
                      subvolume's mount point lives in memory and is gone at the next boot; \
                      that is the installer phase",
        });
    }
    if !config.networks.is_empty() {
        out.push(Unbuilt {
            about: "networks",
            instead: "nothing brings a declared network up yet: the profiles wait for the \
                      network phase (Q-052), and so does what is served on them",
        });
    }
    if !config.references().is_empty() {
        out.push(Unbuilt {
            about: "vault: references",
            instead: "no secret reaches the image yet; the vault's runtime half is what \
                      delivers them",
        });
    }
    out
}
