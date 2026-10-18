// SPDX-License-Identifier: Apache-2.0

//! What a configuration says that nothing builds yet.
//!
//! The schema is ahead of the build in a few places, by design: a field is
//! settled before the module that acts on it, so that a configuration written
//! today still means the same thing when it does. But a field accepted and
//! then not acted on is a decision made silently — the machine simply lacks
//! what the file says it has — and that is what §6a forbids. So every such part
//! of a configuration is listed here, and both commands say so in their
//! summaries, under a heading of its own; the manifest keeps it as a warning.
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

impl Unbuilt {
    /// As the build's record keeps it among its warnings.
    #[must_use]
    pub fn warning(&self) -> String {
        format!("{} is not built yet: {}", self.about, self.instead)
    }
}

/// Every part of this configuration that nothing builds yet, in a settled
/// order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Unbuilt> {
    let mut out = Vec::new();
    if artefacts(&config.output, config.target_or_default()).contains(&Artefact::LiveInstaller) {
        out.push(Unbuilt {
            about: "output: live_installer",
            instead: "this build writes the other formats it names and no installer medium: \
                      the installer that would be on it is the installer phase",
        });
    }
    // An installation mounts its pools, which nobody makes yet; a virtual
    // machine's are made by the build (Q-114, Q-118).
    if config.target_or_default() == crate::schema::Target::Installation
        && config
            .storage
            .as_ref()
            .is_some_and(|storage| !storage.pools.is_empty())
    {
        out.push(Unbuilt {
            about: "storage",
            instead: "each subvolume is mounted from its pool, and no pool is made or encrypted \
                      yet, so each mount fails at boot, a service that keeps its state there \
                      does not start and the journal stays in memory; making the pool is the \
                      installer phase",
        });
    }
    // Bound to a machine, its networks have their profiles; otherwise the
    // sockets are the machine's settings', which only the installer writes --
    // or, on a machine nothing installs, the build's to be given (Q-119).
    let unbound = config.networks.iter().any(|network| {
        !config
            .machine
            .as_ref()
            .is_some_and(|machine| machine.binds(&network.name.value))
    });
    if unbound {
        out.push(Unbuilt {
            about: "networks",
            instead: if config.is_persistent() {
                "a network without `port:` does not come up: which socket it is on is the \
                 machine's settings', written by the installer, which is not built -- \
                 `--settings` builds the image for one machine whose wiring is known"
            } else {
                "a stateless image is built with every network bound, and a network without \
                 `port:` here is bound by `--settings` or the build refuses it"
            },
        });
    }
    // A vault the machine opens at boot answers NetworkManager for the
    // secrets its networks name (decision 0032); one a TPM opens is sealed by
    // the installer.
    let opens = config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot());
    if !config.references().is_empty() && !opens {
        out.push(Unbuilt {
            about: "vault: references",
            instead: "the vault is not opened at boot: a TPM opens what the installer seals to \
                      it, and the installer is not built",
        });
    }
    // A machine with a pool keeps its host key in the vault's runtime half,
    // which the keyring that opens the vault at boot keeps (Q-128).
    if config.keeps_its_host_key() && config.runtime_vault_pool().is_none() {
        out.push(Unbuilt {
            about: "ssh: host key",
            instead: "it is kept in the vault, which is not opened at boot: a TPM opens what \
                      the installer seals to it, and the installer is not built -- until then \
                      the machine makes a new host key at every boot",
        });
    }
    out
}
