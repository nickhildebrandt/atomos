// SPDX-License-Identifier: Apache-2.0

//! What a configuration says that nothing builds yet.
//!
//! The schema is ahead of the build in a few places, by design: a field is
//! settled before the module that acts on it, so that a configuration written
//! today still means the same thing when it does. But a field accepted and
//! then not acted on is a decision made silently — the machine simply lacks
//! what the file says it has — and that is what §6a forbids. So every such part
//! of a configuration is listed here, each a warning of its own in the
//! catalogue (decision 0042), which both commands say and the manifest keeps.
//!
//! An entry goes when the part it names is built; the acceptance test's list
//! of claims that may fail for the same reason goes with it.

use crate::schema::{Artefact, Config, artefacts};
use crate::warnings::{self, Entry, Warning};

/// One part of a configuration that nothing builds yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unbuilt {
    /// The warning it is in the catalogue.
    pub entry: &'static Entry,
    /// What the configuration says, as it says it.
    pub about: &'static str,
    /// What the image has instead, and what it waits for.
    pub instead: &'static str,
}

impl Unbuilt {
    /// As every command says it, and the build's record keeps it.
    #[must_use]
    pub fn warning(&self) -> Warning {
        Warning::new(
            self.entry,
            format!("{} is not built yet: {}", self.about, self.instead),
        )
    }
}

/// Every part of this configuration that nothing builds yet, in a settled
/// order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Unbuilt> {
    let mut out = Vec::new();
    if artefacts(&config.outputs, config.target_or_default()).contains(&Artefact::LiveInstaller) {
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_LIVE_INSTALLER,
            about: "outputs: live_installer",
            instead: "this build writes the other formats it names and no installer medium: \
                      the installer that would be on it is the installer phase",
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
            entry: &warnings::UNBUILT_NETWORK_PORTS,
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
    // The machine creates its pools at its first start (Q-370); an
    // encrypted one's keys are the vault's, which the keyring opens at boot
    // -- one a TPM opens, not until the installer seals it (M8.4).
    if !opens && config.has_an_encrypted_pool() {
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_STORAGE_POOLS,
            about: "storage",
            instead: "each pool is created at the machine's first start, and an encrypted \
                      pool's keys are derived from the vault, which is not opened at boot: a \
                      TPM opens what the installer seals to it, and the installer is not \
                      built -- until then no key is loaded, nothing kept on the pool is \
                      mounted, a service that keeps its state there does not start and the \
                      journal stays in memory",
        });
    }
    if !config.references().is_empty() && !opens {
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_VAULT_AT_BOOT,
            about: "vault: references",
            // The clock of a network it serves is certified from the
            // vault's root (Q-263): until the vault opens, it is served
            // without.
            instead: if crate::schema::time::certified_names(config).is_some() {
                "the vault is not opened at boot: a TPM opens what the installer seals to it, \
                 and the installer is not built -- until then the clock is served over plain \
                 NTP, not NTS, as the internal CA's root is not read"
            } else {
                "the vault is not opened at boot: a TPM opens what the installer seals to it, \
                 and the installer is not built"
            },
        });
    }
    // A machine with a pool keeps its host key in the vault's runtime half,
    // which the keyring that opens the vault at boot keeps (Q-128).
    if config.keeps_its_host_key() && config.runtime_vault_pool().is_none() {
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_SSH_HOST_KEY,
            about: "ssh: host key",
            instead: "it is kept in the vault, which is not opened at boot: a TPM opens what \
                      the installer seals to it, and the installer is not built -- until then \
                      the machine makes a new host key at every boot",
        });
    }
    // A backup is given its keys by the keyring, which opens the vault at
    // boot -- one a TPM opens, not until the installer seals it (V6).
    if config.backup.is_some() && !opens {
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_BACKUP,
            about: "backup",
            instead: "it is given its keys from the vault, which is not opened at boot: a TPM \
                      opens what the installer seals to it, and the installer is not built -- \
                      until then nothing is backed up",
        });
    } else if config.backup.is_some() {
        // And it takes btrfs's snapshots, where the pools are ZFS's
        // (decision 0054).
        out.push(Unbuilt {
            entry: &warnings::UNBUILT_BACKUP,
            about: "backup",
            instead: "it takes btrfs's snapshots of a pool's top level, and the pools are \
                      ZFS's, whose own snapshots it does not take yet -- until then nothing is \
                      backed up",
        });
    }
    out
}
