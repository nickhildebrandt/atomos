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

use crate::schema::Config;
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
    /// The field and the line it is said at, where it is one of the
    /// project's file -- acknowledged there once, for every machine.
    pub at: Option<(&'static str, crate::error::Location)>,
}

impl Unbuilt {
    /// As every command says it, and the build's record keeps it.
    #[must_use]
    pub fn warning(&self) -> Warning {
        let warning = Warning::new(
            self.entry,
            format!("{} is not built yet: {}", self.about, self.instead),
        );
        match self.at {
            Some((field, location)) => warning.at(field, location),
            None => warning,
        }
    }
}

/// Every part of this configuration that nothing builds yet, in a settled
/// order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Unbuilt> {
    let mut out = Vec::new();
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
            at: None,
            entry: &warnings::UNBUILT_NETWORK_SOCKETS,
            about: "networks",
            instead: if config.is_persistent() {
                "a network without `socket:` does not come up: which socket it is on is the \
                 machine's settings', written by the installer, which is not built -- \
                 `--settings` builds the image for one machine whose wiring is known"
            } else {
                "a stateless image is built with every network bound, and a network without \
                 `socket:` here is bound by `--settings` or the build refuses it"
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
            at: None,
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
            at: None,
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
    out.extend(receiver(config));
    // A journal kept on a pool is sealed where the keyring escrows its
    // verification key to somebody (Q-439).
    if config.journal_pool().is_some() && !config.seals_its_journal() {
        out.push(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_JOURNAL_SEALING,
            about: "journal: sealing",
            instead: crate::expectations::journal::unsealed(config),
        });
    }
    out.extend(telemetry(config));
    out.extend(passwords(config));
    // A backup is given its keys by the keyring, which opens the vault at
    // boot -- one a TPM opens, not until the installer seals it (Q-454).
    if config.backup.is_some() && !opens {
        out.push(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_BACKUP,
            about: "backup",
            instead: "it is given its keys from the vault, which is not opened at boot: a TPM \
                      opens what the installer seals to it, and the installer is not built -- \
                      until then nothing is backed up",
        });
    }
    out
}

/// The receiver of pushed versions, where it does not run for want of a key
/// of the machine's own (decision 0098): it answers with the key its project
/// made for the machine, the vault's, which the keyring gives it at boot.
/// With no vault, nothing does -- a vault a TPM opens is said with every
/// reference into it -- and a class's devices would answer with one key
/// between them: a pin taken from one would be every device's, and one
/// device stolen would give every other away. What ends both is the device
/// key, which each machine's TPM makes for itself and no vault holds
/// (M18.32).
fn receiver(config: &Config) -> Option<Unbuilt> {
    if config.pushed().is_some() && config.vault.is_none() {
        return Some(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_RECEIVER,
            about: "administrators: pushed versions",
            instead: "the receiver an administrator's `atomos publish` reaches answers with the \
                      key the project made for the machine, which a vault gives it at boot, and \
                      the machine has none -- nor has one whose vault does not open: a key its \
                      TPM makes for it, which needs no vault, is not built (M18.32) -- until \
                      then no receiver runs, and versions reach the machine by stick",
        });
    }
    (config.device_of().is_some() && config.published.is_some()).then_some(Unbuilt {
        at: None,
        entry: &warnings::UNBUILT_RECEIVER,
        about: "administrators: pushed versions, on a class",
        instead: "a class's devices would answer an administrator's `atomos publish` with \
                      the one key the project made for the class, which a stolen device would \
                      give away for every other: a key each device's TPM makes for itself is \
                      not built (M18.32) -- until then no receiver runs on a class, and its \
                      devices take their versions by their installer stick, or from a \
                      Management Server once there is one (M9.2)",
    })
}

/// The journal not shipped to the project's receiver (roadmap M7.5,
/// decision 0122): a machine proves who it is with its certificate from
/// the vault, which the keyring gives the shipper from the vault it opens
/// at boot -- and a class's devices would share one between them.
fn telemetry(config: &Config) -> Option<Unbuilt> {
    (config.telemetry.is_some() && !config.ships_its_journal()).then_some(Unbuilt {
        at: None,
        entry: &warnings::UNBUILT_TELEMETRY,
        about: "telemetry",
        instead: if config.device_of().is_some() {
            "a class's devices would prove who they are to the receiver with one certificate \
             between them, which a stolen device would give away for every other: a key each \
             device's TPM makes for itself is not built (M18.10) -- until then a class's devices \
             keep their journal and ship none of it"
        } else if config.vault.is_none() {
            "the machine proves who it is to the receiver with its certificate from the vault, \
             and it has none: a key its TPM makes for it, which needs no vault, is not built \
             (M18.10) -- until then the machine keeps its journal and ships none of it, unless a \
             vault opened at boot gives the shipper its certificate"
        } else {
            "the machine proves who it is to the receiver with its certificate from the vault, \
             which is not opened at boot: a TPM opens what the installer seals to it, and the \
             installer is not built -- until then the machine keeps its journal and ships none \
             of it"
        },
    })
}

/// The project's password policy, which nothing on the machine holds yet
/// (decision 0270, roadmap M6.29): it is held where a person's password is
/// set or judged, and no image lays the login daemon or a way to set one
/// -- every account's password is locked -- until the login's wiring
/// (M22.16). Said at the project's line, and acknowledged there once.
fn passwords(config: &Config) -> Option<Unbuilt> {
    let passwords = config.passwords.as_ref()?;
    Some(Unbuilt {
        at: Some((
            "passwords.minimum_length",
            crate::schema::at(&passwords.minimum_length),
        )),
        entry: &warnings::UNBUILT_PASSWORD_POLICY,
        about: "passwords",
        instead: "the minimum is held where a person's password is set or judged, and no image \
                  lays the login daemon or a way to set one yet: every account's password is \
                  locked until the login's wiring (M22.16, M6.29) -- until then the field \
                  changes nothing on the machine",
    })
}
