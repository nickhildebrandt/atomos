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

use atomos_catalogue::Entry;

use crate::schema::Config;
use crate::schema::vault::Unlock;
use crate::warnings::{self, Warning};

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
        let text = format!("{} is not built yet: {}", self.about, self.instead);
        // Held, it is acknowledged for what the configuration says that
        // nothing builds -- its facts, whatever the image has instead; what
        // the run met is acknowledged for nothing.
        let warning = if self.entry.kind == atomos_catalogue::Kind::Held {
            Warning::held(self.entry, self.about, text)
        } else {
            Warning::new(self.entry, text)
        };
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
    // sockets are the machine's settings', which a build given them binds
    // -- `atomos install --settings` builds so -- while those a medium
    // carries for Setup are read for no network until M8.2 (Q-119).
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
                 machine's settings', which a build given them binds -- `--settings`, as \
                 `atomos install --settings` builds -- while the settings a medium carries for \
                 atomos Setup are not read for it until roadmap M8.2 -- and which switches it \
                 reaches cannot be known until it is bound, so no single switch is judged of it"
            } else {
                "a stateless image is built with every network bound, and a network without \
                 `socket:` here is bound by `--settings` or the build refuses it"
            },
        });
    }
    // A vault its TPM opens is sealed to it by atomos Setup alone, as Setup
    // installs the machine (decision 0258): installed any other way, it
    // finds no seal and stops at every start.
    if config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value == Unlock::Tpm)
    {
        out.push(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_TPM_STAGING,
            about: "vault: unlock: tpm",
            instead: "atomos Setup alone seals the vault's passphrase to the machine's TPM as it \
                      installs it (decision 0258), and does not seal yet (M8.30) -- until then \
                      `atomos install`, an installer medium and Setup itself refuse the machine, \
                      which installed would find no seal and stop at every start, and \
                      `atomos test` stands in for Setup",
        });
    }
    out.extend(receiver(config));
    out.extend(journal_seal(config));
    out.extend(telemetry(config));
    out.extend(passwords(config));
    out.extend(roles(config));
    out.extend(encrypted_home(config));
    out.extend(observation(config));
    out
}

/// A person's home a dataset of an encrypted pool holds (roadmap M6.39):
/// `systemd-tmpfiles-setup.service` gives each held home to its person at
/// every start, once the local filesystems are mounted, and such a dataset
/// is mounted later, once the vault gives the pool its key -- its top stays
/// root's, as ZFS made it, and the person's Secret Service cannot keep its
/// store there and fails. Its claim, `storage:home<home>`, says so on the
/// booted machine. Said at the first such dataset's line, and acknowledged
/// there.
fn encrypted_home(config: &Config) -> Option<Unbuilt> {
    let dataset = config.encrypted_home()?;
    Some(Unbuilt {
        at: Some((
            crate::schema::storage::DATASET_PATH,
            crate::schema::at(&dataset.path),
        )),
        entry: &warnings::UNBUILT_ENCRYPTED_HOME,
        about: "a person's home on a dataset of an encrypted pool",
        instead: "the dataset is mounted once the vault gives the pool its key, after the \
                  start's rules gave each home to its person, and nothing gives the home to \
                  them after it (M6.39): it stays root's, as ZFS made the dataset, and the \
                  person's Secret Service cannot keep its store there and fails -- until then \
                  the person keeps no secret on the machine, and the home's claim fails",
    })
}

/// The journal's seal, where the machine keeps its journal on a pool: not
/// sealed until atomos seals it itself (Q-439 as amended 2026-12-22, roadmap
/// M4.123), as every command says it and `atomos journal verify` answers
/// it. None where the journal is kept in memory, which outlasts no boot.
#[must_use]
pub fn journal_seal(config: &Config) -> Option<Unbuilt> {
    config.journal_pool().map(|_| Unbuilt {
        at: None,
        entry: &warnings::UNBUILT_JOURNAL_SEALING,
        about: "the journal's seal",
        instead: if config.ships_its_journal() {
            SHIPPED
        } else {
            KEPT_ALONE
        },
    })
}

/// Why a journal kept on a pool is not tamper-evident, where the machine
/// ships it to the project's receiver -- the words of
/// [`crate::schema::journal::NOT_TAMPER_EVIDENT`] -- and the copy the
/// receiver holds.
const SHIPPED: &str = "journald seals nothing, and atomos's own sealer is not built (M4.123) -- \
                       until then a journal kept on a pool is not tamper-evident: whoever \
                       becomes root on the machine can change or remove an entry without a \
                       trace, and what the machine shipped to the project's receiver before \
                       stays as it was there";

/// Where it ships none: no other copy is kept.
const KEPT_ALONE: &str = "journald seals nothing, and atomos's own sealer is not built (M4.123) \
                          -- until then a journal kept on a pool is not tamper-evident: whoever \
                          becomes root on the machine can change or remove an entry without a \
                          trace, and no copy of it is kept anywhere else";

/// The receiver of pushed versions, where it does not run for want of a key
/// of the machine's own (decision 0098): it answers with the key its project
/// made for the machine, the vault's, which the keyring gives it at boot.
/// With no vault, nothing does, and a class's devices would answer with one key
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
                      the machine has none: a key its TPM makes for it, which needs no vault, is \
                      not built (M18.32) -- until \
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
        } else {
            "the machine proves who it is to the receiver with its certificate from the vault, \
             and it has none: a key its TPM makes for it, which needs no vault, is not built \
             (M18.10) -- until then the machine keeps its journal and ships none of it"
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

/// The project's roles, which nothing holds yet (Q-356, roadmap M3.34):
/// no Identity assigns one to a group (M6.10), and no kind of thing a role
/// permits is built -- dashboards and an application's data, metrics and
/// logs (M7.6), printing (M12.2). Said at the project's first role, and
/// acknowledged there once.
fn roles(config: &Config) -> Option<Unbuilt> {
    let first = config.roles.first()?;
    Some(Unbuilt {
        at: Some(("roles.name", crate::schema::at(&first.name))),
        entry: &warnings::UNBUILT_ROLES,
        about: "roles",
        instead: "no Identity assigns a role to a group yet (M6.10), and no kind of thing a \
                  role permits is built -- dashboards and an application's data, metrics and \
                  logs (M7.6), printing (M12.2) -- until both are, a role gives nobody anything",
    })
}

/// A native service's `metrics` or `dashboards`, read, checked and derived
/// into its observation plan (roadmap M5.167), which nothing scrapes or
/// provisions until the plane's stores and Grafana run it (roadmap
/// M5.168): once a machine, as the plan's other parts need no line.
fn observation(config: &Config) -> Option<Unbuilt> {
    config
        .services
        .iter()
        .any(|service| service.metrics.is_some() || !service.dashboards.is_empty())
        .then_some(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_OBSERVATION,
            about: "services: metrics and dashboards",
            instead: "the observation plan they derive is checked and printed, and nothing \
                      scrapes the endpoint or provisions the dashboards: the plane's stores \
                      and Grafana run it (roadmap M5.168)",
        })
}
