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
    // A vault its TPM opens is sealed to it by atomos Setup alone, as Setup
    // installs the machine (decision 0258): installed any other way, it
    // finds no seal and stops at every start.
    if config.tpm_opens_the_vault() {
        out.push(Unbuilt {
            at: None,
            entry: &warnings::UNBUILT_TPM_STAGING,
            about: "vault: unlock: tpm",
            instead: "atomos Setup alone seals the vault's unlock key to the machine's TPM as it \
                      installs it (decision 0258), and Setup is not built (M8.24) -- until then \
                      `atomos install` and an installer medium refuse the machine, which \
                      installed any other way would find no seal and stop at every start, and \
                      `atomos test` stands in for Setup",
        });
    }
    out.extend(receiver(config));
    out.extend(journal_seal(config));
    out.extend(key_escrow(config));
    out.extend(telemetry(config));
    out.extend(passwords(config));
    out.extend(observation(config));
    out.extend(layout(config));
    out.extend(acceleration(config));
    out.extend(dataset_properties(config));
    out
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

/// The escrow of a backed-up machine's keys, where its TPM opens its vault:
/// its pools' keys are derived from its installation's own key
/// (D-20261224-0120), and nothing carries them with its backups until the
/// escrow of every key is built (roadmap M10.16) -- as every command says it,
/// so that a backup is never taken for one a new installation opens. None
/// where no hub backs the machine up -- a hub's own data never goes to
/// itself -- or where it opens its vault another way, whose keys are the
/// image's until it is sealed too (D-20261224-0120, Q2 of devicekey).
#[must_use]
pub fn key_escrow(config: &Config) -> Option<Unbuilt> {
    let backed_up = config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.to.is_some());
    (config.tpm_opens_the_vault() && backed_up).then_some(Unbuilt {
        at: None,
        entry: &warnings::UNBUILT_KEY_ESCROW,
        about: "the escrow of the keys a backup opens with",
        instead: if config.recovery.is_some() {
            ESCROWED_ON_ITS_DISK
        } else {
            ESCROWED_NOWHERE
        },
    })
}

/// Why a backup opens with its installation's key alone, where the project
/// has a recovery key, which the escrow on the machine's disk is wrapped to.
const ESCROWED_ON_ITS_DISK: &str = "each installation's pools are encrypted with keys of its own \
                                    (D-20261224-0120), and nothing escrows them with its backups \
                                    until the escrow of every key is built (M10.16) -- until then \
                                    a backup opens on the installation that made it, or with that \
                                    installation's key recovered by the project's recovery key \
                                    from the escrow on its disk; a machine installed anew, or one \
                                    lost with its disk, leaves backups that open with nothing";

/// The same, where the project has no recovery key: nothing recovers the
/// installation's key (`unlock-key-without-escrow`).
const ESCROWED_NOWHERE: &str = "each installation's pools are encrypted with keys of its own \
                                (D-20261224-0120), and nothing escrows them with its backups \
                                until the escrow of every key is built (M10.16) -- until then a \
                                backup opens on the installation that made it alone, as the \
                                project has no recovery key to recover that installation's key \
                                by; a machine installed anew, or one lost with its disk or its \
                                TPM, leaves backups that open with nothing";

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

/// A pool the table lays out in several top-level devices -- two mirrors,
/// RAIDZ vdevs of a width, dRAID -- which the machine creates in one until
/// the installation's plan reads the disks (M19.17, M19.18): said once, at
/// the first such pool's `disks`. A pool is created once, and stays as it
/// was created.
fn layout(config: &Config) -> Option<Unbuilt> {
    let first = config.pools.iter().find(|pool| {
        atomos_hardware::redundancy::spread(pool.disks.value, pool.layout().survives()).is_some()
    })?;
    Some(Unbuilt {
        at: Some(("pools.disks", crate::schema::at(&first.disks))),
        entry: &warnings::UNBUILT_POOL_LAYOUT,
        about: "a pool's layout",
        instead: "the pool is created in one top-level device -- a mirror of every disk, or one \
                  RAIDZ of all of them -- where the table lays its disks out in several, until \
                  the installation's plan reads each disk's medium and lays the widths out \
                  (M19.17, M19.18); a pool keeps the layout it is created with",
    })
}

/// A pool's `accelerate` (zfs-tuning §4.2), which nothing lays out until
/// the installation's plan reads the disks' medium (M19.17, M19.18): said
/// once, at the first pool that writes one.
fn acceleration(config: &Config) -> Option<Unbuilt> {
    let first = config
        .pools
        .iter()
        .find_map(|pool| pool.accelerate.as_ref())?;
    Some(Unbuilt {
        at: Some(("pools.accelerate", crate::schema::at(first))),
        entry: &warnings::UNBUILT_POOL_ACCELERATION,
        about: "accelerate",
        instead: "no special vdev, log or read cache is laid out, and no machine without the \
                  faster disks is refused, until the installation's plan reads each disk's \
                  medium (M19.17, M19.18): the pool is created on its members alone",
    })
}

/// A dataset's `holds` or `zfs` (zfs-tuning §5.2, §10.3), whose properties
/// nothing sets until the profiles per workload are built (M19.20): said
/// once, at the first dataset that writes either.
fn dataset_properties(config: &Config) -> Option<Unbuilt> {
    let first = config
        .pools
        .iter()
        .flat_map(|pool| &pool.datasets)
        .find_map(|dataset| match (&dataset.holds, &dataset.zfs) {
            (Some(holds), _) => Some(("pools.datasets.holds", crate::schema::at(holds))),
            (None, Some(zfs)) => Some(("pools.datasets.zfs", crate::schema::at(zfs))),
            (None, None) => None,
        })?;
    Some(Unbuilt {
        at: Some(first),
        entry: &warnings::UNBUILT_DATASET_PROPERTIES,
        about: "a dataset's holds and zfs",
        instead: "the datasets have their pool's root's properties alone until the profiles per \
                  workload are set where a dataset is made (M19.20); the risk analysis reads \
                  `holds: database` already",
    })
}
