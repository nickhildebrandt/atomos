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
//! A part goes when it is built; the acceptance test's list of claims that
//! may fail for the same reason goes with it.
//!
//! Each part is a debt (decision 0279 §5): [`PARTS`], the register, gives
//! each its last day and the roadmap row whose work builds it, and the
//! owner's grant where one widened it. This crate's tests write the register
//! into `ci/configuration-unbuilt.tsv`, a list of exceptions the lists' rules
//! hold (CONTRIBUTING §10): a debt whose roadmap row is built or closed
//! unbuilt fails C-LISTS-1, and one past its day the landing and the
//! release refuse (decision 0412 point 6); a part the base commit's list
//! has not, a later day or another roadmap row fails C-LISTS-2 but by the
//! owner's grant -- so the register only shrinks, and a part built ends its
//! debt. What is said is held to the register by construction: an [`Unbuilt`]
//! is made from one of its parts.

use atomos_catalogue::Entry;

use crate::schema::Config;
use crate::warnings::{self, Warning};

/// A part of a configuration that nothing builds yet, as the register
/// holds it: the warning every command says it as, and its debt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// The warning it is in the catalogue: its id is the part's subject in
    /// `ci/configuration-unbuilt.tsv`.
    pub entry: &'static Entry,
    /// The debt's last day, `YYYY-MM-DD`: no more than three calendar
    /// months after the day of the commit that writes it, and moved later only by the
    /// owner's grant.
    pub until: &'static str,
    /// The roadmap row whose work builds the part, `M<milestone>.<item>`.
    pub row: &'static str,
    /// The owner's grant the part stands by, a settled question, `Q-<n>`:
    /// what a part added, a later day or another roadmap row needs against
    /// the base.
    pub granted: Option<&'static str>,
}

/// A network without `socket:`: which socket it is on is the machine's
/// settings', which a build given them binds, while those a medium carries
/// for atomos Setup are read for no network until the binding on the ESP
/// (M8.2).
pub const NETWORK_SOCKETS: Part = Part {
    entry: &warnings::UNBUILT_NETWORK_SOCKETS,
    until: "2027-03-22",
    row: "M8.2",
    granted: None,
};

/// A vault its TPM opens, sealed to it by atomos Setup alone (M8.24).
pub const TPM_STAGING: Part = Part {
    entry: &warnings::UNBUILT_TPM_STAGING,
    until: "2027-03-22",
    row: "M8.24",
    granted: None,
};

/// The receiver of pushed versions, which waits for the device key
/// (M18.32).
pub const RECEIVER: Part = Part {
    entry: &warnings::UNBUILT_RECEIVER,
    until: "2027-03-22",
    row: "M18.32",
    granted: None,
};

/// The journal's seal, which waits for atomos's own sealer (M4.123).
pub const JOURNAL_SEALING: Part = Part {
    entry: &warnings::UNBUILT_JOURNAL_SEALING,
    until: "2027-03-22",
    row: "M4.123",
    granted: None,
};

/// The escrow of the keys a backed-up machine's backups open with, where
/// its vault opens at boot, which nothing carries with them until the
/// escrow of every key is built (M10.16). It stands by the owner's grant,
/// Q-719 (D-20261227-2253-13).
pub const KEY_ESCROW: Part = Part {
    entry: &warnings::UNBUILT_KEY_ESCROW,
    until: "2027-03-22",
    row: "M10.16",
    granted: Some("Q-719"),
};

/// The journal shipped to the project's receiver, which waits for the key
/// a machine's TPM makes for it (M18.10).
pub const TELEMETRY: Part = Part {
    entry: &warnings::UNBUILT_TELEMETRY,
    until: "2027-03-22",
    row: "M18.10",
    granted: None,
};

/// The project's password policy, held on the machine with the login's
/// wiring (M6.29, after M22.16).
pub const PASSWORD_POLICY: Part = Part {
    entry: &warnings::UNBUILT_PASSWORD_POLICY,
    until: "2027-03-22",
    row: "M6.29",
    granted: None,
};

/// A project's workloads and their entries, given to its cluster as
/// objects while nothing runs them: their images reach no member until the
/// images' delivery (M5.35), and each kind of entry waits for its provider
/// ([`crate::workload::objects::PROVIDERS`]). Raised by the workloads'
/// findings ([`crate::workload::findings`]), not by [`Unbuilt`].
pub const WORKLOADS: Part = Part {
    entry: &warnings::UNBUILT_WORKLOADS,
    until: "2027-03-22",
    row: "M5.35",
    granted: None,
};

/// A native service's `metrics` or `dashboards`, checked and derived into
/// its observation plan, which nothing scrapes or provisions until the
/// plane's stores and Grafana run it (M5.168).
pub const OBSERVATION: Part = Part {
    entry: &warnings::UNBUILT_OBSERVATION,
    until: "2027-03-22",
    row: "M5.168",
    granted: None,
};

/// The project's roles, which nothing holds yet: no Identity assigns one
/// to a group, and no kind of thing a role permits is built (Q-356,
/// M3.34).
pub const ROLES: Part = Part {
    entry: &warnings::UNBUILT_ROLES,
    until: "2027-03-22",
    row: "M3.34",
    granted: None,
};

/// A person's home on a dataset of an encrypted pool, which stays root's
/// until the start gives it to its person once the pool has its key
/// (M6.39).
pub const ENCRYPTED_HOME: Part = Part {
    entry: &warnings::UNBUILT_ENCRYPTED_HOME,
    until: "2027-03-22",
    row: "M6.39",
    granted: None,
};

/// The register: every part of a configuration that nothing builds yet,
/// in the catalogue's order of their warnings.
pub const PARTS: &[&Part] = &[
    &NETWORK_SOCKETS,
    &TPM_STAGING,
    &RECEIVER,
    &JOURNAL_SEALING,
    &KEY_ESCROW,
    &TELEMETRY,
    &PASSWORD_POLICY,
    &WORKLOADS,
    &OBSERVATION,
    &ROLES,
    &ENCRYPTED_HOME,
];

/// One part of a configuration that nothing builds yet, as a configuration
/// says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unbuilt {
    /// The part of the register it is.
    pub part: &'static Part,
    /// What the configuration says, as it says it.
    pub about: &'static str,
    /// What the image has instead, and what it waits for.
    pub instead: &'static str,
    /// The field and the line it is said at, where it is one of the
    /// project's file -- acknowledged there once, for every machine.
    pub at: Option<(&'static str, crate::error::Location)>,
    /// Whether a held part is said alone here, holding nothing
    /// ([`Warning::said_alone`]): `unbuilt-tpm-staging` where a passphrase
    /// or the hypervisor opens the vault. False for every other.
    pub said_alone: bool,
}

impl Unbuilt {
    /// As every command says it, and the build's record keeps it.
    #[must_use]
    pub fn warning(&self) -> Warning {
        let text = format!("{} is not built yet: {}", self.about, self.instead);
        // Held, it is acknowledged for what the configuration says that
        // nothing builds -- its facts, whatever the image has instead; what
        // the run met is acknowledged for nothing.
        let entry = self.part.entry;
        let warning = if self.said_alone {
            Warning::said_alone(entry, text)
        } else if entry.kind == atomos_catalogue::Kind::Held {
            Warning::held(entry, self.about, text)
        } else {
            Warning::new(entry, text)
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
            part: &NETWORK_SOCKETS,
            said_alone: false,
            about: "networks",
            instead: if config.is_persistent() {
                "a network without `socket:` does not come up: which socket it is on is the \
                 machine's settings', which a build given them binds -- `--settings`, as \
                 `atomos install --settings` builds -- while the settings a medium carries for \
                 atomos Setup are not read for it until roadmap M8.2"
            } else {
                "a stateless image is built with every network bound, and a network without \
                 `socket:` here is bound by `--settings` or the build refuses it"
            },
        });
    }
    // A vault that opens at boot opens with the device's own key, which
    // atomos Setup alone makes as it installs the machine (decision 0258,
    // D-20261224-0120) and does not make yet: every installer refuses the
    // machine, by this part's name. Held where the TPM opens it -- installed
    // any other way it would stop at every start --, said alone where a
    // passphrase or the hypervisor opens it (the coordinator's ruling of
    // 2026-12-28): 06-setupseals ends both at once, and a hundred
    // acknowledgements would only be taken back.
    if let Some(vault) = config.vault_opened_at_boot() {
        out.push(staging(vault.value.unlock.value));
    }
    out.extend(receiver(config));
    out.extend(journal_seal(config));
    out.extend(key_escrow(config));
    out.extend(telemetry(config));
    out.extend(passwords(config));
    out.extend(roles(config));
    out.extend(encrypted_home(config));
    out.extend(observation(config));
    out
}

/// `unbuilt-tpm-staging` for a vault that `way` opens at boot: what does
/// not work yet on that way, and why it holds the build on the TPM's way
/// alone ([`derive`]).
fn staging(way: crate::schema::vault::Unlock) -> Unbuilt {
    use crate::schema::vault::Unlock;
    let (about, instead) = match way {
        Unlock::Tpm => (
            "vault: unlock: tpm",
            "atomos Setup alone makes the device's own key and seals it to the machine's TPM as \
             it installs it (decision 0258), and does not yet (06-setupseals, roadmap M8.30) -- \
             until then `atomos install`, an installer medium, `atomos installer write` and \
             Setup itself refuse the machine, which installed any other way would find no seal \
             and stop at every start, so the build holds until it is acknowledged; `atomos \
             test` stands in for Setup",
        ),
        Unlock::Passphrase => (
            "vault: unlock: passphrase",
            "atomos Setup alone makes the device's own key and wraps it under the key the \
             passphrase gives as it installs the machine (decision 0258, D-20261224-0120), and \
             does not yet (05-setupbundle, 06-setupseals) -- until then `atomos install`, an \
             installer medium and Setup itself refuse the machine, and `atomos test` stands in \
             for Setup. Said, and not held as on the TPM's way: no installer takes the machine, \
             so nothing stops at a start, and 06-setupseals ends this and the TPM's at once",
        ),
        Unlock::Hypervisor => (
            "vault: unlock: hypervisor",
            "atomos Setup alone makes the device's own key and wraps it under the key the \
             passphrase the hypervisor hands gives as it installs the virtual machine \
             (decision 0258, D-20261224-0120), and does not yet (05-setupbundle, \
             06-setupseals) -- until then `atomos install`, `atomos installer write` of its \
             disk and Setup itself refuse the machine, and `atomos test` stands in for Setup. \
             Said, and not held as on the TPM's way: no installer takes the machine, so \
             nothing stops at a start, and 06-setupseals ends this and the TPM's at once",
        ),
    };
    Unbuilt {
        at: None,
        part: &TPM_STAGING,
        about,
        instead,
        said_alone: way != Unlock::Tpm,
    }
}

/// A person's home a dataset of an encrypted pool holds (roadmap M6.39):
/// `systemd-tmpfiles-setup.service` gives each held home to its person at
/// every start, once the local filesystems are mounted, and such a dataset
/// is mounted later, once the vault gives the pool its key -- its top stays
/// root's, as ZFS made it, and the person's Secret Service cannot keep its
/// store there and fails. Its claims, `storage:owner<home>`,
/// `storage:group<home>` and `storage:mode<home>`, say so on the booted
/// machine. Said at the first such dataset's line, and acknowledged
/// there.
fn encrypted_home(config: &Config) -> Option<Unbuilt> {
    let dataset = config.encrypted_home()?;
    Some(Unbuilt {
        at: Some((
            crate::schema::storage::DATASET_PATH,
            crate::schema::at(&dataset.path),
        )),
        part: &ENCRYPTED_HOME,
        said_alone: false,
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
        part: &JOURNAL_SEALING,
        said_alone: false,
        about: "the journal's seal",
        instead: if config.ships_its_journal() {
            SHIPPED
        } else {
            KEPT_ALONE
        },
    })
}

/// The escrow of a backed-up machine's keys, where its vault opens at boot
/// -- by its TPM, or by a passphrase: its pools' keys are derived from its
/// installation's own key on every way (D-20261224-0120), and nothing
/// carries them with its backups until the escrow of every key is built
/// (roadmap M10.16) -- as every command says it, so that a backup is never
/// taken for one a new installation opens. None where no hub backs the
/// machine up -- a hub's own data never goes to itself -- or where it has
/// no vault, whose pools no key of it opens.
#[must_use]
pub fn key_escrow(config: &Config) -> Option<Unbuilt> {
    let backed_up = config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.to.is_some());
    (config.vault.is_some() && backed_up).then_some(Unbuilt {
        at: None,
        part: &KEY_ESCROW,
        said_alone: false,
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
    if config.pushed().is_some() && config.vault_opened_at_boot().is_none() {
        return Some(Unbuilt {
            at: None,
            part: &RECEIVER,
            said_alone: false,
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
        part: &RECEIVER,
        said_alone: false,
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
/// at boot -- and a class's devices would share one between them. What
/// ends it is the key a machine's TPM makes for itself (M18.10, the
/// register's row).
fn telemetry(config: &Config) -> Option<Unbuilt> {
    (config.telemetry.is_some() && !config.ships_its_journal()).then_some(Unbuilt {
        at: None,
        part: &TELEMETRY,
        said_alone: false,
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
        part: &PASSWORD_POLICY,
        said_alone: false,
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
        part: &ROLES,
        said_alone: false,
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
            part: &OBSERVATION,
            said_alone: false,
            about: "services: metrics and dashboards",
            instead: "the observation plan they derive is checked and printed, and nothing \
                      scrapes the endpoint or provisions the dashboards: the plane's stores \
                      and Grafana run it (roadmap M5.168)",
        })
}
