// SPDX-License-Identifier: Apache-2.0

//! What a configuration asks for that nothing builds yet.
//!
//! A field is settled in the schema before the part of atomos that acts on
//! it, so that a configuration written today still means the same thing
//! when the part is built. Until then, a file that writes such a field is
//! **refused at its line**, never read and left unacted on, and never
//! answered with something weaker in the part's place (D-20261226-1701,
//! D-20261229-1348-3: no warnings for parts that are not built yet). The
//! refusal, `error[part-not-built]` ([`Refused`]), names the part, what to
//! do meanwhile and the roadmap row whose work builds it, and is said after
//! every other finding of its file, so that a person who writes ahead of
//! the build still has the rest checked. No acknowledgement answers it.
//!
//! Two kinds of field are so:
//!
//! - **A field nothing builds at all**: the schema registry's not-built
//!   attribute ([`crate::schema::registry::Field::not_built`]) says so, with
//!   its part, and each key a file writes at such a field's path is found in
//!   the document as read, every `${name}` put in ([`written`]) -- by
//!   construction, so that a new field marked not built is refused with no
//!   other line of code. The parts are the constants below ([`PASSWORDS`],
//!   [`WORKLOADS`], ...).
//! - **A field built but for one case**: `telemetry` on a machine that
//!   cannot prove who it is, a person's home on an encrypted pool, a pool
//!   laid out in several top-level devices -- refused where the case is
//!   met, by the assembled machine ([`of_the_project`], [`of_the_machine`]).
//!
//! The commit that builds a part takes its attribute or its refusal away,
//! and puts the field back into the examples that lost it.
//!
//! A few parts stay said as warnings of the catalogue (decision 0042), each
//! by a ruling: what no field of the file asks for -- the journal's seal of
//! a machine that keeps its journal on a pool (M4.123), the sockets of a
//! network the medium binds (M8.2) -- and what a ruling leaves to the block
//! that builds it: the device's own vault key (07-setupagain), the receiver
//! of pushed versions (04-updatefetch), the escrow of a backup's keys
//! (keyescrow), the project's roles (02-observers). Each is a debt
//! (decision 0279 §5): [`PARTS`], the register, gives each its last day and
//! the roadmap row whose work builds it, and the owner's grant where one
//! widened it. This crate's tests write the register into
//! `ci/configuration-unbuilt.tsv`, a list of exceptions the lists' rules
//! hold (CONTRIBUTING §10): a debt past its day, or whose roadmap row is
//! built or closed unbuilt, fails C-LISTS-1; a part the base commit's list
//! has not, a later day or another roadmap row fails C-LISTS-2 but by the
//! owner's grant -- so the register only shrinks, and a part built ends its
//! debt. What is said is held to the register by construction: an
//! [`Unbuilt`] is made from one of its parts.

use atomos_catalogue::Entry;
use atomos_hardware::redundancy;

use crate::diagnostic::{Diagnostic, Place};
use crate::error::{Error, Location};
use crate::schema::Config;
use crate::schema::registry::{self, File, NotBuilt};
use crate::warnings::{self, Warning};

/// A part of a configuration that nothing builds yet, as the register
/// holds it: the warning every command says it as, and its debt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// The warning it is in the catalogue: its id is the part's subject in
    /// `ci/configuration-unbuilt.tsv`.
    pub entry: &'static Entry,
    /// The debt's last day, `YYYY-MM-DD`: no more than 92 days ahead, and
    /// moved later only by the owner's grant.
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

/// The project's roles, which nothing holds yet: no Identity assigns one
/// to a group, and no kind of thing a role permits is built (Q-356,
/// M3.34).
pub const ROLES: Part = Part {
    entry: &warnings::UNBUILT_ROLES,
    until: "2027-03-22",
    row: "M3.34",
    granted: None,
};

/// The register: every part of a configuration that nothing builds yet and
/// a ruling keeps said as a warning, in the catalogue's order of their
/// warnings.
pub const PARTS: &[&Part] = &[
    &NETWORK_SOCKETS,
    &TPM_STAGING,
    &RECEIVER,
    &JOURNAL_SEALING,
    &KEY_ESCROW,
    &ROLES,
];

/// One part of the register, as a configuration says it.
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

/// Every part of the register this configuration says, in a settled
/// order: what it asks for that nothing builds and that is refused is no
/// part of it ([`written`], [`of_the_machine`], [`of_the_project`]).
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
    out.extend(roles(config));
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

/// The project's password policy (decision 0270), held where a person's
/// password is set or judged: by the login daemon, which no image lays.
pub const PASSWORDS: NotBuilt = NotBuilt {
    part: "the login daemon, which holds a password policy where a person's password is set or \
           judged",
    meanwhile: "no image lays the login daemon or a way to set a person's password yet, and \
                every account's password stays locked until the login's wiring is built",
    row: "M6.29",
};

/// A project's workloads: their images on the cluster's machines, which
/// nothing pulls.
pub const WORKLOADS: NotBuilt = NotBuilt {
    part: "a workload's image pulled onto the cluster's machines, which runs it",
    meanwhile: "nothing pulls a workload's image onto the cluster's machines yet, so nothing \
                would run it",
    row: "M5.35",
};

/// A project's database clusters: their provider, CloudNativePG.
pub const DATABASE_CLUSTERS: NotBuilt = NotBuilt {
    part: "a database cluster's provider, CloudNativePG",
    meanwhile: "nothing makes a database cluster's objects yet, so nothing would keep its data",
    row: "M5.9",
};

/// A project's key-value stores: their provider, Valkey from its maker's
/// image.
pub const KEY_VALUE_STORES: NotBuilt = NotBuilt {
    part: "a key-value store's provider, Valkey from its maker's image",
    meanwhile: "nothing makes a key-value store's objects yet, so nothing would keep its data",
    row: "M5.101",
};

/// A project's buckets: their provider, atomos's own object storage.
pub const BUCKETS: NotBuilt = NotBuilt {
    part: "a bucket's provider, atomos's own object storage",
    meanwhile: "nothing makes a bucket's objects yet, so nothing would keep its data",
    row: "M23.7",
};

/// A project's volumes: a claim on the storage class decision 0127 names,
/// from atomos's CSI driver.
pub const VOLUMES: NotBuilt = NotBuilt {
    part: "a volume's claim on the storage class decision 0127 names, from atomos's CSI driver",
    meanwhile: "nothing makes a volume's claim yet, so nothing would keep its data",
    row: "M19.29",
};

/// A workload's own access rules, which the per-service restore reads.
pub const OWN_ACCESS: NotBuilt = NotBuilt {
    part: "the per-service restore, which reads whether a workload keeps access rules of its own",
    meanwhile: "nothing reads it before the per-service restore, and a key read and ignored says \
                what atomos does not do",
    row: "M10.30",
};

/// A service's or a workload's metrics and dashboards, observed on the
/// plane's stores and Grafana.
pub const OBSERVATION: NotBuilt = NotBuilt {
    part: "a service observed: its metrics scraped and its dashboards provisioned on the \
           plane's stores and Grafana",
    meanwhile: "nothing scrapes an endpoint or provisions a dashboard yet",
    row: "M5.168",
};

/// A pool's faster disks: a special vdev, a log or a read cache.
pub const ACCELERATE: NotBuilt = NotBuilt {
    part: "a pool's faster disks laid out: a special vdev, a log or a read cache",
    meanwhile: "nothing lays a faster disk out until the installation's plan reads each disk's \
                medium, and a pool is created on its members alone, as a pool without \
                `accelerate` says",
    row: "M19.18",
};

/// A dataset's properties for the workload it holds, or its own.
pub const DATASET_PROPERTIES: NotBuilt = NotBuilt {
    part: "a dataset's own properties, set for the workload it holds or as written",
    meanwhile: "nothing sets a dataset's properties but its pool root's until the profiles per \
                workload are built, and a dataset has its pool root's properties, as a dataset \
                without them says",
    row: "M19.20",
};

/// A machine or a workload upgraded among a test's steps: atomos
/// Migrations' rehearsal (decision 0277 §8).
pub const UPGRADE: NotBuilt = NotBuilt {
    part: "a machine or a workload upgraded among a test's steps, atomos Migrations' rehearsal",
    meanwhile: "a test's steps restart a unit or disturb the machine, and nothing upgrades one \
                yet",
    row: "M3.158",
};

/// A period for personal detail (decision 0160), which nothing the project
/// builds keeps apart from the journal.
pub const PERSONAL_DETAIL: NotBuilt = NotBuilt {
    part: "a keeper of personal detail apart from the journal",
    meanwhile: crate::schema::retention::Class::PersonalDetail.kept_by(),
    row: "M7.69",
};

/// A period for anonymous aggregates (decision 0160), which the telemetry
/// stores keep.
pub const ANONYMOUS_AGGREGATES: NotBuilt = NotBuilt {
    part: "a keeper of anonymous aggregates, the telemetry stores",
    meanwhile: crate::schema::retention::Class::AnonymousAggregates.kept_by(),
    row: "M7.6",
};

/// The key a machine's TPM makes for itself, with which it proves who it
/// is to the telemetry receiver without a vault, and each of a class's
/// devices apart from the others.
const OWN_KEY: &str = "M18.10";

/// A person's data opened at that person's login, which a home on an
/// encrypted pool needs (D-20261226-1659).
const OPENED_AT_LOGIN: &str = "M6.27";

/// A pool laid out in several top-level devices.
const SEVERAL_DEVICES: &str = "M19.18";

/// A field that asks for a part of atomos nothing builds yet, refused at
/// its line ([`crate::error::Error::Unbuilt`]): what `error[part-not-built]`
/// says.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{path}:{location}: {field}: not built yet: {part} (roadmap {row})\n  {meanwhile}")]
pub struct Refused {
    /// The file the field is written in.
    pub path: String,
    /// Where it is written: its key's line and column.
    pub location: Location,
    /// The field, as the file writes its path.
    pub field: String,
    /// The part not built, as it is named after the field and `not built
    /// yet:`.
    pub part: String,
    /// What to do meanwhile: the refusal's help.
    pub meanwhile: String,
    /// The roadmap row whose work builds the part.
    pub row: &'static str,
}

impl Refused {
    /// As a command says it: the field and the part not built at its line,
    /// the roadmap row that builds it beside them, and what to do
    /// meanwhile.
    pub(crate) fn diagnostic(&self, entry: &'static atomos_catalogue::Entry) -> Diagnostic {
        let mut said = Diagnostic::new(
            entry,
            format!("{}: not built yet: {}", self.field, self.part),
        );
        said.primary = Some(Place {
            path: self.path.clone(),
            location: Some(self.location),
            note: None,
        });
        said.notes.push(format!("built by roadmap {}", self.row));
        said.help = Some(self.meanwhile.clone());
        said
    }
}

impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        Self::Unbuilt(Box::new(refused))
    }
}

/// A key a file writes at a field nothing builds ([`NotBuilt`]), found in
/// its document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The field, as the file writes its path.
    pub field: String,
    /// Where its key is written.
    pub location: Location,
    /// The part it asks for.
    pub part: &'static NotBuilt,
}

impl Written {
    /// Its refusal, in the file `path`: take the key out, and why.
    #[must_use]
    pub fn refused(&self, path: &str) -> Error {
        self.refusal(path).into()
    }

    /// [`Written::refused`], as the refusal it is.
    #[must_use]
    pub fn refusal(&self, path: &str) -> Refused {
        let key = self.field.rsplit('.').next().unwrap_or_default();
        Refused {
            path: path.to_owned(),
            location: self.location,
            field: self.field.clone(),
            part: self.part.part.to_owned(),
            meanwhile: format!("take `{key}` out: {}", self.part.meanwhile),
            row: self.part.row,
        }
    }
}

/// Every key `document`, a file of the kind `file` as read -- every
/// `${name}` put in -- writes at a field nothing builds, in the order of
/// the text: the registry's not-built attribute read against the keys the
/// text holds, through lists' items ([`atomos_yaml::document::Document::keys`]).
/// A field inside one nothing builds is not said beside it: taking the
/// outer key out takes it out too, and the commit that builds the outer
/// part leaves the inner one refused.
#[must_use]
pub fn written(document: &atomos_yaml::document::Document<'_>, file: File) -> Vec<Written> {
    let marked = registry::registry().not_built(file);
    let inside = |path: &str| {
        marked
            .iter()
            .any(|(outer, _)| path.starts_with(&format!("{}.", outer.path)))
    };
    let mut found: Vec<Written> = marked
        .iter()
        .filter(|(path, _)| !inside(&path.path))
        .flat_map(|(path, part)| {
            let keys: Vec<&str> = path.path.split('.').collect();
            document
                .keys(&keys)
                .into_iter()
                .map(|place| Written {
                    field: path.path.clone(),
                    location: Location {
                        line: place.line(),
                        column: place.column(),
                    },
                    part,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    found.sort_by_key(|written| written.location);
    found
}

/// What the project's `telemetry` asks of the machines `assembled` that
/// nothing builds for some of them, refused in `project_path` at `key`,
/// where its file writes `telemetry` (the block's own place where that is
/// not known): a key the machine's TPM makes for itself, with which it
/// proves who it is to the receiver (decision 0122). Until it is, a machine
/// proves it with its certificate from the vault, which the keyring gives
/// the shipper from the vault it opens at boot -- one with none cannot, and
/// a class's devices would share one certificate between them, which a
/// stolen device gives away for every other. Refused at `telemetry`, every
/// such machine named; none where every machine ships its journal.
#[must_use]
pub fn of_the_project(
    (project_path, key): (&str, Option<Location>),
    assembled: &[(&crate::project::Entry, String, Config)],
) -> Option<Refused> {
    let unproven: Vec<&Config> = assembled
        .iter()
        .map(|(_, _, config)| config)
        .filter(|config| config.telemetry.is_some() && !config.ships_its_journal())
        .collect();
    let telemetry = unproven.first()?.telemetry.as_ref()?;
    let (classes, alone): (Vec<&Config>, Vec<&Config>) = unproven
        .iter()
        .partition(|config| config.device_of().is_some());
    let classes = named(&classes, class_of);
    let alone = named(&alone, Config::host_name);
    let shared = |classes: &str| {
        format!(
            "take `telemetry` out while the project has a class: {classes} would prove who its \
             devices are with one certificate between them, which a stolen device gives away \
             for every other"
        )
    };
    let meanwhile = match (alone.is_empty(), classes.is_empty()) {
        (false, true) => format!(
            "a machine proves who it is with its certificate from the vault meanwhile: give \
             {alone} a vault opened at boot, or take `telemetry` out"
        ),
        (true, _) => shared(&classes),
        (false, false) => format!(
            "{} -- and {alone} would need a vault opened at boot besides",
            shared(&classes)
        ),
    };
    Some(Refused {
        path: project_path.to_owned(),
        location: key.unwrap_or_else(|| crate::schema::at(telemetry)),
        field: "telemetry".to_owned(),
        part: "a key a machine's TPM makes for itself, with which it proves who it is to \
                   the receiver"
            .to_owned(),
        meanwhile,
        row: OWN_KEY,
    })
}

/// `configs` by their names, `name` naming each, in backquotes and joined
/// by commas: nothing where there is none.
fn named(configs: &[&Config], name: fn(&Config) -> &str) -> String {
    configs
        .iter()
        .map(|config| format!("`{}`", name(config)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The class `config` is a device of: its name where it is one.
fn class_of(config: &Config) -> &str {
    config.device_of().unwrap_or_default()
}

/// What `config`, the machine its file `path` describes, asks that nothing
/// builds for it: a person's home on a dataset of an encrypted pool, and a
/// pool the standard lays out in several top-level devices.
#[must_use]
pub fn of_the_machine(path: &str, config: &Config) -> Vec<Refused> {
    let mut refused: Vec<Refused> = config
        .pools
        .iter()
        .filter_map(|pool| several_devices(path, pool))
        .collect();
    refused.extend(encrypted_home(path, config));
    refused
}

/// A person's home on a dataset of an encrypted pool (D-20261226-1659):
/// the dataset is mounted once the vault gives the pool its key, after the
/// start's rules gave each home to its person, and nothing gives the home
/// to them after it -- it would stay root's, as ZFS made it, and the
/// person's Secret Service could not keep its store there. What makes it
/// whole is the person's data opened at the person's login (roadmap
/// M6.27). Refused at the first such dataset's path.
fn encrypted_home(path: &str, config: &Config) -> Option<Refused> {
    let dataset = config.encrypted_home()?;
    Some(Refused {
        path: path.to_owned(),
        location: crate::schema::at(&dataset.path),
        field: crate::schema::storage::DATASET_PATH.to_owned(),
        part: "a person's data opened at that person's login, which a home on an encrypted \
                   pool needs"
            .to_owned(),
        meanwhile: format!(
            "keep the homes under {} on a pool not written `encrypted: true`: a dataset of \
                 an encrypted pool is mounted after the start gave each home to its person, so \
                 the home would stay root's and the person's Secret Service would fail",
            dataset.path.value
        ),
        row: OPENED_AT_LOGIN,
    })
}

/// A pool the standard lays out in several top-level devices for what it
/// survives ([`redundancy::spread`]), which nothing creates yet: a pool is
/// created in one top-level device alone. Refused at its `disks`.
fn several_devices(path: &str, pool: &crate::schema::storage::Pool) -> Option<Refused> {
    let disks = pool.disks.value;
    let survives = pool.survives();
    let (_, standard) = redundancy::spread(disks, survives)?;
    Some(Refused {
        path: path.to_owned(),
        location: crate::schema::at(&pool.disks),
        field: "pools.disks".to_owned(),
        part: format!(
            "a pool laid out in several top-level devices, as the standard lays out {disks} \
                 disks surviving {survives}: {}",
            standard.shape
        ),
        meanwhile: "keep the pool to a count of disks the standard lays out in one top-level \
                        device -- one to three disks, four surviving two, five to eight, and \
                        eleven surviving three, or any count written to survive none -- or its \
                        disks to pools of such counts"
            .to_owned(),
        row: SEVERAL_DEVICES,
    })
}
