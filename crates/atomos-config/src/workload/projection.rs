// SPDX-License-Identifier: Apache-2.0

//! What a workload is given of its secrets (roadmap M5.37; research
//! `platform-services.md` §6.3, `cluster-secrets.md` §4.7): one Secret in
//! its namespace, mounted whole as the directory `/run/secrets/`, and the
//! variables of its `environment` that name a file there or hold a value
//! of it -- derived from its lines alone, and from the generation of each
//! entry the project's vault holds.
//!
//! - **The Secret** [`SECRET`] holds a key for each file: a variable's,
//!   named by the variable, and one of `secret_files`, named by its entry.
//!   Its values are the entries' active generations, written into the
//!   cluster by the one writer of a workload's Secrets
//!   (`atomos-workload-secrets`, measurement 0485), never by this file.
//! - **The mount**: the whole Secret as a directory, read-only, never one
//!   key of it by `subPath` -- a file mounted by `subPath` never sees an
//!   update ([`VolumeMount`] has no such field: none can be written). Every
//!   file `0440` ([`MODE`]), owned by root, its group the pod's
//!   [`FS_GROUP`]: the kubelet makes the group a supplementary group of
//!   every process of the pod, so the image's own user reads the files by
//!   their group's bit whatever its own group is, inside a user namespace
//!   as outside it (measurement 0400, run 4: `/secret/password` `0 2000
//!   440` with `hostUsers: false`, the pod's groups `1000,2000`).
//! - **The variables**: `secret_file` the file's absolute path,
//!   `secret` the value by a reference to the Secret's key -- which a copy
//!   reads once, as it starts.
//! - **The generations** ([`GENERATIONS`]): the pod template carries each
//!   projected entry's active generation, so that a new one changes the
//!   template and the Deployment replaces the copies one by one -- the way
//!   a variable holding a value ever sees the next, and the way no copy
//!   presents a value its counterpart no longer accepts once the rotation
//!   retires it ([`atomos_vault::generation`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::environment::{self, EnvironmentVariable, Source};
use crate::schema::workloads::Workload;

/// The name of a workload's Secret in its namespace: the one measurement
/// 0485 held the policy of its one writer to.
pub const SECRET: &str = "atomos-workload-secrets";

/// The pod's volume of it.
pub const VOLUME: &str = "secrets";

/// Every file's mode: its owner's and its group's read bits, nobody
/// else's, nothing writable (`platform-services.md` §6.3).
pub const MODE: u32 = 0o440;

/// The group every file of a workload's Secret is of, which every process
/// of its pods holds as a supplementary group (Kubernetes' `fsGroup`): one
/// number for every workload, within the 65,536 ids a pod's user namespace
/// maps, apart from the system's ids below 1,000 and the first person's,
/// 1,000 -- the number measurement 0400 measured the projection with.
pub const FS_GROUP: u32 = 2000;

/// The annotation of a pod template that carries the generation of each
/// entry projected into its copies.
pub const GENERATIONS: &str = atomos_namespace::qualified_name!("generations");

/// The generations of each entry of the project's vault, by its name, as
/// the vault's lines say them in the clear: none where the vault is not
/// read or does not hold the entry yet.
pub type Generations = BTreeMap<String, atomos_vault::generation::Generations>;

/// One entry of the project's vault the workloads of a cluster are given,
/// by the generations a member's image is built with: what the record of
/// its build keeps, and what a rotation's next phase waits to find there
/// on every member (decision 0060 as amended 2026-12-30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    /// The entry, by its name.
    pub entry: String,
    /// The generation its workloads present.
    pub active: u64,
    /// Every generation the vault kept beside it, the active one among
    /// them, in order: what a counterpart accepts.
    pub kept: Vec<u64>,
}

impl VaultEntry {
    /// Each entry of `generations`, in the entries' order.
    #[must_use]
    pub fn each(generations: &Generations) -> Vec<Self> {
        generations
            .iter()
            .map(|(entry, generations)| Self {
                entry: entry.clone(),
                active: generations.active().generation.number(),
                kept: generations
                    .accepted()
                    .iter()
                    .map(|generation| generation.number())
                    .collect(),
            })
            .collect()
    }

    /// What an image built with it was built with, as atomos's one model
    /// of generations says it: none where a number is no generation's --
    /// a record that says 0.
    #[must_use]
    pub fn built(&self) -> Option<atomos_vault::generation::Built> {
        use atomos_vault::generation::Generation;
        Some(atomos_vault::generation::Built {
            active: Generation::of(self.active)?,
            kept: self
                .kept
                .iter()
                .map(|number| Generation::of(*number))
                .collect::<Option<_>>()?,
        })
    }
}

/// One file of a workload's Secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Its key in the Secret, and its name in the directory: the variable's,
    /// or the entry's.
    pub key: String,
    /// The vault's entry it holds.
    pub entry: String,
}

/// A workload's secrets as its copies are given them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Projection {
    /// The Secret's files, by key.
    pub files: Vec<File>,
    /// Its variables, by name.
    pub variables: Vec<Variable>,
}

impl Projection {
    /// What `workload`'s lines project: nothing where it names no secret.
    #[must_use]
    pub fn of(workload: &Workload) -> Self {
        let sourced: Vec<(&String, Source)> = workload
            .environment
            .iter()
            .filter_map(|variable| Some((&variable.name.value, variable.source()?)))
            .collect();
        let mut files: Vec<File> = sourced
            .iter()
            .map(|(name, source)| File {
                key: (*name).clone(),
                entry: source.entry().value.entry().to_owned(),
            })
            .chain(workload.secret_files.iter().map(|file| File {
                key: file.value.entry().to_owned(),
                entry: file.value.entry().to_owned(),
            }))
            .collect();
        files.sort_by(|one, other| one.key.cmp(&other.key));
        let mut variables: Vec<Variable> = sourced
            .iter()
            .map(|(name, source)| {
                let name = *name;
                match source {
                    Source::SecretFile(_) => Variable {
                        name: name.clone(),
                        value: Some(environment::file_of(name)),
                        value_from: None,
                    },
                    Source::Secret(_) => Variable {
                        name: name.clone(),
                        value: None,
                        value_from: Some(ValueFrom {
                            secret_key_ref: SecretKey {
                                name: SECRET,
                                key: name.clone(),
                            },
                        }),
                    },
                }
            })
            .collect();
        variables.sort_by(|one, other| one.name.cmp(&other.name));
        Self { files, variables }
    }

    /// Whether it projects nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The entries it projects, each once, in order.
    #[must_use]
    pub fn entries(&self) -> Vec<&str> {
        let mut entries: Vec<&str> = self.files.iter().map(|file| file.entry.as_str()).collect();
        entries.sort_unstable();
        entries.dedup();
        entries
    }

    /// The value of [`GENERATIONS`] for it: each entry it projects and its
    /// active generation, `<entry>=<generation>` joined by commas in the
    /// entries' order -- an entry whose generation `generations` does not
    /// know is left out, as nothing of it is written yet. None where it
    /// projects nothing.
    #[must_use]
    pub fn generations(&self, generations: &Generations) -> Option<String> {
        (!self.is_empty()).then(|| {
            self.entries()
                .into_iter()
                .filter_map(|entry| {
                    generations
                        .get(entry)
                        .map(|kept| format!("{entry}={}", kept.active().generation))
                })
                .collect::<Vec<_>>()
                .join(",")
        })
    }

    /// The pod's volume of its Secret, where it projects anything.
    #[must_use]
    pub fn volume(&self) -> Option<Volume> {
        (!self.is_empty()).then_some(Volume {
            name: VOLUME,
            secret: SecretVolume {
                secret_name: SECRET,
                default_mode: MODE,
            },
        })
    }

    /// The container's mount of it, where it projects anything: the whole
    /// directory, read-only.
    #[must_use]
    pub fn mount(&self) -> Option<VolumeMount> {
        (!self.is_empty()).then_some(VolumeMount {
            name: VOLUME,
            mount_path: environment::DIRECTORY,
            read_only: true,
        })
    }
}

/// A variable of a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Variable {
    /// Its name.
    pub name: String,
    /// Its value, where it is written: a file's path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Where its value is read from, where it is not written: a key of the
    /// workload's Secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_from: Option<ValueFrom>,
}

/// Where a variable's value is read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueFrom {
    /// A key of a Secret of the pod's namespace.
    pub secret_key_ref: SecretKey,
}

/// A key of a Secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretKey {
    /// The Secret: [`SECRET`].
    pub name: &'static str,
    /// The key: the variable's name.
    pub key: String,
}

/// A pod's volume of a Secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Volume {
    /// Its name in the pod: [`VOLUME`].
    pub name: &'static str,
    /// The Secret it is.
    pub secret: SecretVolume,
}

/// A Secret as a volume: every key a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretVolume {
    /// [`SECRET`].
    pub secret_name: &'static str,
    /// Every file's mode, [`MODE`]: JSON writes it in decimal.
    pub default_mode: u32,
}

/// A container's mount of a volume: the whole volume at a directory --
/// there is no field to mount one file of it by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeMount {
    /// The volume: [`VOLUME`].
    pub name: &'static str,
    /// Where: [`environment::DIRECTORY`].
    pub mount_path: &'static str,
    /// `true`.
    pub read_only: bool,
}

/// One entry of the project's vault a workload's lines name, with the line
/// and the field that name it: what the machines that hold the workload's
/// Secret carry in their vaults, and what the build makes where the
/// workload's `generated` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Named {
    /// The entry.
    pub entry: String,
    /// The field that names it, by its type: its path the project's file
    /// writes.
    pub field: crate::schema::secret_floor::SecretField,
    /// Where.
    pub at: crate::error::Location,
    /// Whether the build makes it: the workload's `generated` names it.
    pub generated: bool,
}

/// Every entry `workload`'s lines name, each where it is named.
#[must_use]
pub fn named(workload: &Workload) -> Vec<Named> {
    use crate::schema::secret_floor::SecretField;
    let generated = |entry: &str| {
        workload
            .generated
            .iter()
            .any(|made| made.value.entry() == entry)
    };
    workload
        .environment
        .iter()
        .filter_map(EnvironmentVariable::source)
        .map(|source| match source {
            Source::SecretFile(entry) => (SecretField::WorkloadsEnvironmentSecretFile, entry),
            Source::Secret(entry) => (SecretField::WorkloadsEnvironmentSecret, entry),
        })
        .chain(
            workload
                .secret_files
                .iter()
                .map(|file| (SecretField::WorkloadsSecretFiles, file.clone())),
        )
        .map(|(field, reference)| Named {
            entry: reference.value.entry().to_owned(),
            field,
            at: crate::schema::at(&reference),
            generated: generated(reference.value.entry()),
        })
        .collect()
}
