// SPDX-License-Identifier: Apache-2.0

//! A build from an earlier build's record (Q-328, M2.7).
//!
//! Reproducibility is that the same inputs give the same result: never
//! today's build against tomorrow's, as an update of Debian is a new input.
//! The record a build writes beside its image ([`crate::manifest`]) is its
//! lock list, and a build given it takes exactly those inputs and no others:
//!
//! - **the atomos** that built it, by its version and its commit -- a record
//!   whose atomos did not know its commit is refused, as is a build by an
//!   atomos that does not know its own, and one of a tree that was not its
//!   commit is taken with a warning ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)):
//!   the commit names the source state; and by the compiler it was built
//!   with, its release and its commit, where it was stated -- another, or
//!   one stated on one side alone, is refused;
//! - **the configuration** as it was read -- every variable of every
//!   file of the project as the record names it, with the file that
//!   declares it: a command's value taken from the record without running
//!   the command, a file read again and held to the SHA-256 the record
//!   names it by ([`crate::variables::resolve`]) -- and every step of the plan by its
//!   key, which covers the configuration, each file it names, the modules
//!   and the key material: the project's own source, held by the keys and
//!   by no second mechanism;
//! - **the archive's state**, taken as a lock list's is
//!   ([`crate::lock::in_state`]): from the archive as it is now where that
//!   is still the state the record names, and otherwise its release files
//!   from snapshot.debian.org at the import each is in, held to that state
//!   ([`crate::upstream::recall`]) -- never the archive's state of another
//!   moment;
//! - **every package**, from the cache where it is kept, else from the
//!   archive while it has it, else from that import, each one the record
//!   names and held to its SHA-256: every
//!   package the record names is held to the SHA-256 the recorded state's
//!   index names for it before any step runs ([`indexed`]), the indexes of
//!   the recorded state are what the extractor chooses from, and the image
//!   is held to the record's list of them after the steps have run.
//!
//! Wherever an input cannot be had as recorded, the build is refused, naming
//! the input ([`Refusal`]): it is a build of other inputs, which is a new
//! build, not this one again.
//!
//! What every other reader takes of a record -- its version, its
//! declaration, its packages and what it keeps of them, what its image needs
//! of a machine and what its configuration acknowledges of that -- is its
//! [`Head`], read in the same one form of a record as a build from it reads
//! it, never by a reading of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_config::requirements::Acknowledged;
use atomos_config::warnings::{self, Warning};
use atomos_config::workload::projection::VaultEntry;
use atomos_hardware::requirements::Requirements;
use atomos_journal::entry::FieldName;
use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::vector::{Unreadable, Vector};
use atomos_modulekit::packages::Built;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_oci::fetch::Wanted;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::manifest::{Archive, Builder, Epoch, Package, Toolchain, Tooling, Unread, Variable};
use crate::mirror::{Mirrors, PassedOver};
use crate::miss::{Miss, Outcome};
use crate::plan::Plan;
use crate::snapshot::{Patience, Snapshot};
use crate::store::Cache;
use crate::upstream::{self, Fetch, Heard, ReleaseFile, Unfetched};

/// The debug line of a file of the archive asked of snapshot.debian.org,
/// which the build machine's mirrors did not give: its path ([`PATH`]) and
/// why ([`WHY`]), every cause under it.
pub const SNAPSHOT_ASKED: &str = "a file asked of snapshot.debian.org";

/// A file's path below the archive's root.
pub const PATH: FieldName = FieldName::new("ATOMOS_ARCHIVE_PATH");

/// Why what a line tells of went as it did.
pub const WHY: FieldName = FieldName::new("ATOMOS_WHY");
/// Why a build cannot take its inputs as the record says, naming the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not as recorded: {0}")]
pub struct Refusal(pub String);

/// What a build from a record reads of it: its inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The atomos that built it, by its version.
    pub atomos: String,
    /// The commit that atomos was built from, as it says it to `--version`;
    /// none where it did not know it (decision 0068).
    pub commit: Option<String>,
    /// The compiler that atomos was built with, where it was stated.
    pub toolchain: Option<Toolchain>,
    /// The configuration's `name`.
    pub configuration: String,
    /// The build's moment, RFC 3339 in UTC, as the record says it: what a
    /// raise says of the record it takes a command's value from.
    pub built: String,
    /// The archive its packages came from, when a step installed any.
    pub archive: Option<Archive>,
    /// Every variable the build filled, of every file of the project.
    pub variables: Vec<Variable>,
    /// Every step of the plan, in order.
    pub steps: Vec<Step>,
    /// The epochs its steps were kept under, each with its parts.
    pub epochs: Vec<Epoch>,
    /// Every package installed in the image.
    pub packages: Vec<Package>,
    /// Every container image of atomos's own the build packed, in the
    /// layout's order: its name, and its manifest's digest -- the lock
    /// list's container digests (Q-328) a build from the record is held to
    /// ([`containers_held`]).
    pub containers: Vec<(String, String)>,
    /// What each step that ran cost, by its module and its summary: its
    /// time on the clock, from `durations` under its key, and the most
    /// memory its programs held, where that was measured -- what a run that
    /// builds several machines at once expects of the same step next time
    /// ([`crate::actions`]).
    pub expected: crate::actions::Expectations,
}

/// A record as the build writes it ([`crate::manifest::Manifest`]): every
/// field it has named, and a field it has not refused -- no record of
/// another form is read (decision 0082). The one form both readers of a
/// record read it in, [`Recorded`] and [`Head`]: what neither takes is only
/// held to be there.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole {
    atomos: String,
    // Each key there, `null` where it names nothing: a record without one
    // is of another form, not one that names nothing (decision 0082).
    #[serde(deserialize_with = "Option::deserialize")]
    commit: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    toolchain: Option<Toolchain>,
    configuration: String,
    #[serde(deserialize_with = "Option::deserialize")]
    archive: Option<Archive>,
    variables: Vec<Variable>,
    steps: Vec<Stepped>,
    #[serde(default)]
    tree_bytes: Option<u64>,
    // None where the build packed none: the record writes none then.
    #[serde(default)]
    containers: Option<Contained>,
    epochs: Vec<Epoch>,
    packages: Vec<Package>,
    durations: Vec<Took>,
    built: String,
    version: String,
    declaration: String,
    tooling: Tooling,
    requirements: Requirements,
    hardware_warnings: Acknowledged,
    #[serde(rename = "image")]
    _image: IgnoredAny,
    #[serde(rename = "outputs")]
    _outputs: IgnoredAny,
    #[serde(rename = "release")]
    _release: IgnoredAny,
    #[serde(rename = "laid")]
    _laid: IgnoredAny,
    #[serde(rename = "accounts")]
    _accounts: IgnoredAny,
    #[serde(rename = "copied")]
    _copied: IgnoredAny,
    // Written only where the build laid a download (`skip_serializing_if`).
    #[serde(default, rename = "downloaded")]
    _downloaded: Option<IgnoredAny>,
    #[serde(rename = "documents")]
    _documents: IgnoredAny,
    #[serde(rename = "warnings")]
    _warnings: IgnoredAny,
    #[serde(rename = "services")]
    _services: IgnoredAny,
    hardware_configuration: atomos_hardware::fitness::Configuration,
    vault_entries: Vec<VaultEntry>,
    #[serde(rename = "conflicts")]
    _conflicts: IgnoredAny,
}

/// The container images a record names, as far as a build from it is held
/// to them.
#[derive(Deserialize)]
struct Contained {
    images: Vec<Image>,
}

/// One container image a record names, by its name and its manifest's
/// digest.
#[derive(Deserialize)]
struct Image {
    name: String,
    manifest: String,
}

/// A step as the record writes it ([`crate::manifest::Step`]): the step,
/// whether its result came from the cache and where it ran why, what its
/// programs held of the memory there, and the recipes it asked for -- read
/// only where whether it ran and why agree ([`Stepped`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    module: String,
    summary: String,
    key: String,
    from_cache: bool,
    #[serde(default)]
    ran_because: Option<Miss>,
    #[serde(default)]
    cost: Option<Spent>,
    #[serde(default)]
    recipes: Vec<crate::facility::Asked>,
}

/// A step of the record, read: one from the cache, which says neither why
/// it ran nor what it asked for, or one that ran, which says why -- a record
/// that says another is of no build's writing.
#[derive(Deserialize)]
#[serde(try_from = "Row")]
struct Stepped {
    step: Step,
    cost: Option<Spent>,
}

/// Why a step of a record is of no build's writing: whether it ran and why
/// disagree ([`Stepped`]).
#[derive(Debug, thiserror::Error)]
enum Disagreeing {
    /// From the cache, it says why it ran or what it asked for.
    #[error("the step {0:?} came from the cache, and says why it ran or what it asked for")]
    Cached(String),
    /// It ran, and says not why.
    #[error("the step {0:?} ran, and says not why")]
    Unexplained(String),
}

impl TryFrom<Row> for Stepped {
    type Error = Disagreeing;

    fn try_from(row: Row) -> Result<Self, Disagreeing> {
        let outcome = match (row.from_cache, row.ran_because) {
            (true, None) if row.recipes.is_empty() => Outcome::FromTheCache,
            (false, Some(miss)) => Outcome::Ran(miss),
            (true, _) => return Err(Disagreeing::Cached(row.summary)),
            (false, None) => return Err(Disagreeing::Unexplained(row.summary)),
        };
        Ok(Self {
            step: Step {
                module: row.module,
                summary: row.summary,
                key: row.key,
                outcome,
                recipes: row.recipes,
            },
            cost: row.cost,
        })
    }
}

/// Of a step's cost, what a run expects of it besides its time.
#[derive(Deserialize)]
struct Spent {
    #[serde(default)]
    memory_peak_bytes: Option<u64>,
}

/// Of a step's line in `durations`, what joins it with its step and how
/// long it took.
#[derive(Deserialize)]
struct Took {
    #[serde(default)]
    key: Option<String>,
    phase: String,
    microseconds: u64,
}

impl From<Whole> for Recorded {
    fn from(whole: Whole) -> Self {
        let took: BTreeMap<&str, u64> = (whole.durations.iter())
            .filter_map(|took| Some((took.key.as_deref()?, took.microseconds)))
            .collect();
        let expected = (whole.steps.iter())
            .filter(|stepped| !stepped.step.outcome.from_the_cache())
            .filter_map(|stepped| {
                let Step {
                    module,
                    summary,
                    key,
                    ..
                } = &stepped.step;
                let memory_bytes = (stepped.cost.as_ref())
                    .and_then(|cost| cost.memory_peak_bytes)
                    .unwrap_or(0);
                let microseconds = *took.get(key.as_str())?;
                Some((
                    (module.clone(), summary.clone()),
                    crate::actions::Expected {
                        microseconds,
                        memory_bytes,
                    },
                ))
            })
            .collect::<crate::actions::Expectations>()
            // What the build did after its steps, by its phases: the image's
            // actions; and what its tree held.
            .with_phases(
                (whole.durations.iter())
                    .filter(|took| took.key.is_none())
                    .map(|took| (took.phase.clone(), took.microseconds)),
            )
            .with_tree(whole.tree_bytes);
        Self {
            atomos: whole.atomos,
            commit: whole.commit,
            toolchain: whole.toolchain,
            configuration: whole.configuration,
            built: whole.built,
            archive: whole.archive,
            variables: whole.variables,
            steps: whole
                .steps
                .into_iter()
                .map(|stepped| stepped.step)
                .collect(),
            epochs: whole.epochs,
            packages: whole.packages,
            containers: (whole.containers.into_iter())
                .flat_map(|contained| contained.images)
                .map(|image| (image.name, image.manifest))
                .collect(),
            expected,
        }
    }
}

/// What a raise of the lock list takes of a build's record
/// (D-20261230-0800): its moment and its variables, whichever atomos wrote
/// it -- a raise builds nothing from the record, and takes a command's value
/// from it alone, so that what else the record holds, and of which atomos,
/// is no reason to refuse it ([`Recorded::read`] holds a build from it to
/// all of that).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Valued {
    /// The build's moment, RFC 3339 in UTC, as the record says it.
    pub built: String,
    /// Every variable the build filled, of every file of the project.
    pub variables: Vec<Variable>,
}

impl Valued {
    /// The moment and the variables of the record `text`.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: it is no record of a build, or names its moment or its
    /// variables in a form this atomos does not read.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        atomos_json::from_str(text).map_err(|error| {
            Refusal(format!(
                "it is not the record of a build: {}",
                atomos_error::said(&error)
            ))
        })
    }
}


/// What is read of a build's record beside the inputs a build from it
/// takes, its head: the version its image is named by, the configuration
/// it is the image of and what that says the hardware's rules apply by,
/// what the image declares, the packages it installed and keeps, what it needs of a
/// machine's hardware and what its configuration acknowledges of that --
/// what `atomos publish`, `atomos install`, `atomos test` and `atomos
/// doctor` read of a record. Read as [`Recorded`] is, in the record's one
/// form: a text that is no whole record is refused (decision 0082).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The version, as the record writes it ([`crate::manifest::Manifest::version`]).
    version: String,
    /// The configuration the image is of, its `IMAGE_ID`, empty where it
    /// names none ([`crate::manifest::Manifest::configuration`]).
    configuration: String,
    /// What the configuration says the hardware's rules apply by
    /// ([`crate::manifest::Manifest::hardware_configuration`]).
    hardware_configuration: atomos_hardware::fitness::Configuration,
    /// What the image declares, empty where it declares nothing
    /// ([`crate::manifest::Manifest::declaration`]).
    declaration: String,
    /// Every package installed in the image.
    packages: Vec<Package>,
    /// The packages the removal of the package tooling took out, by name
    /// ([`Tooling::removed`]), which `packages` still names.
    removed: Vec<String>,
    /// What the image needs of a machine's hardware.
    requirements: Requirements,
    /// Each shortfall below the recommended level the configuration
    /// acknowledges, with its reason.
    acknowledged: Acknowledged,
    /// The generations of each entry of the project's vault the image was
    /// built with ([`crate::manifest::Manifest::vault_entries`]).
    vault_entries: Vec<VaultEntry>,
}

impl From<Whole> for Head {
    fn from(whole: Whole) -> Self {
        Self {
            version: whole.version,
            configuration: whole.configuration,
            hardware_configuration: whole.hardware_configuration,
            declaration: whole.declaration,
            packages: whole.packages,
            removed: whole.tooling.removed,
            requirements: whole.requirements,
            acknowledged: whole.hardware_warnings,
            vault_entries: whole.vault_entries,
        }
    }
}

impl Head {
    /// The record a build wrote, `text`, read for its head -- whichever
    /// atomos wrote it, as [`Recorded::earlier`] reads it.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a text that is no record of a build in the form the
    /// build writes it.
    pub fn read(text: &str) -> Result<Self, Unread> {
        atomos_json::from_str::<Whole>(text)
            .map(Self::from)
            .map_err(|error| Unread {
                why: atomos_error::said(&error),
            })
    }

    /// The version the record names (Q-325), as the names of a slot and of
    /// a UKI carry it: what `atomos install` and `atomos test` name the
    /// system they write into slot A with. None where it is no version a
    /// slot's name can carry.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        atomos_image::disk::version_of(&atomos_image::disk::version_name(&self.version))
            .is_some()
            .then_some(self.version.as_str())
    }

    /// The configuration the record names its image by, the `IMAGE_ID` the
    /// image says of itself ([`crate::manifest::Manifest::configuration`]):
    /// none where it names none.
    #[must_use]
    pub fn configuration(&self) -> Option<&str> {
        (!self.configuration.is_empty()).then_some(self.configuration.as_str())
    }

    /// What the configuration says that the hardware's rules apply by
    /// ([`crate::manifest::Manifest::hardware_configuration`]): what `atomos
    /// doctor` judges a machine by, as the installer does, never a role.
    #[must_use]
    pub fn hardware_configuration(&self) -> atomos_hardware::fitness::Configuration {
        self.hardware_configuration
    }

    /// What the image declares of whom its machine trusts and how it
    /// brakes, as its build recorded it
    /// ([`crate::manifest::Manifest::declaration`]): none for a machine
    /// that takes no updates, which declares nothing.
    #[must_use]
    pub fn declaration(&self) -> Option<&str> {
        (!self.declaration.is_empty()).then_some(self.declaration.as_str())
    }

    /// The generations of each entry of the project's vault the image was
    /// built with ([`crate::manifest::Manifest::vault_entries`]): what a
    /// rotation's next phase waits to find (decision 0060 as amended
    /// 2026-12-30). Empty for a machine of no cluster.
    #[must_use]
    pub fn vault_entries(&self) -> &[VaultEntry] {
        &self.vault_entries
    }

    /// The generation vector of the build: the generation of each of
    /// `components` that its packages carry, each read by the component's
    /// carrier ([`Vector::carried`], roadmap M16.2) -- what `atomos publish`
    /// chains a machine's versions by (decision 0098) and the migrations'
    /// planner plans from.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], where a carrier is installed at a version no
    /// generation can be read from.
    pub fn generations<'a>(
        &self,
        components: impl IntoIterator<Item = &'a Component>,
    ) -> Result<Vector, Unreadable> {
        let packages: std::collections::BTreeMap<&str, &str> = self
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        Vector::carried(components, |name| packages.get(name).copied())
    }

    /// The packages the image keeps, by name: every one installed but those
    /// the removal of its package tooling took out.
    #[must_use]
    pub fn kept(&self) -> std::collections::BTreeSet<String> {
        self.packages
            .iter()
            .filter(|package| !self.removed.contains(&package.name))
            .map(|package| package.name.clone())
            .collect()
    }

    /// What the image needs of a machine's hardware, at its minimum and its
    /// recommended level ([`crate::manifest::Manifest::requirements`]).
    #[must_use]
    pub fn requirements(&self) -> &Requirements {
        &self.requirements
    }

    /// Each shortfall below the recommended level the configuration
    /// acknowledges, with its reason
    /// ([`crate::manifest::Manifest::hardware_warnings`]): what `atomos
    /// doctor` and the installer hold a machine to.
    #[must_use]
    pub fn acknowledged(&self) -> &Acknowledged {
        &self.acknowledged
    }
}

/// One step of the plan, as the record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The module that did it.
    pub module: String,
    /// What it did, in the module's words.
    pub summary: String,
    /// Its key, whole.
    pub key: String,
    /// Its result from the cache, or why the build said it ran
    /// ([`crate::manifest::Step::outcome`]).
    pub outcome: Outcome,
    /// Every recipe it asked for where it ran, each served or built and
    /// why ([`crate::manifest::Step::recipes`]).
    pub recipes: Vec<crate::facility::Asked>,
}

/// The archive's state a record names, and the release files it is the
/// digest of.
type Locked<'r> = ([u8; 32], &'r [ReleaseFile]);

/// The atomos this is, which a record has to have been built by.
pub(crate) const ATOMOS: &str = env!("CARGO_PKG_VERSION");

impl Recorded {
    /// The record a build wrote, read: its inputs, if this atomos -- as it
    /// says itself, `builder` -- can build from them.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: it is no record of a build, another atomos built it --
    /// another version, another commit of this one, or another compiler --
    /// the commit of the atomos that
    /// built it or of this one is not known, or the archive's state it names
    /// is no state, or not the one its release files make.
    pub fn read(text: &str, builder: &Builder) -> Result<Self, Refusal> {
        let unread = |error: atomos_json::Error| {
            Refusal(format!(
                "it is not the record of a build: {}",
                atomos_error::said(&error)
            ))
        };
        let recorded = Self::from(atomos_json::from_str::<Whole>(text).map_err(unread)?);
        if recorded.atomos != ATOMOS {
            return Err(Refusal(format!(
                "the record was built by atomos {}, and this is atomos {ATOMOS}: the atomos that \
                 builds is an input too",
                recorded.atomos
            )));
        }
        identified(recorded.commit.as_deref(), builder.commit.as_deref())?;
        compiled(recorded.toolchain.as_ref(), builder.toolchain.as_ref())?;
        recorded.state()?;
        Ok(recorded)
    }

    /// The record of the build before, read for what it says of the build
    /// -- whichever atomos wrote it, unlike [`Self::read`]: none where it is
    /// no record that this atomos can read at all.
    #[must_use]
    pub fn earlier(text: &str) -> Option<Self> {
        atomos_json::from_str::<Whole>(text).ok().map(Self::from)
    }

    /// The archive's state the record names, with the release files it is
    /// the digest of; none for a build that installed nothing.
    fn state(&self) -> Result<Option<Locked<'_>>, Refusal> {
        let Some(archive) = &self.archive else {
            return Ok(None);
        };
        let Some(written) = &archive.state else {
            return Err(Refusal(format!(
                "the record's build never knew the state of the archive it installed from ({}, \
                 not answered): there is no state to build from",
                archive.source
            )));
        };
        let state = unhex(written).ok_or_else(|| {
            Refusal(format!(
                "the record's state of the archive, `{written}`, is no SHA-256"
            ))
        })?;
        if archive.releases.is_empty() {
            return Err(Refusal(
                "the record names the state of the archive and none of the release files it is \
                 the digest of"
                    .to_owned(),
            ));
        }
        if upstream::state_of(&archive.releases) != state {
            return Err(Refusal(
                "the record's release files do not make the state of the archive it names: it \
                 was changed after it was written"
                    .to_owned(),
            ));
        }
        Ok(Some((state, &archive.releases)))
    }

    /// Whether this build is the one the record is of: the same
    /// configuration, read with the same variables into the same plan,
    /// step by step and key by key.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first input that differs.
    pub fn matches(
        &self,
        configuration: &str,
        variables: &[Variable],
        plan: &Plan,
    ) -> Result<(), Refusal> {
        if self.configuration != configuration {
            return Err(Refusal(format!(
                "the record is of the configuration `{}`, and this one is `{configuration}`",
                self.configuration
            )));
        }
        let named = |variable: &Variable| (variable.file.clone(), variable.name.clone());
        for then in &self.variables {
            let Some(now) = variables.iter().find(|now| named(now) == named(then)) else {
                return Err(Refusal(format!(
                    "the record's variable `{}` of {} is not declared now",
                    then.name, then.file
                )));
            };
            if now != then {
                return Err(Refusal(format!(
                    "the variable `{}` of {} {}",
                    then.name,
                    then.file,
                    differing(now, then)
                )));
            }
        }
        if let Some(now) = variables
            .iter()
            .find(|now| !self.variables.iter().any(|then| named(then) == named(now)))
        {
            return Err(Refusal(format!(
                "the variable `{}` of {} is declared now, and the record has none of that name \
                 there",
                now.name, now.file
            )));
        }
        if plan.steps.len() != self.steps.len() {
            return Err(Refusal(format!(
                "the plan has {} steps, and the record's {}: the configuration, the files it \
                 names or the modules are not those it was built from",
                plan.steps.len(),
                self.steps.len()
            )));
        }
        for (position, (now, then)) in plan.steps.iter().zip(&self.steps).enumerate() {
            let key = now.key.to_string();
            if now.module.word() != then.module || key != then.key {
                return Err(Refusal(format!(
                    "step {}, `{}` of {}, is keyed {key} now, and the record's, `{}` of {}, {}: \
                     the configuration, a file it names, a module or the key material is not \
                     what it was built from",
                    position + 1,
                    now.step.summary,
                    now.module,
                    then.summary,
                    then.module,
                    then.key
                )));
            }
        }
        Ok(())
    }

    /// Whether the record names the package whose file is at `path`.
    fn names(&self, path: &str) -> bool {
        self.packages
            .iter()
            .any(|package| package.path.as_deref() == Some(path))
    }

    /// Every source the image's packages were built from, by its name, in
    /// name order, each once: a package's source as the record names it --
    /// its `Source` field as dpkg keeps it, or the package's own name where
    /// that field names none, which the build writes the same way
    /// ([`crate::manifest::installed`]) -- or, for a package the record
    /// names no source of, which dpkg did not install, the package's own
    /// name. What the recipe list of the base line is held to for each
    /// example image (roadmap M24.8). A source a package was built using
    /// (`Built-Using`, `Static-Built-Using`) is not one: its code is the
    /// building source's, whose recipe takes it.
    #[must_use]
    pub fn sources(&self) -> BTreeSet<&str> {
        self.packages.iter().map(source_name).collect()
    }

    /// The source the image's package `package` was built from, by its
    /// name, as [`Recorded::sources`] names it: none where the image holds
    /// no package by that name.
    #[must_use]
    pub fn source_of(&self, package: &str) -> Option<&str> {
        self.packages
            .iter()
            .find(|held| held.name == package)
            .map(source_name)
    }

    /// Whether the image holds the packages the record names -- every one
    /// by name, version, architecture and SHA-256, and no other.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first package that differs.
    pub fn holds(&self, packages: &[Package]) -> Result<(), Refusal> {
        if let Some(more) = packages
            .iter()
            .find(|package| !self.packages.contains(package))
        {
            return Err(Refusal(format!(
                "the image has {}, which the record's does not",
                said(more)
            )));
        }
        self.packages
            .iter()
            .find(|package| !packages.contains(package))
            .map_or(Ok(()), |less| {
                Err(Refusal(format!(
                    "the record's image has {}, which this one does not",
                    said(less)
                )))
            })
    }
}

/// Whether this atomos, of the commit `this`, is the one that built a record
/// of the commit `recorded` -- each as it says it to `--version`, where it
/// knows it (decision 0068). Only a known commit can be had again: a record
/// that names none is refused, and so is a build by an atomos that knows
/// none. The same commit with `-dirty` after it is the same mark, and is
/// taken; [`warning`] says what it does not show.
fn identified(recorded: Option<&str>, this: Option<&str>) -> Result<(), Refusal> {
    match (recorded, this) {
        (None, _) => Err(Refusal(format!(
            "the record names no commit of the atomos {ATOMOS} that built it: that atomos did \
             not know it, and an atomos whose commit is unknown is an input no build can be held \
             to"
        ))),
        (Some(recorded), None) => Err(Refusal(format!(
            "the record was built by atomos {ATOMOS} of {recorded}, and this is atomos {ATOMOS} \
             of a commit it does not know: it cannot be held to the record's (decision 0068)"
        ))),
        (Some(recorded), Some(this)) if recorded != this => Err(Refusal(format!(
            "the record was built by atomos {ATOMOS} of {recorded}, and this is atomos {ATOMOS} \
             of {this}: the atomos that builds is an input too"
        ))),
        (Some(_), Some(_)) => Ok(()),
    }
}

/// Whether this atomos was built with the compiler `this` names, as the
/// record's was with `recorded`: the same release and commit, or neither
/// stated on either side -- an atomos whose compiler was not stated is held
/// to its commit, whose `rust-toolchain.toml` names the release.
fn compiled(recorded: Option<&Toolchain>, this: Option<&Toolchain>) -> Result<(), Refusal> {
    if recorded == this {
        return Ok(());
    }
    let said = |toolchain: Option<&Toolchain>| {
        toolchain.map_or_else(|| "a compiler not stated".to_owned(), Toolchain::to_string)
    };
    Err(Refusal(format!(
        "the record was built by atomos {ATOMOS} built with {}, and this is atomos {ATOMOS} \
         built with {}: the atomos that builds is an input too",
        said(recorded),
        said(this)
    )))
}

/// The warning a build from `recorded` raises where the atomos that built it
/// was built from a tree that was not its commit (`-dirty` after it): taken,
/// as the same mark is this atomos's own, and the mark does not show that
/// the changes beneath it are the same.
pub(crate) fn warning(recorded: Option<&Recorded>) -> Option<Warning> {
    let recorded = recorded?;
    let commit = recorded.commit.as_deref()?;
    commit.ends_with("-dirty").then(|| {
        Warning::new(
            &warnings::RECORD_OF_A_DIRTY_BUILD,
            format!(
                "the record was built by atomos {} of {commit}, from a tree that was not that \
                 commit, and this atomos says the same: each may hold changes no commit names, \
                 and not the same ones, so this build is not shown to be the record's again",
                recorded.atomos
            ),
        )
    })
}

/// A package as a refusal names it.
fn said(package: &Package) -> String {
    format!(
        "{} {} ({}), its .deb {}",
        package.name,
        package.version,
        package.architecture,
        package.sha256.as_deref().unwrap_or("named by no index")
    )
}

/// How the variable `now` differs from the record's `then`, of the same
/// file and name: where it is filled from, the SHA-256 of the file it
/// read, or else its value -- named by none of the two, as no value of a
/// variable is said anywhere.
fn differing(now: &Variable, then: &Variable) -> String {
    if now.from != then.from {
        return format!(
            "is filled from {} now, and the record's from {}",
            now.from, then.from
        );
    }
    if now.sha256 != then.sha256 {
        let named = |sha256: &Option<String>| {
            sha256.as_ref().map_or_else(
                || "no file".to_owned(),
                |sha256| format!("a file of SHA-256 {sha256}"),
            )
        };
        return format!(
            "read {} now, and the record's {}",
            named(&now.sha256),
            named(&then.sha256)
        );
    }
    "has another value now than the record's".to_owned()
}

/// A SHA-256 written in hex, as bytes.
pub(crate) fn unhex(text: &str) -> Option<[u8; 32]> {
    atomos_hexadecimal::decode(text).ok()
}

/// Whether the tree a build's steps made holds what its record names, for a
/// build from one ([`Recorded::holds`]): the packages `dpkg` says are
/// installed, as the verified indexes name them or as the steps noted the
/// packages atomos built (`built`) -- asked once the steps have run, before
/// anything is packed.
///
/// # Errors
///
/// A [`Refusal`] naming the first package that differs.
pub fn held(
    recorded: Option<&Recorded>,
    (tree, built): (&Rootfs, &[Built]),
    catalogue: &crate::index::Catalogue,
) -> Result<(), Refusal> {
    recorded.map_or(Ok(()), |recorded| {
        let installed = crate::manifest::installed(tree, catalogue, built)
            .map_err(|error| Refusal(atomos_error::said(&error)))?;
        recorded.holds(&installed)
    })
}

/// Whether the container images a build from a record packed are those it
/// names, each by its name and its manifest's digest, in the layout's
/// order, and no other (Q-328): asked once they are packed, before
/// anything is written.
///
/// # Errors
///
/// A [`Refusal`] naming the first image that differs, or one packed or
/// named alone.
pub fn containers_held(
    recorded: Option<&Recorded>,
    packed: Option<&crate::containers::Packed>,
) -> Result<(), Refusal> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    let made: Vec<(String, String)> = (packed.iter())
        .flat_map(|packed| &packed.archive.images)
        .map(|image| (image.name.clone(), image.manifest.to_string()))
        .collect();
    let mut named = recorded.containers.iter();
    for (name, manifest) in &made {
        match named.next() {
            Some((recorded, digest)) if recorded == name && digest == manifest => {}
            Some((recorded, digest)) if recorded == name => {
                return Err(Refusal(format!(
                    "the container image {name} is {manifest}, and the record names {digest}"
                )));
            }
            _ => {
                return Err(Refusal(format!(
                    "the container image {name} was packed, and the record names it not there"
                )));
            }
        }
    }
    named.next().map_or(Ok(()), |(name, _)| {
        Err(Refusal(format!(
            "the record names the container image {name}, and the build packed none such"
        )))
    })
}

/// Whether every package the record names by an address in the archive is
/// the one the recorded state's indexes name there, by its SHA-256 --
/// asked once the indexes are read and before any step runs, so that a
/// record changed after it was written is refused naming the package before
/// anything is installed, wherever its files are kept. A package atomos
/// built, which no archive has, is held after the steps ([`held`]).
///
/// # Errors
///
/// A [`Refusal`] naming the first package the indexes name otherwise, or
/// not at all -- a package with no SHA-256 among them, which no index names
/// at an address of the archive.
pub fn indexed(
    recorded: Option<&Recorded>,
    catalogue: &crate::index::Catalogue,
) -> Result<(), Refusal> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    for package in &recorded.packages {
        let Some(path) = &package.path else {
            continue;
        };
        let indexed = catalogue.at(path).map(|entry| entry.sha256.as_str());
        if indexed.is_none() || indexed != package.sha256.as_deref() {
            return Err(Refusal(format!(
                "the record names {}, and the recorded state's index names {}: the record was \
                 changed after it was written",
                said(package),
                indexed.map_or_else(
                    || "no package at its address".to_owned(),
                    |sha256| format!("its .deb {sha256}")
                )
            )));
        }
    }
    Ok(())
}

/// Where a build takes what it installs from: the archive as it is now, from
/// the build machine's mirrors, or -- where the state a record or a lock list
/// names is one the archive has moved on from -- the mirrors first and the
/// imports of snapshot.debian.org that state is in after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The archive, as it is now, from the build machine's mirrors.
    Archive(Mirrors),
    /// The archive as it was, for a build of a record or a lock list whose
    /// state the archive has moved on from ([`crate::lock::in_state`]): each
    /// file from the build machine's mirrors first, where they still have
    /// it -- a stable release's mirror keeps a superseded package until its
    /// next point release, and an index by its hash for a while -- and else
    /// from snapshot.debian.org. What any serves is held to the hash it has
    /// to have by whoever asked, as every file is.
    Pinned(Mirrors, Snapshot),
}

impl Origin {
    /// Where the file at `path` below the archives' root is taken from, in
    /// the order it is asked: the build machine's mirrors; or the mirrors
    /// first and snapshot.debian.org's imports after them.
    #[must_use]
    pub fn addresses(&self, path: &str) -> Vec<String> {
        match self {
            Self::Archive(mirrors) => mirrors.places(path),
            Self::Pinned(mirrors, taken) => mirrors
                .places(path)
                .into_iter()
                .chain(taken.addresses(path))
                .collect(),
        }
    }

    /// The file at `path` below the archives' root, from where this build
    /// takes it -- and the places passed over on the way: a place that
    /// serves other bytes than a hash its path names, or than `sha256`
    /// where it is given -- an index's word on a package -- is passed over,
    /// as one that serves none is ([`Mirrors::fetched`]).
    ///
    /// # Errors
    ///
    /// Why it could not be had: for a state the archive has moved on from,
    /// why snapshot.debian.org could not give it, the archive not having it
    /// being why it was asked.
    pub fn fetch(
        &self,
        path: &str,
        fetch: Fetch<'_>,
        sha256: Option<&str>,
    ) -> Result<(Vec<u8>, Vec<PassedOver>), Unfetched> {
        let snapshot = |snapshot: &Snapshot| {
            snapshot
                .fetch(path, fetch)
                .map(|bytes| (bytes, Vec::new()))
                .map_err(|error| Unfetched::from(Box::new(error)))
        };
        let taken = |bytes: &[u8]| {
            sha256.map_or(Ok(()), |named| {
                crate::mirror::named_by(bytes, named).map_err(|other| atomos_error::said(&other))
            })
        };
        let mirrored = |mirrors: &Mirrors| mirrors.fetched(path, fetch, &taken);
        match self {
            Self::Archive(mirrors) => mirrored(mirrors),
            Self::Pinned(mirrors, taken) => mirrored(mirrors).or_else(|missing| {
                atomos_journal::event!(
                    Debug,
                    fields = &[(PATH, path), (WHY, atomos_error::said(&missing).as_str())],
                    SNAPSHOT_ASKED
                );
                snapshot(taken)
            }),
        }
    }
}

/// What a build hears of the archive it installs from: the archive asked as
/// it is now, of the build machine's `mirrors` ([`upstream::ask`]), or --
/// for a build from a record -- the state the record names, taken as a lock
/// list's is ([`crate::lock::in_state`]): from the mirrors where they are
/// still in that state, a mirror behind it passed over and named, and from
/// snapshot.debian.org where the archive has moved on, whose import of the
/// state is waited for as `patience` waits. And where it takes the indexes
/// and packages from.
///
/// That the archive has moved on is not said, as a lock list's build says
/// it ([`crate::lock::behind`]): the record names its state for the build
/// to be had again, not to be raised, and that is no finding about it.
///
/// # Errors
///
/// For a build from a record, a [`Refusal`]: it installs packages and the
/// record names no state, or it names one and this build installs none, or
/// the archive cannot be had in that state.
pub fn heard(
    recorded: Option<&Recorded>,
    (registry, cache): (&Registry, &Cache),
    (installs, mirrors): (bool, &Mirrors),
    fetch: Fetch<'_>,
    now: SystemTime,
    patience: &Patience,
) -> Result<(Heard, Origin), Refusal> {
    let asked = |installs| upstream::ask((registry, cache), installs, (mirrors, &[]), fetch, now);
    let archive = || Origin::Archive(mirrors.clone());
    let Some(recorded) = recorded else {
        return Ok((asked(installs), archive()));
    };
    match (recorded.state()?, installs) {
        (None, false) => Ok((asked(false), archive())),
        (None, true) => Err(Refusal(
            "this build installs packages, and the record names no state of the archive: its \
             build installed none"
                .to_owned(),
        )),
        (Some(_), false) => Err(Refusal(
            "the record names a state of the archive, and this build installs no packages"
                .to_owned(),
        )),
        (Some((state, releases)), true) => {
            let (heard, origin, _) = crate::lock::in_state(
                (&state, releases, "the record names"),
                (registry, cache),
                mirrors,
                fetch,
                now,
                patience,
            )
            .map_err(|error| Refusal(atomos_error::said(&error)))?;
            Ok((heard, origin))
        }
    }
}

/// What a build gives its steps' programs for each package they want:
/// fetched by the invocation's fetcher from where the build takes them
/// ([`Origin::addresses`]) -- and, for a build from a record, only a package
/// the record names. Each is held to the hash the verified index names on
/// its way into the pool, as every package is.
pub struct Taken<'a> {
    /// The record a build from one takes its inputs from.
    pub recorded: Option<&'a Recorded>,
    /// Where the build takes what it installs from.
    pub origin: &'a Origin,
    /// What fetches them.
    pub fetcher: &'a dyn crate::pool::Fetcher,
}

impl std::fmt::Debug for Taken<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Taken")
            .field("origin", self.origin)
            .finish_non_exhaustive()
    }
}

impl<'a> Taken<'a> {
    /// What `fetcher` fetches from `origin`, of `recorded` where the build
    /// is from a record.
    #[must_use]
    pub fn new(
        recorded: Option<&'a Recorded>,
        origin: &'a Origin,
        fetcher: &'a dyn crate::pool::Fetcher,
    ) -> Self {
        Self {
            recorded,
            origin,
            fetcher,
        }
    }

    /// `wanted` -- its one source the path of its file below the archives'
    /// root -- fetched from the places the build takes that file from: the
    /// build machine's mirrors, and snapshot.debian.org's imports after them.
    fn placed(&self, wanted: &Wanted) -> Result<Wanted, Unfetched> {
        let path = wanted.sources.first().map_or("", String::as_str);
        if self.recorded.is_some_and(|recorded| !recorded.names(path)) {
            return Err(Unfetched::Unrecorded {
                path: path.to_owned(),
            });
        }
        Ok(Wanted {
            sources: self.origin.addresses(path),
            ..wanted.clone()
        })
    }
}

impl crate::pool::Fetcher for Taken<'_> {
    fn ahead(&self, wanted: Vec<Wanted>) {
        self.fetcher.ahead(
            wanted
                .iter()
                .filter_map(|one| self.placed(one).ok())
                .collect(),
        );
    }

    fn have(&self, wanted: &Wanted) -> Result<std::fs::File, Unfetched> {
        self.fetcher.have(&self.placed(wanted)?)
    }
}

impl crate::build::Prepared {
    /// The same build, from `recorded`: its configuration, its variables and
    /// its plan held to the record's before anything is fetched, and the
    /// record's inputs taken from then on.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first input that differs ([`Recorded::matches`]).
    pub fn from_record(
        self,
        recorded: Recorded,
        configuration: &str,
        variables: &[Variable],
    ) -> Result<Self, Refusal> {
        recorded.matches(configuration, variables, self.plan())?;
        Ok(Self {
            recorded: Some(recorded),
            ..self
        })
    }
}

/// The source `package` was built from, by its name: its `Source` as the
/// record names it, or the package's own name where it names none.
fn source_name(package: &Package) -> &str {
    package
        .source
        .as_ref()
        .map_or(package.name.as_str(), |source| source.name.as_str())
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::step::Step as Planned;
    use atomos_oci::fetch::Wanted;

    use super::{
        ATOMOS, Head, Origin, Recorded, Refusal, Step, Taken, Valued, containers_held, unhex,
        warning,
    };
    use crate::keys::Key;
    use crate::manifest::{Archive, Builder, Package, Toolchain, Tooling, Variable};
    use crate::mirror::Mirrors;
    use crate::miss::{Miss, Outcome};
    use crate::plan::{self, Plan};
    use crate::upstream::{Named, ReleaseFile, Unfetched, state_of};

    fn release() -> ReleaseFile {
        ReleaseFile {
            path: "debian/dists/trixie/InRelease".to_owned(),
            date: 1_795_252_544,
            indexes: vec![Named {
                path: "main/binary-amd64/Packages".to_owned(),
                sha256: Some("ab".repeat(32)),
                size: Some(56),
            }],
            snapshot: None,
        }
    }

    fn package(name: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some(sha256.repeat(64)),
            path: Some(format!("debian/pool/main/{name}.deb")),
            built_from: None,
            // As dpkg's status names it where it names no source: the
            // package's own, which the image's reading gives it too.
            source: Some(crate::manifest::Source {
                name: name.to_owned(),
                version: "1.0-1".to_owned(),
            }),
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// The commit the atomos reading the records is of.
    const BUILDER: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The compiler the atomos reading the records was built with.
    fn toolchain() -> Toolchain {
        Toolchain {
            release: "1.101.0".to_owned(),
            commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
        }
    }

    /// An atomos of the commit `commit`, built with [`toolchain`].
    fn builder(commit: Option<&str>) -> Builder {
        Builder {
            commit: commit.map(str::to_owned),
            toolchain: Some(toolchain()),
        }
    }

    /// The record `text`, read by an atomos of [`BUILDER`].
    fn read(text: &str) -> Result<Recorded, Refusal> {
        Recorded::read(text, &builder(Some(BUILDER)))
    }

    /// The record of a build of `gw`: two variables, one step and one
    /// package.
    fn recorded() -> Recorded {
        let releases = vec![release()];
        Recorded {
            atomos: ATOMOS.to_owned(),
            commit: Some(BUILDER.to_owned()),
            toolchain: Some(toolchain()),
            configuration: "gw".to_owned(),
            built: "2026-12-09T01:30:00Z".to_owned(),
            archive: Some(Archive {
                source: "Debian's archive".to_owned(),
                answered: true,
                state: Some(atomos_hexadecimal::encode(state_of(&releases))),
                as_of: None,
                epoch: Some(1_795_252_544),
                releases,
            }),
            variables: filled("abc", &"0a".repeat(32)),
            steps: vec![Step {
                module: "packages".to_owned(),
                summary: "Install packages: vim".to_owned(),
                key: Key::root().to_string(),
                outcome: Outcome::Ran(Miss::FirstBuild),
                recipes: Vec::new(),
            }],
            epochs: vec![crate::manifest::Epoch {
                of: crate::manifest::STEP_RUNNER.to_owned(),
                epoch: [1; 32],
                parts: vec![crate::manifest::EpochPart {
                    part: "code".to_owned(),
                    digest: [2; 32],
                }],
            }],
            packages: vec![package("vim", "1")],
            containers: Vec::new(),
            // What [`written`]'s record says the step took when it ran.
            expected: [(
                ("packages".to_owned(), "Install packages: vim".to_owned()),
                crate::actions::Expected {
                    microseconds: 1_250_000,
                    memory_bytes: 0,
                },
            )]
            .into_iter()
            .collect(),
        }
    }

    /// The variables of a build of `gw`, as a record writes them: the
    /// project's `release`, read from a file of SHA-256 `sha256`, and the
    /// machine's `revision`, which a command printed as `value`.
    fn filled(value: &str, sha256: &str) -> Vec<Variable> {
        vec![
            Variable {
                file: "atomos.project.yaml".to_owned(),
                name: "release".to_owned(),
                from: "the file RELEASE".to_owned(),
                value: atomos_json::Value::Null,
                sha256: Some(sha256.to_owned()),
            },
            Variable {
                file: "gw.atomos.yaml".to_owned(),
                name: "revision".to_owned(),
                from: "/usr/bin/git rev-parse HEAD".to_owned(),
                value: atomos_json::json!(value),
                sha256: None,
            },
        ]
    }

    fn plan(module: &'static str, key: Key) -> Plan {
        let module = atomos_modulekit::module::ModuleId::new(module);
        Plan {
            steps: vec![plan::Planned {
                step: Planned::new(module, "Install packages: vim", Limit::minutes(1)),
                module,
                key,
                own: key,
                installs: true,
            }],
        }
    }

    /// What a build that laid one download, a Go program, names of it.
    fn a_download() -> crate::manifest::Downloaded {
        crate::manifest::Downloaded {
            name: "k3s".to_owned(),
            path: "/usr/bin/k3s".to_owned(),
            entry: None,
            sha256: "0a".repeat(32),
            url: "https://example.org/k3s".to_owned(),
            template: "https://example.org/k3s".to_owned(),
            version: Some("v1.37.4+k3s1".to_owned()),
            purl: "pkg:github/k3s-io/k3s@v1.37.4%2Bk3s1".to_owned(),
            program: true,
            carried: Some("its server: carried, not inventoried (M24.74)".to_owned()),
            go: Some(crate::manifest::GoProgram {
                go: "go1.26.12".to_owned(),
                main: None,
                modules: vec![crate::manifest::GoModule {
                    path: "golang.org/x/sys".to_owned(),
                    version: "v0.50.0".to_owned(),
                    replaced_by: Some(crate::manifest::GoReplacement {
                        path: "golang.org/x/sys".to_owned(),
                        version: Some("v0.47.0".to_owned()),
                    }),
                }],
            }),
        }
    }

    /// The seeds of the fuzz target `read_build_record`, each by its file's
    /// name and its text as [`written`] writes it; the dirty one's commit
    /// `dirty`.
    fn seeds(dirty: &str) -> [(&'static str, String); 9] {
        [
            (
                "record.json",
                written(|value| {
                    value["outputs"] = atomos_json::json!([
                        {"format": "uki", "bytes": 1, "sha256": "ab".repeat(32)},
                        {"format": "root", "bytes": 2, "sha256": "ef".repeat(32)},
                    ]);
                }),
            ),
            (
                "laid.json",
                written(|value| {
                    value["laid"] = atomos_json::json!([
                        {"name": "atomos-init", "kind": "program", "part": "initramfs",
                         "files": [{"path": "/init", "sha256": "01".repeat(32)}]},
                        {"name": "atomos-pools", "kind": "program", "part": null,
                         "files": [{"path": "/usr/lib/atomos/atomos-pools",
                                    "sha256": "02".repeat(32)}]},
                        {"name": "atomos-manual", "kind": "tree", "part": null,
                         "files": [
                             {"path": "/usr/share/doc/atomos/manual/index.html",
                              "sha256": "03".repeat(32)},
                             {"path": "/usr/share/doc/atomos/manual/search.html",
                              "sha256": "04".repeat(32)}]},
                    ]);
                }),
            ),
            (
                "copied.json",
                written(|value| {
                    value["copied"] = atomos_json::json!([
                        {"to": "/usr/local/bin/shop", "tree": false,
                         "files": [{"path": "/usr/local/bin/shop", "sha256": "05".repeat(32)}],
                         "documents": [
                             {"from": "vendor/shop.cdx.json", "sha256": "06".repeat(32),
                              "kind": "bom"},
                             {"from": "vendor/shop.vex.json", "sha256": "07".repeat(32),
                              "kind": "exploitability-statement"}]},
                        {"to": "/srv/site", "tree": true,
                         "files": [{"path": "/srv/site/index.html", "sha256": "08".repeat(32)}]},
                    ]);
                    value["documents"] = atomos_json::json!([
                        {"document": "bill-of-materials", "sha256": "09".repeat(32)},
                    ]);
                }),
            ),
            (
                "downloaded.json",
                written(|value| {
                    value["downloaded"] = atomos_json::to_value([a_download()]).expect("JSON");
                }),
            ),
            (
                "nothing-installed.json",
                written(|value| {
                    value["archive"] = atomos_json::Value::Null;
                    for none in ["packages", "steps"] {
                        value[none] = atomos_json::json!([]);
                    }
                }),
            ),
            (
                "another-atomos.json",
                written(|value| value["atomos"] = "0.0.1".into()),
            ),
            (
                "dirty.json",
                written(|value| value["commit"] = dirty.into()),
            ),
            (
                "state-not-made.json",
                written(|value| value["archive"]["releases"][0]["date"] = 1.into()),
            ),
            (
                "another-compiler.json",
                written(|value| value["toolchain"]["release"] = "1.0.0".into()),
            ),
        ]
    }

    /// The seeds of the fuzz target `read_build_record`
    /// (`fuzz/corpus/read_build_record`), each written by [`written`], the
    /// build's own writing of a record, and held byte for byte to what it
    /// writes now -- `ATOMOS_BLESS=1 cargo test -p atomos-engine --lib
    /// recorded` writes them again -- so that a change of the record's form
    /// names the seeds to write, rather than leaving them read short of the
    /// reader. Each is in its partition as this atomos reads it: the record
    /// (with the two files the installer's reader names), the one that laid
    /// a program into each part and a tree (what the reader of what an image
    /// carries reads, decision 0318), the one that copied a file with its
    /// supplier's documents and a tree and names the bill it wrote (what
    /// [`crate::manifest::bills_written`] reads, roadmap M4.105), the one that
    /// laid a download, a Go program (roadmap M15.69), and the one that
    /// installed nothing are taken, the dirty one by its own mark; the one
    /// by another atomos is refused for its version, the one by another
    /// compiler for that, and the one whose release files do not make its
    /// state for that.
    #[test]
    fn the_fuzz_target_s_seeds_are_written_by_the_build_s_writer() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_build_record");
        let dirty = format!("{BUILDER}-dirty");
        let seeds = seeds(&dirty);
        for (name, text) in &seeds {
            atomos_testkit::golden::held(corpus.join(name), text);
        }
        let seed = |name: &str| {
            seeds
                .iter()
                .find_map(|(file, text)| (*file == name).then_some(text.as_str()))
                .unwrap_or_default()
        };
        for (name, commit) in [
            ("record.json", BUILDER),
            ("laid.json", BUILDER),
            ("copied.json", BUILDER),
            ("downloaded.json", BUILDER),
            ("nothing-installed.json", BUILDER),
            ("dirty.json", dirty.as_str()),
        ] {
            let taken = Recorded::read(seed(name), &builder(Some(commit)));
            assert!(taken.is_ok(), "{name}: {taken:?}");
        }
        assert_eq!(
            (
                crate::manifest::bills_written(seed("copied.json").as_bytes()).ok(),
                crate::manifest::bills_written(seed("record.json").as_bytes()).ok()
            ),
            (Some(vec!["09".repeat(32)]), Some(Vec::new())),
            "the bill the build wrote read by its digest, and none of a record naming none"
        );
        assert!(
            Recorded::earlier(seed("downloaded.json")).is_some(),
            "a record that laid a download is the build before the next"
        );
        let nothing = Recorded::read(seed("nothing-installed.json"), &builder(Some(BUILDER)))
            .unwrap_or_else(|refusal| panic!("{}", refusal.0));
        assert_eq!((nothing.archive, nothing.packages.len()), (None, 0));
        assert_eq!(
            Recorded::read(seed("another-atomos.json"), &builder(Some(BUILDER))),
            Err(Refusal(format!(
                "the record was built by atomos 0.0.1, and this is atomos {ATOMOS}: the atomos \
                 that builds is an input too"
            ))),
            "refused for its version, and for nothing else"
        );
        assert_eq!(
            Recorded::read(seed("another-compiler.json"), &builder(Some(BUILDER))),
            Err(Refusal(format!(
                "the record was built by atomos {ATOMOS} built with rustc 1.0.0 \
                 (fedcba9876543210fedcba9876543210fedcba98), and this is atomos {ATOMOS} built \
                 with {}: the atomos that builds is an input too",
                toolchain()
            ))),
            "refused for its compiler, and for nothing else"
        );
        assert_eq!(
            Recorded::read(seed("state-not-made.json"), &builder(Some(BUILDER))),
            Err(Refusal(
                "the record's release files do not make the state of the archive it names: it \
                 was changed after it was written"
                    .to_owned()
            ))
        );
        let finished = crate::manifest::Finished::read(seed("record.json"))
            .unwrap_or_else(|unread| panic!("{}", unread.why));
        assert_eq!(finished.sha256s(|_| true).len(), 2);
    }

    #[test]
    fn the_build_before_is_read_whichever_atomos_wrote_it() {
        let other = written(|value| value["atomos"] = "0.0.1".into());
        assert!(read(&other).is_err(), "no build from it");
        let earlier = Recorded::earlier(&other).expect("read for what it says");
        assert_eq!(earlier.atomos, "0.0.1");
        assert_eq!(earlier.steps, recorded().steps[..1]);
        assert_eq!(Recorded::earlier("{}"), None, "no record at all");
    }

    /// Verifies: REQ-ENGINE-12, REQ-ENGINE-13. Technique: partition -- every
    /// kind of reason a step ran for, a step from the cache, and every way a
    /// recipe's result came: served, or built for each reason the store did
    /// not serve it. Oracle: relation (a round trip) -- what the build
    /// writes, its record's one reader reads back equal.
    #[test]
    fn every_reason_a_step_ran_and_every_recipe_s_making_is_read_back_as_written() {
        use crate::facility::{Asked, Found};
        use crate::store::Unserved;
        let reasons = [
            Miss::Unasked,
            Miss::AfterPackages,
            Miss::ArchiveUnknown,
            Miss::Absent,
            Miss::FirstBuild,
            Miss::AtomosChanged {
                was: "0.0.1".to_owned(),
            },
            Miss::ArchiveMoved,
            Miss::StepChanged,
            Miss::BuiltOnChanged {
                step: "Install packages: vim".to_owned(),
            },
            Miss::LetGo,
        ];
        let made = [
            Found::Served,
            Found::Built(Unserved::Unkept),
            Found::Built(Unserved::Unasked),
            Found::Built(Unserved::Absent),
            Found::Built(Unserved::Unreadable),
        ];
        // A recipe's result, and the environment one builds in, each made
        // every way.
        let recipes: Vec<Asked> = (made.iter().zip(1_u8..))
            .flat_map(|(found, byte)| {
                [
                    Asked {
                        what: format!("recipe {byte}"),
                        digest: [byte; 32],
                        found: *found,
                    },
                    Asked {
                        what: "the Debian environment (required, 3 packages)".to_owned(),
                        digest: [byte.wrapping_add(100); 32],
                        found: *found,
                    },
                ]
            })
            .collect();
        let steps: Vec<crate::manifest::Step> = std::iter::once(Outcome::FromTheCache)
            .chain(reasons.into_iter().map(Outcome::Ran))
            .zip(0_u8..)
            .map(|(outcome, at)| crate::manifest::Step {
                module: "files",
                summary: format!("step {at}"),
                key: atomos_hexadecimal::encode([at]),
                cost: (!outcome.from_the_cache()).then(crate::accounting::Cost::default),
                recipes: if outcome.from_the_cache() {
                    Vec::new()
                } else {
                    recipes.clone()
                },
                outcome,
            })
            .collect();
        let record = crate::manifest::Manifest {
            steps: steps.clone(),
            ..crate::manifest::tests::a_record()
        };
        let read = Recorded::earlier(&record.json()).expect("read");
        let written: Vec<Step> = steps
            .into_iter()
            .map(|step| Step {
                module: step.module.to_owned(),
                summary: step.summary,
                key: step.key,
                outcome: step.outcome,
                recipes: step.recipes,
            })
            .collect();
        assert_eq!(read.steps, written);
    }

    /// Verifies: REQ-ENGINE-12. Technique: partition -- a step from the
    /// cache that says why it ran, one that says what it asked for, one
    /// that ran and says not why, a field no build writes, and a recipe
    /// whose key is no SHA-256. Oracle:
    /// specification (decision 0082: a record of another form is read as
    /// none; a step's `from_cache` and `ran_because` are one fact).
    #[test]
    fn a_step_whose_from_cache_and_reason_disagree_is_no_record_s() {
        let reading = |change: fn(&mut atomos_json::Value)| -> Result<Recorded, Refusal> {
            read(&written(change))
        };
        assert_eq!(reading(|_| {}).map(|recorded| recorded.steps.len()), Ok(1));
        let refused = |change: fn(&mut atomos_json::Value), why: &str| {
            let said = reading(change).expect_err("refused").0;
            assert!(said.contains(why), "{said}");
        };
        refused(
            |value| value["steps"][0]["from_cache"] = true.into(),
            "the step \"Install packages: vim\" came from the cache, and says why it ran",
        );
        refused(
            |value| {
                value["steps"][0]["from_cache"] = true.into();
                value["steps"][0]
                    .as_object_mut()
                    .expect("a step")
                    .remove("ran_because");
                value["steps"][0]["recipes"] = atomos_json::json!([
                    {"what": "a recipe", "key": "ab".repeat(32), "made": "served"}
                ]);
            },
            "came from the cache, and says why it ran or what it asked for",
        );
        refused(
            |value| {
                value["steps"][0]
                    .as_object_mut()
                    .expect("a step")
                    .remove("ran_because");
            },
            "the step \"Install packages: vim\" ran, and says not why",
        );
        refused(
            |value| value["steps"][0]["ran_because"] = "faster".into(),
            "unknown variant, expected one of `unasked`",
        );
        refused(
            |value| value["steps"][0]["why"] = "faster".into(),
            "unknown field, expected",
        );
        refused(
            |value| {
                value["steps"][0]["recipes"] = atomos_json::json!([
                    {"what": "a recipe", "key": "zz", "made": "served"}
                ]);
            },
            "`zz` is no SHA-256",
        );
        assert_eq!(
            Recorded::earlier(&written(
                |value| value["steps"][0]["from_cache"] = true.into()
            )),
            None,
            "the build before's record of another form is none"
        );
    }

    /// Verifies: REQ-CONFIG-724. Technique: partition over the records a
    /// raise may find -- this atomos's, another version's of no commit that
    /// names a field this one does not know, none at all. Oracle:
    /// D-20261230-0800 with the review of 2026-12-31 (finding 1) -- a raise
    /// takes a record's moment and variables whichever atomos wrote it, and
    /// nothing else of it; a text that is no record is refused.
    #[test]
    fn a_raise_takes_a_record_s_variables_whichever_atomos_wrote_it() {
        let ours = Valued::read(&written(|_| {})).unwrap_or_else(|refusal| panic!("{}", refusal.0));
        assert_eq!(
            ours,
            Valued {
                built: recorded().built,
                variables: recorded().variables,
            }
        );
        let other = written(|value| {
            value["atomos"] = "0.0.1".into();
            value["commit"] = atomos_json::Value::Null;
            value["a_field_of_another_atomos"] = 1.into();
        });
        assert!(read(&other).is_err(), "no build from it");
        assert_eq!(
            Valued::read(&other),
            Ok(ours),
            "its values, as this atomos's"
        );
        let refused = Valued::read("{}").expect_err("no record at all");
        assert!(
            refused.0.starts_with("it is not the record of a build: "),
            "{}",
            refused.0
        );
    }

    /// Verifies: REQ-BUILD-742. Technique: partition. Oracle: specification.
    ///
    /// A step that ran, its memory measured; one from the cache; one that ran
    /// with no line of time under its key (docs/build/manifest.md: `durations`
    /// holds each step's time under its key, `cost` what its programs held).
    #[test]
    fn what_each_step_that_ran_cost_is_what_the_next_build_expects_of_it() {
        let text = written(|value| {
            let step = value["steps"][0].clone();
            value["steps"][0]["cost"]["memory_peak_bytes"] = 4096.into();
            let mut cached = step.clone();
            cached["summary"] = "Restored".into();
            cached["key"] = "ab".into();
            cached["from_cache"] = true.into();
            cached
                .as_object_mut()
                .expect("a step")
                .remove("ran_because");
            let mut untimed = step;
            untimed["summary"] = "Untimed".into();
            untimed["key"] = "cd".into();
            let steps = value["steps"].as_array_mut().expect("a list");
            steps.extend([cached, untimed]);
            let mut restoring = value["durations"][0].clone();
            restoring["key"] = "ab".into();
            restoring["microseconds"] = 5.into();
            value["durations"]
                .as_array_mut()
                .expect("a list")
                .push(restoring);
        });
        let earlier = Recorded::earlier(&text).expect("a record");
        assert_eq!(earlier.steps.len(), 3);
        let expected = |summary| earlier.expected.of("packages", summary);
        assert_eq!(
            expected("Install packages: vim"),
            crate::actions::Expected {
                microseconds: 1_250_000,
                memory_bytes: 4096,
            }
        );
        assert_eq!(
            expected("Restored"),
            crate::actions::UNKNOWN,
            "from the cache"
        );
        assert_eq!(expected("Untimed"), crate::actions::UNKNOWN, "no time said");
        assert_eq!(
            earlier.expected.of("debian", "Install packages: vim"),
            crate::actions::UNKNOWN,
            "another module's"
        );
    }

    /// The record of a build of `gw` as the build writes it, begun as a
    /// build begins it, after `change` changed what its head is read from.
    fn headed(change: impl FnOnce(&mut crate::manifest::Manifest)) -> String {
        let mut record = crate::manifest::tests::a_record();
        change(&mut record);
        record.json()
    }

    /// A package of `name` at `version`, as the record of a build names it.
    fn installed(name: &str, version: &str) -> Package {
        Package {
            version: version.to_owned(),
            ..package(name, "1")
        }
    }

    /// What an image needs of a machine: `memory` and `cores` at both
    /// levels.
    fn needing(memory: u64, cores: u32) -> atomos_hardware::requirements::Requirements {
        let level = atomos_hardware::requirements::Level {
            memory,
            cores,
            ..atomos_hardware::requirements::Level::default()
        };
        atomos_hardware::requirements::Requirements::new(&level, &level)
    }

    /// Verifies: C-TECHNOLOGIES-1 (one reader of the build record) and decision
    /// 0082. Technique: partition -- a whole record that declares, whose
    /// tooling's removal names an installed package and one not installed;
    /// one that declares nothing and removed nothing; and one whose version
    /// no slot's name can carry, empty, of a space or of hyphens. Oracle:
    /// the record's writer, `Manifest`, and what each part of the head
    /// means -- the version as a slot's name carries it, a declaration only
    /// where one is made, the packages kept those installed but the ones
    /// taken out.
    #[test]
    fn a_record_s_head_is_read_as_its_writer_wrote_it() {
        let acknowledged = atomos_config::requirements::Acknowledged {
            reasons: [("below-recommended-memory".to_owned(), "a lab".to_owned())].into(),
        };
        let text = headed(|record| {
            record.declaration = "brake 1\n".to_owned();
            record.packages = vec![
                installed("dpkg", "1.22.21"),
                installed("libzstd1", "1.5.7"),
                installed("vim", "2:9.1"),
            ];
            record.tooling = Tooling {
                removed: vec!["dpkg".to_owned(), "apt".to_owned()],
                kept: vec![crate::manifest::Kept {
                    package: "perl".to_owned(),
                    because: "git depends on perl".to_owned(),
                }],
            };
            record.requirements = needing(1 << 30, 2);
            record.hardware_warnings = acknowledged.clone();
            record.hardware_configuration = atomos_hardware::fitness::Configuration {
                microcode: true,
                desktop: true,
            };
        });
        let head = Head::read(&text).unwrap_or_else(|unread| panic!("{}", unread.why));
        assert_eq!(head.version(), Some("20261209t0130z"));
        assert_eq!(
            head.configuration(),
            Some(crate::manifest::tests::a_record().configuration.as_str())
        );
        assert_eq!(
            head.hardware_configuration(),
            atomos_hardware::fitness::Configuration {
                microcode: true,
                desktop: true,
            }
        );
        assert_eq!(head.declaration(), Some("brake 1\n"));
        assert_eq!(
            head.kept(),
            ["libzstd1".to_owned(), "vim".to_owned()].into()
        );
        assert_eq!(head.requirements(), &needing(1 << 30, 2));
        assert_eq!(head.acknowledged(), &acknowledged);
        // Declaring nothing, and keeping every package it installed.
        let text = headed(|record| record.packages = vec![installed("dpkg", "1.22.21")]);
        let plain = Head::read(&text).unwrap_or_else(|unread| panic!("{}", unread.why));
        assert_eq!(plain.declaration(), None);
        assert_eq!(plain.kept(), ["dpkg".to_owned()].into());
        // An image the record names by no configuration.
        let text = headed(|record| record.configuration = String::new());
        let unnamed = Head::read(&text).unwrap_or_else(|unread| panic!("{}", unread.why));
        assert_eq!(unnamed.configuration(), None);
        for unnamed in ["", "a b", "2026-12-09"] {
            let text = headed(|record| unnamed.clone_into(&mut record.version));
            let head = Head::read(&text).unwrap_or_else(|unread| panic!("{}", unread.why));
            assert_eq!(head.version(), None, "{unnamed}");
        }
    }

    /// Verifies: decision 0082. Technique: boundary -- a record without its
    /// version, without its requirements, with its version written twice,
    /// with a field no record has, and a text that is no JSON. Oracle:
    /// `Whole`, the record's one form -- each refused saying why, never read
    /// as a head that names nothing, and the reader of the build before
    /// refusing it as well.
    #[test]
    fn a_text_that_is_no_whole_record_has_no_head() {
        let whole = headed(|_| ());
        let without = |key: &str| {
            let mut value: atomos_json::Value = atomos_json::from_str(&whole).expect("JSON");
            value.as_object_mut().expect("an object").remove(key);
            value.to_string()
        };
        let mut unknown: atomos_json::Value = atomos_json::from_str(&whole).expect("JSON");
        unknown["base"] = "debian:trixie".into();
        for (text, why) in [
            (without("version"), "missing field `version`"),
            (without("requirements"), "missing field `requirements`"),
            (
                whole.replacen('{', "{\"version\": \"20261209t0130z\", ", 1),
                "duplicate field `version`",
            ),
            // A refusal says no name it read: the field's is left out.
            (unknown.to_string(), "unknown field, expected one of"),
            ("not JSON".to_owned(), ""),
        ] {
            let unread = Head::read(&text).expect_err("no whole record");
            assert!(
                unread
                    .to_string()
                    .starts_with("it is not the record of a build: ")
                    && unread.why.contains(why),
                "{}",
                atomos_error::said(&unread)
            );
            assert_eq!(Recorded::earlier(&text), None, "{why}");
        }
        assert!(
            Head::read(&whole).is_ok(),
            "the whole record it was made from"
        );
    }

    /// Verifies: REQ-CLUSTER-140. Technique: round trip, partition. Oracle:
    /// the record's own writer -- what a record keeps of the generations of
    /// the vault's entries its image was built with is read back as
    /// written; a machine of no cluster keeps none; a text that is no
    /// record says nothing.
    #[test]
    fn the_vault_s_generations_an_image_was_built_with_are_read_back_as_written() {
        let mut record = crate::manifest::tests::a_record();
        assert_eq!(record.vault_entries, []);
        let head = Head::read(&record.json()).expect("a record its writer wrote");
        assert_eq!(head.vault_entries(), []);
        record.vault_entries = vec![atomos_config::workload::projection::VaultEntry {
            entry: "shop-key".to_owned(),
            active: 2,
            kept: vec![1, 2],
        }];
        let head = Head::read(&record.json()).expect("a record its writer wrote");
        assert_eq!(head.vault_entries(), record.vault_entries.as_slice());
        for without in ["{}", "not JSON"] {
            assert!(Head::read(without).is_err(), "{without}");
        }
    }

    /// Verifies: REQ-MIGRATIONS-55. Technique: partition -- a record
    /// carrying both components, one carrying one, one carrying a carrier
    /// at a version that says no generation. Oracle: specification.
    #[test]
    fn a_record_s_generations_are_its_carried_components_at_their_packages_versions() {
        use atomos_modulekit::migration::Component;
        use atomos_modulekit::migration::names::{Generation, Name};
        use atomos_modulekit::migration::rules::Compatibility;
        use atomos_modulekit::migration::vector::{Carrier, Granularity, Vector};
        let release =
            Component::new(Name::new("release"), Compatibility::OWN).carried_by(Carrier::Package {
                name: "base-files",
                granularity: Granularity::Major,
            });
        let pools =
            Component::new(Name::new("pools"), Compatibility::OWN).carried_by(Carrier::Package {
                name: "atomos-openzfs",
                granularity: Granularity::Minor,
            });
        let components = [release, pools];
        let generations = |packages: Vec<Package>| {
            Head::read(&headed(|record| record.packages = packages))
                .expect("a record")
                .generations(&components)
        };
        assert_eq!(
            generations(vec![
                installed("atomos-openzfs", "1:2.4.5-1"),
                installed("base-files", "13.8"),
                installed("bash", "5.2.37-2"),
            ]),
            Ok(Vector::new()
                .with(Name::new("pools"), Generation::of(&[2, 4]))
                .with(Name::new("release"), Generation::of(&[13])))
        );
        assert_eq!(
            generations(vec![installed("base-files", "14.1")]),
            Ok(Vector::new().with(Name::new("release"), Generation::of(&[14])))
        );
        assert!(matches!(
            generations(vec![installed("base-files", "unstable")]),
            Err(unreadable) if unreadable.version == "unstable"
        ));
    }

    /// Verifies: C-TECHNOLOGIES-1 (one reader of the build record). Technique:
    /// differential, over every record the repository keeps -- the fuzz
    /// target `read_build_record`'s seeds. Oracle: `Recorded::earlier`, the
    /// reader of the build before -- the same records read and the same
    /// packages -- and the record's writer, `Manifest`, whose begun record
    /// each seed is written from: the version, the declaration, the
    /// requirements and the acknowledgements it wrote. The seed
    /// `summary.json` is no record but a summary of an image, which
    /// `crate::carried`'s tests hold to its writer and reader; the
    /// continuous campaign's finds, named by their day, are no records
    /// either.
    #[test]
    fn every_record_the_repository_keeps_has_the_head_its_writer_and_the_earlier_reader_say() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_build_record");
        let begun = crate::manifest::tests::a_record();
        let mut read = 0;
        for entry in std::fs::read_dir(&corpus).expect("the seeds") {
            let path = entry.expect("an entry").path();
            // The records written by hand, `.json`; the campaign's finds
            // beside them are inputs, no records the writer wrote.
            if path.extension().is_none_or(|extension| extension != "json")
                || path.file_name().is_some_and(|name| name == "summary.json")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a seed");
            let reading = Head::read(&text);
            let head =
                reading.unwrap_or_else(|unread| panic!("{}: {}", path.display(), unread.why));
            let earlier = Recorded::earlier(&text).expect("read by the earlier reader");
            assert_eq!(head.packages, earlier.packages, "{}", path.display());
            assert_eq!(
                (
                    head.version(),
                    head.declaration(),
                    head.requirements(),
                    head.acknowledged()
                ),
                (
                    Some(begun.version.as_str()),
                    None,
                    &begun.requirements,
                    &begun.hardware_warnings
                ),
                "{}",
                path.display()
            );
            read += 1;
        }
        assert_eq!(read, seeds("").len(), "every seed read");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: C-TECHNOLOGIES-1 (one reader of the build record).
        /// Technique: differential, over generated records -- any version,
        /// declaration, packages, tooling's removal, requirements and
        /// acknowledgements. Oracle: `Recorded::earlier` -- the same
        /// packages -- and the record's writer, `Manifest`: the head is
        /// what it wrote, the version where a slot's name carries it (one as
        /// a build writes it, `atomos_init::esp::is_version`), the
        /// declaration where one is made, and the
        /// packages kept those installed but the ones taken out.
        #[test]
        fn a_generated_record_s_head_is_what_its_writer_wrote_and_the_earlier_reader_reads(
            version in "[0-9]{8}t[0-9]{4}z|[0-9]{8}T[0-9]{4}Z|[0-9A-Za-z]{1,16}|[0-9A-Za-z -]{0,16}",
            declaration in "[ -~\n]{0,40}",
            packages in proptest::collection::btree_map(
                "[a-z0-9][a-z0-9.+-]{0,12}",
                "[0-9][0-9a-z.:~+-]{0,10}",
                0..6,
            ),
            removing in proptest::collection::vec(proptest::bool::ANY, 6),
            gone in proptest::option::of("[a-z]{1,8}"),
            (memory, cores) in (0u64..(64 << 30), 1u32..256),
            reasons in proptest::collection::btree_map(
                "below-recommended-[a-z]{1,10}",
                "[ -~]{0,20}",
                0..3,
            ),
        ) {
            let removed: Vec<String> = packages
                .keys()
                .zip(&removing)
                .filter(|(_, removing)| **removing)
                .map(|(name, _)| name.clone())
                .chain(gone)
                .collect();
            let acknowledged = atomos_config::requirements::Acknowledged { reasons };
            let text = headed(|record| {
                record.version.clone_from(&version);
                record.declaration.clone_from(&declaration);
                record.packages = packages
                    .iter()
                    .map(|(name, version)| installed(name, version))
                    .collect();
                record.tooling = Tooling { removed: removed.clone(), kept: Vec::new() };
                record.requirements = needing(memory, cores);
                record.hardware_warnings = acknowledged.clone();
            });
            let head = Head::read(&text).expect("a record its writer wrote");
            let earlier = Recorded::earlier(&text).expect("read by the earlier reader");
            proptest::prop_assert_eq!(&head.packages, &earlier.packages);
            let carried = atomos_init::esp::is_version(&version);
            proptest::prop_assert_eq!(head.version(), carried.then_some(version.as_str()));
            proptest::prop_assert_eq!(
                head.declaration(),
                (!declaration.is_empty()).then_some(declaration.as_str())
            );
            proptest::prop_assert_eq!(head.requirements(), &needing(memory, cores));
            proptest::prop_assert_eq!(head.acknowledged(), &acknowledged);
            let kept: std::collections::BTreeSet<String> = packages
                .keys()
                .filter(|name| !removed.contains(name))
                .cloned()
                .collect();
            proptest::prop_assert_eq!(head.kept(), kept);
        }
    }

    /// The record of [`recorded`]'s build as the build writes it, as JSON,
    /// after `change` changed it.
    fn written(change: impl FnOnce(&mut atomos_json::Value)) -> String {
        let record = recorded();
        let key = record.steps[0].key.clone();
        let written = crate::manifest::Manifest {
            commit: record.commit,
            toolchain: record.toolchain,
            release: "trixie".to_owned(),
            archive: record.archive,
            variables: record.variables,
            steps: vec![crate::manifest::Step {
                module: "packages",
                summary: "Install packages: vim".to_owned(),
                key: key.clone(),
                outcome: Outcome::Ran(Miss::FirstBuild),
                cost: Some(crate::accounting::Cost::default()),
                recipes: Vec::new(),
            }],
            // What the step took, which a build from the record does not
            // take, and the next build expects of it.
            durations: vec![crate::manifest::Timing {
                step: "Install packages: vim".to_owned(),
                key: Some(key),
                phase: "step",
                module: Some("packages"),
                outcome: "ran",
                microseconds: 1_250_000,
                spent: None,
            }],
            epochs: record.epochs,
            packages: record.packages,
            ..crate::manifest::tests::a_record()
        };
        let mut value: atomos_json::Value = atomos_json::from_str(&written.json()).expect("JSON");
        change(&mut value);
        value.to_string()
    }

    #[test]
    fn a_record_is_read_as_the_inputs_it_names() {
        assert_eq!(read(&written(|_| {})), Ok(recorded()));
        // A build that installed nothing names no archive, and is one too.
        let nothing = read(&written(|value| {
            value["archive"] = atomos_json::Value::Null;
        }))
        .expect("read");
        assert_eq!(nothing.state(), Ok(None));
    }

    /// Requirement: the sources of an image are what its record names of
    /// each package's source -- the recipe list of the base line is held
    /// to them for every example image (roadmap M24.8, C-RECIPES-4) --
    /// each once, in name order; a package's own name where it names
    /// none; never a source a package was built using. Technique:
    /// equivalence partitioning -- a package of a source of another name,
    /// two of one source, one named by its own source, one atomos built,
    /// one with no source, one built using another source and one linking
    /// a third statically -- written by the build's writer and read back,
    /// and a record of no package. Oracle: dpkg's `Source` field (Debian
    /// Policy 5.6.1), a golden blessed with `ATOMOS_BLESS=1`.
    #[test]
    fn an_image_s_sources_are_its_packages_sources_each_once() {
        let of = |name: &str, source: Option<&str>| Package {
            source: source.map(|named| crate::manifest::Source {
                name: named.to_owned(),
                version: "3.5.4-1".to_owned(),
            }),
            ..package(name, "1")
        };
        let built = Package {
            built_from: Some("https://github.com/openzfs/zfs/releases/zfs-2.4.5.tar.gz".to_owned()),
            sha256: None,
            path: None,
            ..of("atomos-openzfs", Some("atomos-openzfs"))
        };
        let using = Package {
            built_using: vec![crate::manifest::Source {
                name: "linux".to_owned(),
                version: "7.3.10-1".to_owned(),
            }],
            static_built_using: vec![crate::manifest::Source {
                name: "rust-zstd".to_owned(),
                version: "0.13.3-1".to_owned(),
            }],
            ..of("linux-image-amd64", Some("linux-signed-amd64"))
        };
        let packages = vec![
            of("libssl3t64", Some("openssl")),
            of("openssl", Some("openssl")),
            of("vim", None),
            built,
            using,
            of("libgtk-4-1", Some("gtk4")),
        ];
        let text = written(|value| {
            value["packages"] = atomos_json::to_value(&packages).expect("JSON");
        });
        let recorded = Recorded::earlier(&text).expect("a record");
        let sources: Vec<&str> = recorded.sources().into_iter().collect();
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/recorded/sources.txt"),
            sources.join("\n") + "\n",
        );
        let nothing = written(|value| value["packages"] = atomos_json::Value::Array(Vec::new()));
        assert_eq!(
            Recorded::earlier(&nothing).map(|recorded| recorded.sources().len()),
            Some(0),
            "a build that installed nothing names no source"
        );
        // One package's source, as the image's every source is named.
        assert_eq!(recorded.source_of("libssl3t64"), Some("openssl"));
        assert_eq!(recorded.source_of("vim"), Some("vim"));
        assert_eq!(
            recorded.source_of("linux-image-amd64"),
            Some("linux-signed-amd64")
        );
        assert_eq!(recorded.source_of("linux"), None);
        assert_eq!(recorded.source_of("firefox-esr"), None);
    }

    #[test]
    fn a_record_with_a_field_of_another_form_or_without_one_is_refused() {
        // Every field the build writes is named, and no other read: the
        // base image's line of an atomos before, or a field left out, is a
        // record of another form, which is not read (decision 0082).
        assert_eq!(read(&written(|_| ())), Ok(recorded()));
        // An epoch's digest that is no SHA-256: no record a build writes.
        let unhexed = written(|value| value["epochs"][0]["parts"][0]["digest"] = "zz".into());
        let refused = read(&unhexed).expect_err("no SHA-256");
        assert!(refused.0.contains("`zz` is no SHA-256"), "{}", refused.0);
        let based = written(|value| value["base"] = "debian:trixie".into());
        let refused = read(&based).expect_err("another form");
        assert!(
            refused.0.starts_with("it is not the record of a build: ")
                && refused.0.contains("unknown field, expected"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(Recorded::earlier(&based), None);
        let without = written(|value| {
            value.as_object_mut().expect("an object").remove("tooling");
        });
        let refused = read(&without).expect_err("another form");
        assert!(
            refused.0.contains("missing field `tooling`"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_record_of_another_atomos_or_none_is_refused() {
        let other = read(&written(|value| value["atomos"] = "0.0.1".into()));
        assert_eq!(
            other,
            Err(Refusal(format!(
                "the record was built by atomos 0.0.1, and this is atomos {ATOMOS}: the atomos \
                 that builds is an input too"
            )))
        );
        let dirty = format!("{BUILDER}-dirty");
        // Both known, and another: either way round, dirty or not.
        for (wrote, reads) in [
            (dirty.as_str(), BUILDER),
            (BUILDER, dirty.as_str()),
            (BUILDER, "fedcba9876543210fedcba9876543210fedcba98"),
        ] {
            assert_eq!(
                Recorded::read(
                    &written(|value| value["commit"] = wrote.into()),
                    &builder(Some(reads))
                ),
                Err(Refusal(format!(
                    "the record was built by atomos {ATOMOS} of {wrote}, and this is atomos \
                     {ATOMOS} of {reads}: the atomos that builds is an input too"
                )))
            );
        }
        // A record that names no commit -- its atomos did not know it --
        // whatever this atomos knows of its own; one without the key is of
        // another form, refused as no record
        // (`a_record_without_a_key_it_always_writes_is_refused_and_one_of_null_is_read`).
        let unknown = Refusal(format!(
            "the record names no commit of the atomos {ATOMOS} that built it: that atomos did \
             not know it, and an atomos whose commit is unknown is an input no build can be held \
             to"
        ));
        let null = written(|value| value["commit"] = atomos_json::Value::Null);
        for reads in [Some(BUILDER), None] {
            assert_eq!(
                Recorded::read(&null, &builder(reads)),
                Err(unknown.clone()),
                "{null}"
            );
        }
        // This atomos does not know its own commit: it is held to none.
        for wrote in [BUILDER, dirty.as_str()] {
            assert_eq!(
                Recorded::read(
                    &written(|value| value["commit"] = wrote.into()),
                    &builder(None)
                ),
                Err(Refusal(format!(
                    "the record was built by atomos {ATOMOS} of {wrote}, and this is atomos \
                     {ATOMOS} of a commit it does not know: it cannot be held to the record's \
                     (decision 0068)"
                )))
            );
        }
        let none = read("<html>").expect_err("no record");
        assert!(
            none.0.starts_with("it is not the record of a build: "),
            "{}",
            atomos_error::said(&none)
        );
        assert!(
            none.to_string().starts_with("not as recorded: it is not"),
            "{}",
            atomos_error::said(&none)
        );
    }

    #[test]
    fn a_record_of_a_dirty_build_is_taken_by_the_same_mark_and_warned_of() {
        let dirty = format!("{BUILDER}-dirty");
        let taken = Recorded::read(
            &written(|value| value["commit"] = dirty.as_str().into()),
            &builder(Some(&dirty)),
        )
        .expect("the same mark");
        assert_eq!(taken.commit.as_deref(), Some(dirty.as_str()));
        let warned = warning(Some(&taken)).expect("a warning");
        assert_eq!(warned.id(), "record-of-a-dirty-build");
        assert_eq!(
            warned.text,
            format!(
                "the record was built by atomos {ATOMOS} of {dirty}, from a tree that was not \
                 that commit, and this atomos says the same: each may hold changes no commit \
                 names, and not the same ones, so this build is not shown to be the record's \
                 again"
            )
        );
        // A record of a commit, one that names none, and no record at all:
        // nothing to warn of.
        assert_eq!(warning(Some(&recorded())), None);
        let unnamed = Recorded {
            commit: None,
            ..recorded()
        };
        assert_eq!(warning(Some(&unnamed)), None);
        assert_eq!(warning(None), None);
    }

    /// Verifies: REQ-BUILD-707. Technique: state transition over what the
    /// record and this atomos say of the compiler -- both alike, both
    /// otherwise, one alone, neither. Oracle: Q-328 -- the toolchain is an
    /// input: the same on both sides is taken, anything else refused,
    /// naming both, before anything is fetched (`read` fetches nothing).
    #[test]
    fn a_record_of_another_compiler_is_refused_naming_both() {
        let record = |toolchain: Option<Toolchain>| {
            written(|value| {
                value["toolchain"] = atomos_json::to_value(toolchain).expect("JSON");
            })
        };
        let reads = |toolchain: Option<Toolchain>| Builder {
            commit: Some(BUILDER.to_owned()),
            toolchain,
        };
        let same = Recorded::read(&record(Some(toolchain())), &reads(Some(toolchain())))
            .expect("the same compiler");
        assert_eq!(same.toolchain, Some(toolchain()));
        let other = Toolchain {
            release: "1.102.0".to_owned(),
            ..toolchain()
        };
        for (wrote, this, words) in [
            (
                Some(toolchain()),
                Some(other.clone()),
                format!(
                    "{}, and this is atomos {ATOMOS} built with {other}",
                    toolchain()
                ),
            ),
            (
                Some(toolchain()),
                None,
                format!(
                    "{}, and this is atomos {ATOMOS} built with a compiler not stated",
                    toolchain()
                ),
            ),
            (
                None,
                Some(toolchain()),
                format!(
                    "a compiler not stated, and this is atomos {ATOMOS} built with {}",
                    toolchain()
                ),
            ),
        ] {
            assert_eq!(
                Recorded::read(&record(wrote), &reads(this)),
                Err(Refusal(format!(
                    "the record was built by atomos {ATOMOS} built with {words}: the atomos that \
                     builds is an input too"
                )))
            );
        }
        assert_eq!(
            toolchain().to_string(),
            "rustc 1.101.0 (fedcba9876543210fedcba9876543210fedcba98)"
        );
        // Neither states its compiler: held to the commit alone.
        assert!(Recorded::read(&record(None), &reads(None)).is_ok());
    }

    /// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over a
    /// key a record always writes, `null` where it names nothing -- the
    /// commit, the compiler, the archive, a variable's SHA-256 -- written
    /// as `null` and left out. Oracle: decision 0082 and `Whole` -- a
    /// record without one is of another form, refused, never read as one
    /// that names nothing.
    #[test]
    fn a_record_without_a_key_it_always_writes_is_refused_and_one_of_null_is_read() {
        let builder = builder(Some(BUILDER));
        let reads =
            |change: &dyn Fn(&mut atomos_json::Value)| Recorded::read(&written(change), &builder);
        let kept = |value: &mut atomos_json::Value, key: &str| {
            if let Some(entries) = value.as_object_mut() {
                entries.remove(key);
            }
        };
        for key in ["toolchain", "commit", "archive"] {
            let Err(Refusal(refused)) = reads(&|value| kept(value, key)) else {
                panic!("a record without `{key}` was read");
            };
            assert!(
                refused.starts_with("it is not the record of a build: ")
                    && refused.contains(&format!("missing field `{key}`")),
                "{refused}"
            );
        }
        let Err(Refusal(refused)) = reads(&|value| kept(&mut value["variables"][1], "sha256"))
        else {
            panic!("a variable without `sha256` was read");
        };
        assert!(refused.contains("missing field `sha256`"), "{refused}");
        // Written as `null`, each is read as naming nothing -- the compiler
        // refused then as one not stated beside one that is.
        let null = reads(&|value| {
            value["toolchain"] = atomos_json::Value::Null;
        });
        assert!(
            null.as_ref()
                .is_err_and(|Refusal(refused)| refused.contains("a compiler not stated")),
            "{null:?}"
        );
        let read = Recorded::read(
            &written(|value| value["toolchain"] = atomos_json::Value::Null),
            &Builder {
                commit: Some(BUILDER.to_owned()),
                toolchain: None,
            },
        )
        .expect("a record stating no compiler, read by an atomos stating none");
        assert_eq!(read.toolchain, None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUILD-707. Technique: property. Oracle: the
        /// invariant that a record keeps what it names -- the commit, dirty
        /// or not, and the compiler a build writes read back as written, by
        /// an atomos that says the same.
        #[test]
        fn a_record_keeps_its_commit_and_its_compiler(
            dirty in proptest::bool::ANY,
            toolchain in proptest::option::of(("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", "[0-9a-f]{40}")),
        ) {
            let toolchain = toolchain.map(|(release, commit)| Toolchain { release, commit });
            let commit = if dirty { format!("{BUILDER}-dirty") } else { BUILDER.to_owned() };
            let text = written(|value| {
                value["commit"] = commit.as_str().into();
                value["toolchain"] = atomos_json::to_value(&toolchain).expect("JSON");
            });
            let builder = Builder {
                commit: Some(commit.clone()),
                toolchain: toolchain.clone(),
            };
            let read = Recorded::read(&text, &builder).expect("read");
            proptest::prop_assert_eq!((read.commit, read.toolchain), (Some(commit), toolchain));
        }
    }

    /// Verifies: REQ-BUILD-709. Technique: equivalence partitioning over a
    /// recorded package against the recorded state's index -- named alike,
    /// by another SHA-256, not at all, one with no SHA-256 at an address no
    /// index names, and one atomos built. Oracle: Q-328
    /// -- a record changed after it was written is refused before any step
    /// runs, naming the package; a build from no record is held to nothing.
    #[test]
    fn a_record_s_packages_are_held_to_the_state_s_index_before_any_step() {
        let catalogue = |sha256: &str| {
            crate::index::Catalogue::of(
                &format!(
                    "vim\t1.0-1\tamd64\t{}\tpool/main/vim.deb\t1\t1\t\t\t\tno\t\t\t\t\n\
                     busybox-static\t1.0-1\tamd64\t{}\tpool/main/busybox-static.deb\t1\t1\t\t\t\tno\t\t\t\t\n",
                    sha256.repeat(64),
                    "2".repeat(64)
                ),
                "debian",
                Some(crate::index::Component::Main),
            )
            .expect("a catalogue")
        };
        let recorded = recorded();
        assert_eq!(super::indexed(Some(&recorded), &catalogue("1")), Ok(()));
        assert_eq!(super::indexed(None, &catalogue("9")), Ok(()));
        assert_eq!(
            super::indexed(Some(&recorded), &catalogue("9")),
            Err(Refusal(format!(
                "the record names vim 1.0-1 (amd64), its .deb {}, and the recorded state's \
                 index names its .deb {}: the record was changed after it was written",
                "1".repeat(64),
                "9".repeat(64)
            )))
        );
        assert_eq!(
            super::indexed(Some(&recorded), &crate::index::Catalogue::default()),
            Err(Refusal(format!(
                "the record names vim 1.0-1 (amd64), its .deb {}, and the recorded state's \
                 index names no package at its address: the record was changed after it was \
                 written",
                "1".repeat(64)
            )))
        );
        // One with no SHA-256, at an address no index names: refused too.
        let unnamed = Recorded {
            packages: vec![Package {
                sha256: None,
                ..package("vim", "1")
            }],
            ..recorded.clone()
        };
        assert_eq!(
            super::indexed(Some(&unnamed), &crate::index::Catalogue::default()),
            Err(Refusal(
                "the record names vim 1.0-1 (amd64), its .deb named by no index, and the \
                 recorded state's index names no package at its address: the record was changed \
                 after it was written"
                    .to_owned()
            ))
        );
        // A package atomos built is at no address of the archive's.
        let built = Recorded {
            packages: vec![Package {
                path: None,
                built_from: Some("https://example.org/zfs.tar.gz".to_owned()),
                ..package("atomos-openzfs", "a")
            }],
            ..recorded
        };
        assert_eq!(
            super::indexed(Some(&built), &crate::index::Catalogue::default()),
            Ok(())
        );
    }

    #[test]
    fn a_record_whose_archive_state_is_none_or_not_its_own_is_refused() {
        let unknown = read(&written(|value| {
            value["archive"]["state"] = atomos_json::Value::Null;
        }));
        assert_eq!(
            unknown,
            Err(Refusal(
                "the record's build never knew the state of the archive it installed from \
                 (Debian's archive, not answered): there is no state to build from"
                    .to_owned()
            ))
        );
        let garbled = read(&written(|value| value["archive"]["state"] = "abc".into()));
        assert_eq!(
            garbled,
            Err(Refusal(
                "the record's state of the archive, `abc`, is no SHA-256".to_owned()
            ))
        );
        let bare = read(&written(|value| {
            value["archive"]["releases"] = atomos_json::json!([]);
        }));
        assert!(bare.is_err_and(|refused| refused.0.contains("none of the release files")),);
        let changed = read(&written(|value| {
            value["archive"]["releases"][0]["date"] = 1.into();
        }));
        assert!(changed.is_err_and(|refused| refused.0.contains("changed after it was written")),);
    }

    #[test]
    fn a_state_is_read_as_sixty_four_hex_digits_and_nothing_else() {
        assert_eq!(unhex(&"ab".repeat(32)), Some([0xab; 32]));
        for wrong in [
            "ab".repeat(31),
            "zz".repeat(32),
            "\u{e9}".repeat(32),
            "+1".repeat(32),
        ] {
            assert_eq!(unhex(&wrong), None, "{wrong}");
        }
    }

    #[test]
    fn the_same_configuration_variables_and_plan_are_the_record_s_build() {
        let recorded = recorded();
        let same_file = "0a".repeat(32);
        let filled = |value: &str| filled(value, &same_file);
        assert_eq!(
            recorded.matches("gw", &filled("abc"), &plan("packages", Key::root())),
            Ok(())
        );
        let refused = |configuration: &str, variables: &[Variable], plan: &Plan| {
            recorded
                .matches(configuration, variables, plan)
                .expect_err("refused")
                .0
        };
        let same = plan("packages", Key::root());
        assert_eq!(
            refused("office", &filled("abc"), &same),
            "the record is of the configuration `gw`, and this one is `office`"
        );
        assert_eq!(
            refused("gw", &[], &same),
            "the record's variable `release` of atomos.project.yaml is not declared now"
        );
        // Another value is said to be one, and neither is said: no value of
        // a variable is said in any line.
        let other = refused("gw", &filled("secret-def"), &same);
        assert_eq!(
            other,
            "the variable `revision` of gw.atomos.yaml has another value now than the record's"
        );
        let mut altered = filled("abc");
        altered[0].sha256 = Some("0b".repeat(32));
        assert_eq!(
            refused("gw", &altered, &same),
            format!(
                "the variable `release` of atomos.project.yaml read a file of SHA-256 {} now, \
                 and the record's a file of SHA-256 {same_file}",
                "0b".repeat(32)
            )
        );
        // A command's variable whose record names a file's SHA-256, as no
        // build writes one: the SHA-256 is said, not the value.
        let mut naming_a_file = filled("abc");
        naming_a_file[1].sha256 = Some(same_file.clone());
        let by_a_file = Recorded {
            variables: naming_a_file,
            ..recorded.clone()
        };
        assert_eq!(
            by_a_file
                .matches("gw", &filled("abc"), &same)
                .expect_err("refused")
                .0,
            format!(
                "the variable `revision` of gw.atomos.yaml read no file now, and the record's a \
                 file of SHA-256 {same_file}"
            )
        );
        let mut elsewhere = filled("abc");
        elsewhere[1].from = "/usr/bin/git describe".to_owned();
        assert_eq!(
            refused("gw", &elsewhere, &same),
            "the variable `revision` of gw.atomos.yaml is filled from /usr/bin/git describe now, \
             and the record's from /usr/bin/git rev-parse HEAD"
        );
        // One name in two files is two variables.
        let mut moved = filled("abc");
        moved[1].file = "atomos.project.yaml".to_owned();
        assert_eq!(
            refused("gw", &moved, &same),
            "the record's variable `revision` of gw.atomos.yaml is not declared now"
        );
        let mut more = filled("abc");
        more.push(Variable {
            file: "gw.atomos.yaml".to_owned(),
            name: "branch".to_owned(),
            from: crate::variables::LITERAL.to_owned(),
            value: atomos_json::json!("main"),
            sha256: None,
        });
        assert_eq!(
            refused("gw", &more, &same),
            "the variable `branch` of gw.atomos.yaml is declared now, and the record has none of \
             that name there"
        );
        assert!(
            refused("gw", &filled("abc"), &Plan { steps: Vec::new() })
                .starts_with("the plan has 0 steps, and the record's 1: ")
        );
        let rekeyed = refused(
            "gw",
            &filled("abc"),
            &plan("packages", Key::root().beyond(&[1; 32])),
        );
        assert!(
            rekeyed.starts_with("step 1, `Install packages: vim` of packages, is keyed "),
            "{rekeyed}"
        );
        assert!(
            rekeyed.contains(&format!("of packages, {}: ", Key::root())),
            "{rekeyed}"
        );
        let other = refused("gw", &filled("abc"), &plan("apt", Key::root()));
        assert!(other.contains("of apt, is keyed"), "{other}");
    }

    #[test]
    fn the_image_holds_the_record_s_packages_and_no_other() {
        let recorded = recorded();
        assert_eq!(recorded.holds(&[package("vim", "1")]), Ok(()));
        assert_eq!(
            recorded.holds(&[package("vim", "3")]),
            Err(Refusal(format!(
                "the image has vim 1.0-1 (amd64), its .deb {}, which the record's does not",
                "3".repeat(64)
            )))
        );
        assert_eq!(
            recorded.holds(&[]),
            Err(Refusal(format!(
                "the record's image has vim 1.0-1 (amd64), its .deb {}, which this one does not",
                "1".repeat(64)
            )))
        );
        let unnamed = Package {
            sha256: None,
            ..package("vim", "1")
        };
        assert!(
            recorded
                .holds(&[package("vim", "1"), unnamed])
                .is_err_and(|refused| refused.0.contains("its .deb named by no index")),
        );
    }

    #[test]
    fn a_build_from_no_record_is_held_to_nothing() {
        let catalogue = crate::index::Catalogue::of(
            &format!(
                "vim\t1.0-1\tamd64\t{}\tpool/main/vim.deb\t1\t1\t\t\t\tno\t\t\t\t\n",
                "1".repeat(64)
            ),
            "debian",
            Some(crate::index::Component::Main),
        )
        .expect("a catalogue");
        let mut tree = atomos_modulekit::rootfs::Rootfs::new();
        assert_eq!(super::held(None, (&tree, &[]), &catalogue), Ok(()));
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: vim\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n",
            0o644,
        )
        .expect("written");
        assert_eq!(
            super::held(Some(&recorded()), (&tree, &[]), &catalogue),
            Ok(())
        );
        assert!(
            super::held(
                Some(&recorded()),
                (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
                &catalogue,
            )
            .is_err_and(|refused| refused.0.starts_with("the record's image has vim")),
        );
        // A dpkg database that does not read: refused, never read as a tree
        // that holds nothing.
        let mut unreadable = atomos_modulekit::rootfs::Rootfs::new();
        unreadable
            .write("/var/lib/dpkg/status", b"Package: vim\n", 0o644)
            .expect("written");
        let refused = super::held(Some(&recorded()), (&unreadable, &[]), &catalogue)
            .expect_err("a database that does not read");
        assert!(refused.0.contains("has no Status"), "{}", refused.0);
    }

    #[test]
    fn a_package_atomos_built_is_held_to_the_sha256_its_step_noted() {
        // No index names it: a build from the record is held to the SHA-256
        // of the file the record's build installed, as the step that
        // installed it this time noted it -- and to nothing in the tree.
        let mut tree = atomos_modulekit::rootfs::Rootfs::new();
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: atomos-openzfs\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 1.0-1\n",
            0o644,
        )
        .expect("written");
        let source = "https://example.org/zfs-1.0.tar.gz";
        let recorded = Recorded {
            packages: vec![Package {
                path: None,
                built_from: Some(source.to_owned()),
                ..package("atomos-openzfs", "a")
            }],
            ..recorded()
        };
        let noted = |sha256: &str| atomos_modulekit::packages::Built {
            name: "atomos-openzfs".to_owned(),
            version: "1.0-1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.repeat(64),
            source: source.to_owned(),
        };
        let catalogue = crate::index::Catalogue::default();
        let held = |built: &[atomos_modulekit::packages::Built]| {
            super::held(Some(&recorded), (&tree, built), &catalogue)
        };
        assert_eq!(held(&[noted("a")]), Ok(()));
        for built in [&[noted("b")][..], &[]] {
            assert!(
                held(built)
                    .is_err_and(|refused| refused.0.starts_with("the image has atomos-openzfs")),
                "{built:?}"
            );
        }
    }

    /// A fetcher that notes what it is asked for ahead, and answers a
    /// package of `vim` bytes for any address it is waited on for.
    #[derive(Default)]
    struct Noting {
        ahead: std::sync::Mutex<Vec<Vec<String>>>,
    }

    impl crate::pool::Fetcher for Noting {
        fn ahead(&self, wanted: Vec<Wanted>) {
            self.ahead
                .lock()
                .expect("held by nobody")
                .extend(wanted.into_iter().map(|one| one.sources));
        }

        fn have(&self, wanted: &Wanted) -> Result<std::fs::File, crate::upstream::Unfetched> {
            let answering = |_: &str, _: u64| Ok(b"vim".to_vec());
            crate::pool::Fetcher::have(&answering, wanted)
        }
    }

    /// The package at `path`, its bytes `vim`, wanted into `directory`.
    fn wanted(path: &str, directory: &std::path::Path) -> Wanted {
        let sha256 = crate::manifest::digest(b"vim");
        Wanted {
            sources: vec![path.to_owned()],
            into: directory.join(format!("{sha256}.deb")),
            sha256,
            size: 3,
            need: 0,
        }
    }

    #[test]
    fn the_programs_are_given_only_a_package_the_record_names() {
        let recorded = recorded();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let noting = Noting::default();
        let origin = Origin::Archive(Mirrors::network());
        let given = Taken::new(Some(&recorded), &origin, &noting);
        let vim = "debian/pool/main/vim.deb";
        let emacs = "debian/pool/main/emacs.deb";
        let mut file = crate::pool::Fetcher::have(&given, &wanted(vim, directory.path()))
            .expect("a package the record names");
        let mut read = String::new();
        std::io::Read::read_to_string(&mut file, &mut read).expect("read");
        assert_eq!(read, "vim");
        assert_eq!(
            crate::pool::Fetcher::have(&given, &wanted(emacs, directory.path()))
                .map_err(|error| error.to_string())
                .err(),
            Some(
                "not as recorded: the programs want debian/pool/main/emacs.deb, which the \
                 record does not name among its packages"
                    .to_owned()
            )
        );
        // Asked for ahead, what the record does not name is left out.
        crate::pool::Fetcher::ahead(
            &given,
            vec![
                wanted(vim, directory.path()),
                wanted(emacs, directory.path()),
            ],
        );
        assert_eq!(
            *noting.ahead.lock().expect("held by nobody"),
            [vec![format!("http://deb.debian.org/{vim}")]]
        );
        // A build from no record is given whatever the verified index names.
        let any = Taken::new(None, &origin, &noting);
        assert!(crate::pool::Fetcher::have(&any, &wanted(emacs, directory.path())).is_ok());
        assert!(
            format!("{any:?}").starts_with("Taken { origin: Archive("),
            "{any:?}"
        );
    }

    // Requirement Q-635 Q2: a package is asked of the build machine's
    // mirror, then Debian's network, then snapshot.debian.org for a state
    // the archive moved on from. Technique: partition over the origins;
    // oracle: decision 0357's order.
    #[test]
    fn a_package_is_asked_of_every_place_the_build_takes_it_from_in_order() {
        let vim = "debian/pool/main/vim.deb";
        let mirror = "http://ftp.de.debian.org/debian/pool/main/vim.deb";
        let network = "http://deb.debian.org/debian/pool/main/vim.deb";
        assert_eq!(
            Origin::Archive(Mirrors::network()).addresses(vim),
            [network]
        );
        let raced = Mirrors::network().raced("debian", "http://ftp.de.debian.org/debian");
        assert_eq!(
            Origin::Archive(raced.clone()).addresses(vim),
            [mirror, network]
        );
        // A state no import of snapshot.debian.org holds: the mirrors alone.
        let pinned = Origin::Pinned(raced, crate::snapshot::Snapshot::default());
        assert_eq!(pinned.addresses(vim), [mirror, network]);
        let noting = Noting::default();
        let taken = Taken::new(None, &pinned, &noting);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        crate::pool::Fetcher::ahead(&taken, vec![wanted(vim, directory.path())]);
        assert_eq!(
            *noting.ahead.lock().expect("held by nobody"),
            [vec![mirror.to_owned(), network.to_owned()]]
        );
    }

    // Requirement Q-635 Q2 and the brief's breaker: a package a raced
    // mirror serves other than its index names is refused by its digest
    // and taken from Debian's network, the mirror said. Technique: one
    // tampered answer and its contrast; oracle: the index's SHA-256.
    #[test]
    fn a_package_a_mirror_tampered_with_is_taken_from_the_network_and_the_mirror_said() {
        let vim = "debian/pool/main/v/vim.deb";
        let mirror = "http://ftp.de.debian.org/debian/pool/main/v/vim.deb";
        let network = "http://deb.debian.org/debian/pool/main/v/vim.deb";
        let origin =
            Origin::Archive(Mirrors::network().raced("debian", "http://ftp.de.debian.org/debian"));
        let sha256 = crate::manifest::digest(b"vim");
        let serving = |at_the_mirror: &'static [u8]| {
            move |url: &str| -> Result<Vec<u8>, Unfetched> {
                Ok(if url == mirror {
                    at_the_mirror.to_vec()
                } else {
                    assert_eq!(url, network);
                    b"vim".to_vec()
                })
            }
        };
        let (bytes, passed) = origin
            .fetch(vim, &serving(b"vim, and more"), Some(&sha256))
            .expect("from the network");
        assert_eq!(bytes, b"vim");
        assert_eq!(passed.len(), 1, "{passed:?}");
        assert_eq!(passed[0].place, mirror);
        assert!(
            passed[0].why.starts_with("its SHA-256 is "),
            "{}",
            passed[0].why
        );
        // The mirror's own bytes, where they are the index's: nothing
        // passed over.
        assert_eq!(
            origin.fetch(vim, &serving(b"vim"), Some(&sha256)).ok(),
            Some((b"vim".to_vec(), Vec::new()))
        );
    }

    /// Verifies: REQ-CONTAINER-104. Technique: partition, the record's
    /// images as packed, another digest, one packed alone and one named
    /// alone. Oracle: Q-328 -- a build from a record takes exactly its
    /// inputs and gives its images, or is refused naming the first that
    /// differs.
    #[test]
    fn a_build_from_a_record_is_held_to_the_container_images_it_names() {
        let base = atomos_oci::image::Layer::of(&[]).expect("an empty base");
        let packed = |program: &[u8]| {
            let programs = crate::deliver::Programs::from([(
                atomos_programs::POOLS.name.to_owned(),
                program.to_vec(),
            )]);
            let image = atomos_modulekit::module::Packs {
                name: "service",
                program: &atomos_programs::POOLS,
                arguments: &[],
                user: std::num::NonZeroU32::MIN,
                group: 1,
            };
            crate::containers::asked(vec![image], &programs, Some(&base))
                .expect("asked")
                .expect("an image")
                .packed(&crate::store::Cache::none())
                .expect("packed")
        };
        let (one, other) = (packed(b"a"), packed(b"b"));
        let manifest = one.archive.images[0].manifest.to_string();
        let naming = |containers: &[(&str, &str)]| Recorded {
            containers: (containers.iter())
                .map(|(name, digest)| ((*name).to_owned(), (*digest).to_owned()))
                .collect(),
            ..recorded()
        };
        let held = naming(&[("service", &manifest)]);
        assert_eq!(containers_held(Some(&held), Some(&one)), Ok(()));
        // What a record a build wrote names, read back as the build from it
        // is held to.
        let written = crate::manifest::Manifest {
            containers: Some(crate::manifest::Containers::of(
                &one,
                &crate::sbom::crates::Lists::new(),
            )),
            ..crate::manifest::tests::a_record()
        };
        let read = Recorded::earlier(&written.json()).expect("a record");
        assert_eq!(read.containers, held.containers);
        assert_eq!(containers_held(None, Some(&one)), Ok(()));
        assert_eq!(containers_held(Some(&naming(&[])), None), Ok(()));
        let differs = containers_held(Some(&held), Some(&other));
        let digest = other.archive.images[0].manifest.to_string();
        assert_eq!(
            differs,
            Err(Refusal(format!(
                "the container image service is {digest}, and the record names {manifest}"
            )))
        );
        assert_eq!(
            containers_held(Some(&naming(&[])), Some(&one)),
            Err(Refusal(
                "the container image service was packed, and the record names it not there"
                    .to_owned()
            ))
        );
        assert_eq!(
            containers_held(Some(&held), None),
            Err(Refusal(
                "the record names the container image service, and the build packed none such"
                    .to_owned()
            ))
        );
    }
}
