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
//!   commit is taken with a warning ([decision 0068](../../../../docs/decisions/0068-every-program-names-its-commit.md)):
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
mod tests;
