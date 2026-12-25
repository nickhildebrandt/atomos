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
//!   commit is taken with a warning ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md));
//! - **the configuration** as it was rendered -- every variable with the value
//!   it had, and every step of the plan by its key, which covers the
//!   configuration, each file it names, the modules and the key material;
//! - **the archive's state**, its release files taken from
//!   snapshot.debian.org at the import each is in and held to the state the
//!   record names ([`crate::upstream::recall`]) -- never from the archive as
//!   it is now;
//! - **every package**, from the cache where it is kept, else from that
//!   import, each one the record names and held to its SHA-256: the indexes
//!   of the recorded state are what the extractor chooses from, and the image
//!   is held to the record's list of them after the steps have run.
//!
//! Wherever an input cannot be had as recorded, the build is refused, naming
//! the input ([`Refusal`]): it is a build of other inputs, which is a new
//! build, not this one again.

use std::time::SystemTime;

use atomos_config::warnings::{self, Warning};
use atomos_modulekit::packages::Built;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_oci::fetch::Wanted;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::manifest::{Archive, Package, Variable};
use crate::mirror::{Mirrors, PassedOver};
use crate::plan::Plan;
use crate::snapshot::{Patience, Snapshot};
use crate::store::Cache;
use crate::upstream::{self, Fetch, Heard, ReleaseFile, Unfetched};
use crate::variables::Filled;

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
    /// The configuration's `name`.
    pub configuration: String,
    /// The archive its packages came from, when a step installed any.
    pub archive: Option<Archive>,
    /// Every variable the configuration was rendered with.
    pub variables: Vec<Variable>,
    /// Every step of the plan, in order.
    pub steps: Vec<Step>,
    /// Every package installed in the image.
    pub packages: Vec<Package>,
    /// Every package the initramfs carries something of.
    pub initramfs: Vec<Package>,
}

/// A record as the build writes it ([`crate::manifest::Manifest`]): every
/// field it has named, and a field it has not refused -- no record of
/// another form is read (decision 0082). What a build from it does not take
/// is only held to be there.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole {
    atomos: String,
    commit: Option<String>,
    configuration: String,
    archive: Option<Archive>,
    variables: Vec<Variable>,
    steps: Vec<Step>,
    packages: Vec<Package>,
    initramfs: Vec<Package>,
    #[serde(rename = "built")]
    _built: IgnoredAny,
    #[serde(rename = "version")]
    _version: IgnoredAny,
    #[serde(rename = "image")]
    _image: IgnoredAny,
    #[serde(rename = "outputs")]
    _outputs: IgnoredAny,
    #[serde(rename = "release")]
    _release: IgnoredAny,
    #[serde(rename = "tooling")]
    _tooling: IgnoredAny,
    #[serde(rename = "laid")]
    _laid: IgnoredAny,
    #[serde(rename = "warnings")]
    _warnings: IgnoredAny,
    #[serde(rename = "requirements")]
    _requirements: IgnoredAny,
    #[serde(rename = "hardware_warnings")]
    _hardware_warnings: IgnoredAny,
}

impl From<Whole> for Recorded {
    fn from(whole: Whole) -> Self {
        Self {
            atomos: whole.atomos,
            commit: whole.commit,
            configuration: whole.configuration,
            archive: whole.archive,
            variables: whole.variables,
            steps: whole.steps,
            packages: whole.packages,
            initramfs: whole.initramfs,
        }
    }
}

/// One step of the plan, as the record names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Step {
    /// The module that did it.
    pub module: String,
    /// What it did, in the module's words.
    pub summary: String,
    /// Its key, whole.
    pub key: String,
}

/// The archive's state a record names, and the release files it is the
/// digest of.
type Locked<'r> = ([u8; 32], &'r [ReleaseFile]);

/// The atomos this is, which a record has to have been built by.
pub(crate) const ATOMOS: &str = env!("CARGO_PKG_VERSION");

impl Recorded {
    /// The record a build wrote, read: its inputs, if this atomos -- of the
    /// commit `commit`, as it says it to `--version`, where it knows it --
    /// can build from them.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: it is no record of a build, another atomos built it --
    /// another version, or another commit of this one -- the commit of the
    /// atomos that built it or of this one is not known, or the archive's
    /// state it names is no state, or not the one its release files make.
    pub fn read(text: &str, commit: Option<&str>) -> Result<Self, Refusal> {
        let unread = |error: serde_json::Error| {
            Refusal(format!(
                "it is not the record of a build: {}",
                atomos_error::said(&error)
            ))
        };
        let recorded = Self::from(serde_json::from_str::<Whole>(text).map_err(unread)?);
        if recorded.atomos != ATOMOS {
            return Err(Refusal(format!(
                "the record was built by atomos {}, and this is atomos {ATOMOS}: the atomos that \
                 builds is an input too",
                recorded.atomos
            )));
        }
        identified(recorded.commit.as_deref(), commit)?;
        recorded.state()?;
        Ok(recorded)
    }

    /// The record of the build before, read for what it says of the build
    /// -- whichever atomos wrote it, unlike [`Self::read`]: none where it is
    /// no record that this atomos can read at all.
    #[must_use]
    pub fn earlier(text: &str) -> Option<Self> {
        serde_json::from_str::<Whole>(text).ok().map(Self::from)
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
    /// configuration, rendered with the same variables into the same plan,
    /// step by step and key by key.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first input that differs.
    pub fn matches(
        &self,
        configuration: &str,
        variables: &[Filled],
        plan: &Plan,
    ) -> Result<(), Refusal> {
        if self.configuration != configuration {
            return Err(Refusal(format!(
                "the record is of the configuration `{}`, and this one is `{configuration}`",
                self.configuration
            )));
        }
        for then in &self.variables {
            let Some(now) = variables.iter().find(|now| now.name == then.name) else {
                return Err(Refusal(format!(
                    "the record's variable `{}` is not declared now",
                    then.name
                )));
            };
            if (&now.from, &now.value) != (&then.from, &then.value) {
                return Err(Refusal(format!(
                    "the variable `{}` is `{}` now, from {}, and the record's is `{}`, from {}",
                    then.name, now.value, now.from, then.value, then.from
                )));
            }
        }
        if let Some(now) = variables
            .iter()
            .find(|now| !self.variables.iter().any(|then| then.name == now.name))
        {
            return Err(Refusal(format!(
                "the variable `{}` is declared now, and the record has none of that name",
                now.name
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
            .chain(&self.initramfs)
            .any(|package| package.path.as_deref() == Some(path))
    }

    /// Whether the image holds the packages the record names, and the
    /// initramfs the one it names -- every one by name, version,
    /// architecture and SHA-256, and no other.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first package that differs.
    pub fn holds(&self, packages: &[Package], initramfs: &[Package]) -> Result<(), Refusal> {
        let differs = |now: &[Package], then: &[Package], what: &str| {
            if let Some(more) = now.iter().find(|package| !then.contains(package)) {
                return Some(format!(
                    "the {what} has {}, which the record's does not",
                    said(more)
                ));
            }
            then.iter()
                .find(|package| !now.contains(package))
                .map(|less| {
                    format!(
                        "the record's {what} has {}, which this one does not",
                        said(less)
                    )
                })
        };
        differs(packages, &self.packages, "image")
            .or_else(|| differs(initramfs, &self.initramfs, "initramfs"))
            .map_or(Ok(()), |why| Err(Refusal(why)))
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

/// A SHA-256 written in hex, as bytes.
fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

/// Whether the tree a build's steps made holds what its record names, for a
/// build from one ([`Recorded::holds`]): the packages `dpkg` says are
/// installed, as the verified indexes name them or as the steps noted the
/// packages atomos built (`built`), and the rescue shell's --
/// asked once the steps have run, before anything is packed.
///
/// # Errors
///
/// A [`Refusal`] naming the first package that differs.
pub fn held(
    recorded: Option<&Recorded>,
    (tree, built): (&Rootfs, &[Built]),
    catalogue: &crate::index::Catalogue,
    rescue: Option<&crate::rescue::Shell>,
) -> Result<(), Refusal> {
    recorded.map_or(Ok(()), |recorded| {
        let installed = crate::manifest::installed(tree, catalogue, built)
            .map_err(|error| Refusal(atomos_error::said(&error)))?;
        recorded.holds(
            &installed,
            rescue.map_or(&[], |shell| std::slice::from_ref(&shell.package)),
        )
    })
}

/// Where a build takes what it installs from: the archive as it is now, from
/// the build machine's mirrors, or the imports of snapshot.debian.org a
/// record's state is in -- or a lock list's, where the archive no longer has
/// a file of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The archive, as it is now, from the build machine's mirrors.
    Archive(Mirrors),
    /// The archive as it was, for a build from a record.
    Snapshot(Snapshot),
    /// The archive as it was, for a build of a lock list whose state the
    /// archive has moved on from ([`crate::lock`]): each file from the
    /// build machine's mirrors first, where they still have it -- a stable
    /// release's mirror keeps a superseded package until its next point
    /// release, and an index by its hash for a while -- and else from
    /// snapshot.debian.org. What any serves is held to the hash it has to
    /// have by whoever asked, as every file is.
    Pinned(Mirrors, Snapshot),
}

impl Origin {
    /// Where the file at `path` below the archives' root is taken from, in
    /// the order it is asked: the build machine's mirrors; snapshot.debian.org's
    /// imports; or the mirrors first and the imports after them.
    #[must_use]
    pub fn addresses(&self, path: &str) -> Vec<String> {
        match self {
            Self::Archive(mirrors) => mirrors.places(path),
            Self::Snapshot(taken) => taken.addresses(path),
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
    /// Why it could not be had: for a lock list's state, why
    /// snapshot.debian.org could not give it, the archive not having it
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
            Self::Snapshot(taken) => snapshot(taken),
            Self::Pinned(mirrors, taken) => mirrored(mirrors).or_else(|missing| {
                tracing::debug!(
                    "{path}: {}; from snapshot.debian.org",
                    atomos_error::said(&missing)
                );
                snapshot(taken)
            }),
        }
    }
}

/// What a build hears of the archive it installs from: the archive asked as
/// it is now, of the build machine's `mirrors` ([`upstream::ask`]), or --
/// for a build from a record -- the state the record names, from
/// snapshot.debian.org ([`upstream::recall`]). And where it takes the
/// indexes and packages from. snapshot.debian.org's import of the state is
/// waited for as `patience` waits.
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
            let (heard, snapshot) = upstream::recall(registry, (&state, releases), fetch, patience)
                .map_err(|error| Refusal(atomos_error::said(&error)))?;
            Ok((heard, Origin::Snapshot(snapshot)))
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
    /// build machine's mirrors, or snapshot.debian.org's imports.
    fn placed(&self, wanted: &Wanted) -> Result<Wanted, Unfetched> {
        let path = wanted.sources.first().map_or("", String::as_str);
        if self.recorded.is_some_and(|recorded| !recorded.names(path)) {
            return Err(Unfetched::Unrecorded {
                path: path.to_owned(),
            });
        }
        let sources = self.origin.addresses(path);
        if sources.is_empty() {
            return Err(Unfetched::from(Box::new(
                crate::snapshot::Error::Unrecorded {
                    path: path.to_owned(),
                },
            )));
        }
        Ok(Wanted {
            sources,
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
        variables: &[Filled],
    ) -> Result<Self, Refusal> {
        recorded.matches(configuration, variables, self.plan())?;
        Ok(Self {
            recorded: Some(recorded),
            ..self
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::step::Step as Planned;
    use atomos_oci::fetch::Wanted;

    use super::{ATOMOS, Origin, Recorded, Refusal, Step, Taken, unhex, warning};
    use crate::keys::Key;
    use crate::manifest::{Archive, Package, Variable};
    use crate::mirror::Mirrors;
    use crate::plan::{self, Plan};
    use crate::upstream::{Named, ReleaseFile, Unfetched, state_of};
    use crate::variables::Filled;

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

    /// The record `text`, read by an atomos of [`BUILDER`].
    fn read(text: &str) -> Result<Recorded, Refusal> {
        Recorded::read(text, Some(BUILDER))
    }

    /// The record of a build of `gw`: one variable, one step, one package
    /// and the rescue shell's.
    fn recorded() -> Recorded {
        let releases = vec![release()];
        Recorded {
            atomos: ATOMOS.to_owned(),
            commit: Some(BUILDER.to_owned()),
            configuration: "gw".to_owned(),
            archive: Some(Archive {
                source: "Debian's archive".to_owned(),
                answered: true,
                state: Some(hex::encode(state_of(&releases))),
                as_of: None,
                epoch: Some(1_795_252_544),
                releases,
            }),
            variables: vec![Variable {
                name: "revision".to_owned(),
                from: "/usr/bin/git rev-parse HEAD".to_owned(),
                value: "abc".to_owned(),
            }],
            steps: vec![Step {
                module: "packages".to_owned(),
                summary: "Install packages: vim".to_owned(),
                key: Key::root().to_string(),
            }],
            packages: vec![package("vim", "1")],
            initramfs: vec![package("busybox-static", "2")],
        }
    }

    fn filled(value: &str) -> Vec<Filled> {
        vec![Filled {
            name: "revision".to_owned(),
            from: "/usr/bin/git rev-parse HEAD".to_owned(),
            value: value.to_owned(),
        }]
    }

    fn plan(module: &'static str, key: Key) -> Plan {
        let module = atomos_modulekit::module::ModuleId::new(module);
        Plan {
            steps: vec![plan::Planned {
                step: Planned::new(module, "Install packages: vim", Limit::minutes(1)),
                module,
                key,
                installs: true,
            }],
        }
    }

    /// The seeds of the fuzz target `read_build_record`, each by its file's
    /// name and its text as [`written`] writes it; the dirty one's commit
    /// `dirty`.
    fn seeds(dirty: &str) -> [(&'static str, String); 6] {
        [
            (
                "record.json",
                written(|value| {
                    value["outputs"] = serde_json::json!([
                        {"format": "uki", "bytes": 1, "sha256": "ab".repeat(32)},
                        {"format": "root", "bytes": 2, "sha256": "ef".repeat(32)},
                    ]);
                }),
            ),
            (
                "laid.json",
                written(|value| {
                    value["laid"] = serde_json::json!([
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
                "nothing-installed.json",
                written(|value| {
                    value["archive"] = serde_json::Value::Null;
                    for none in ["packages", "steps", "initramfs"] {
                        value[none] = serde_json::json!([]);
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
    /// carries reads, decision 0318) and the one that
    /// installed nothing are taken, the dirty one by its own mark; the one
    /// by another atomos is refused for its version, and the one whose
    /// release files do not make its state for that.
    #[test]
    fn the_fuzz_target_s_seeds_are_written_by_the_build_s_writer() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/read_build_record");
        let dirty = format!("{BUILDER}-dirty");
        let seeds = seeds(&dirty);
        let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
        for (name, text) in &seeds {
            let path = corpus.join(name);
            if blessing {
                std::fs::write(&path, text).expect("the seed written");
            }
            let kept = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!(
                    "{} could not be read; ATOMOS_BLESS=1 writes it: {}",
                    path.display(),
                    atomos_error::said(&error)
                )
            });
            assert!(
                &kept == text,
                "{} is other than the build writes a record; ATOMOS_BLESS=1 writes it again",
                path.display()
            );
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
            ("nothing-installed.json", BUILDER),
            ("dirty.json", dirty.as_str()),
        ] {
            let taken = Recorded::read(seed(name), Some(commit));
            assert!(taken.is_ok(), "{name}: {taken:?}");
        }
        let nothing = Recorded::read(seed("nothing-installed.json"), Some(BUILDER))
            .unwrap_or_else(|refusal| panic!("{}", refusal.0));
        assert_eq!((nothing.archive, nothing.packages.len()), (None, 0));
        assert_eq!(
            Recorded::read(seed("another-atomos.json"), Some(BUILDER)),
            Err(Refusal(format!(
                "the record was built by atomos 0.0.1, and this is atomos {ATOMOS}: the atomos \
                 that builds is an input too"
            ))),
            "refused for its version, and for nothing else"
        );
        assert_eq!(
            Recorded::read(seed("state-not-made.json"), Some(BUILDER)),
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

    /// The record of [`recorded`]'s build as the build writes it, as JSON,
    /// after `change` changed it.
    fn written(change: impl FnOnce(&mut serde_json::Value)) -> String {
        let record = recorded();
        let key = record.steps[0].key.clone();
        let written = crate::manifest::Manifest {
            commit: record.commit,
            release: "trixie".to_owned(),
            archive: record.archive,
            variables: record.variables,
            steps: vec![crate::manifest::Step {
                module: "packages",
                summary: "Install packages: vim".to_owned(),
                key,
                from_cache: false,
            }],
            packages: record.packages,
            initramfs: record.initramfs,
            ..crate::manifest::tests::a_record()
        };
        let mut value: serde_json::Value = serde_json::from_str(&written.json()).expect("JSON");
        change(&mut value);
        value.to_string()
    }

    #[test]
    fn a_record_is_read_as_the_inputs_it_names() {
        assert_eq!(read(&written(|_| {})), Ok(recorded()));
        // A build that installed nothing names no archive, and is one too.
        let nothing =
            read(&written(|value| value["archive"] = serde_json::Value::Null)).expect("read");
        assert_eq!(nothing.state(), Ok(None));
    }

    #[test]
    fn a_record_with_a_field_of_another_form_or_without_one_is_refused() {
        // Every field the build writes is named, and no other read: the
        // base image's line of an atomos before, or a field left out, is a
        // record of another form, which is not read (decision 0082).
        assert_eq!(read(&written(|_| ())), Ok(recorded()));
        let based = written(|value| value["base"] = "debian:trixie".into());
        let refused = read(&based).expect_err("another form");
        assert!(
            refused.0.starts_with("it is not the record of a build: ")
                && refused.0.contains("unknown field `base`"),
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
                    Some(reads)
                ),
                Err(Refusal(format!(
                    "the record was built by atomos {ATOMOS} of {wrote}, and this is atomos \
                     {ATOMOS} of {reads}: the atomos that builds is an input too"
                )))
            );
        }
        // A record that names no commit -- its atomos did not know it, or the
        // key is left out -- whatever this atomos knows of its own.
        let unknown = Refusal(format!(
            "the record names no commit of the atomos {ATOMOS} that built it: that atomos did \
             not know it, and an atomos whose commit is unknown is an input no build can be held \
             to"
        ));
        let without = written(|value| {
            value.as_object_mut().expect("an object").remove("commit");
        });
        let null = written(|value| value["commit"] = serde_json::Value::Null);
        for (text, reads) in [
            (&null, Some(BUILDER)),
            (&without, Some(BUILDER)),
            (&null, None),
            (&without, None),
        ] {
            assert_eq!(Recorded::read(text, reads), Err(unknown.clone()), "{text}");
        }
        // This atomos does not know its own commit: it is held to none.
        for wrote in [BUILDER, dirty.as_str()] {
            assert_eq!(
                Recorded::read(&written(|value| value["commit"] = wrote.into()), None),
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
            Some(&dirty),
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

    #[test]
    fn a_record_whose_archive_state_is_none_or_not_its_own_is_refused() {
        let unknown = read(&written(|value| {
            value["archive"]["state"] = serde_json::Value::Null;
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
            value["archive"]["releases"] = serde_json::json!([]);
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
        assert_eq!(
            recorded.matches("gw", &filled("abc"), &plan("packages", Key::root())),
            Ok(())
        );
        let refused = |configuration: &str, variables: &[Filled], plan: &Plan| {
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
            "the record's variable `revision` is not declared now"
        );
        assert_eq!(
            refused("gw", &filled("def"), &same),
            "the variable `revision` is `def` now, from /usr/bin/git rev-parse HEAD, and the \
             record's is `abc`, from /usr/bin/git rev-parse HEAD"
        );
        let mut more = filled("abc");
        more.push(Filled {
            name: "branch".to_owned(),
            from: "a literal".to_owned(),
            value: "main".to_owned(),
        });
        assert_eq!(
            refused("gw", &more, &same),
            "the variable `branch` is declared now, and the record has none of that name"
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
        let shell = package("busybox-static", "2");
        assert_eq!(
            recorded.holds(&[package("vim", "1")], std::slice::from_ref(&shell)),
            Ok(())
        );
        assert_eq!(
            recorded.holds(&[package("vim", "3")], std::slice::from_ref(&shell)),
            Err(Refusal(format!(
                "the image has vim 1.0-1 (amd64), its .deb {}, which the record's does not",
                "3".repeat(64)
            )))
        );
        assert_eq!(
            recorded.holds(&[], std::slice::from_ref(&shell)),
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
                .holds(
                    &[package("vim", "1"), unnamed],
                    std::slice::from_ref(&shell)
                )
                .is_err_and(|refused| refused.0.contains("its .deb named by no index")),
        );
        assert!(
            recorded
                .holds(&[package("vim", "1")], &[])
                .is_err_and(|refused| refused.0.starts_with("the record's initramfs has busybox")),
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
        assert_eq!(super::held(None, (&tree, &[]), &catalogue, None), Ok(()));
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: vim\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n",
            0o644,
        )
        .expect("written");
        let shell = crate::rescue::Shell {
            program: Vec::new(),
            package: package("busybox-static", "2"),
        };
        assert_eq!(
            super::held(Some(&recorded()), (&tree, &[]), &catalogue, Some(&shell)),
            Ok(())
        );
        assert!(super::held(Some(&recorded()), (&tree, &[]), &catalogue, None).is_err());
        assert!(
            super::held(
                Some(&recorded()),
                (&atomos_modulekit::rootfs::Rootfs::new(), &[]),
                &catalogue,
                Some(&shell)
            )
            .is_err_and(|refused| refused.0.starts_with("the record's image has vim")),
        );
        // A dpkg database that does not read: refused, never read as a tree
        // that holds nothing.
        let mut unreadable = atomos_modulekit::rootfs::Rootfs::new();
        unreadable
            .write("/var/lib/dpkg/status", b"Package: vim\n", 0o644)
            .expect("written");
        let refused = super::held(
            Some(&recorded()),
            (&unreadable, &[]),
            &catalogue,
            Some(&shell),
        )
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
        let shell = crate::rescue::Shell {
            program: Vec::new(),
            package: package("busybox-static", "2"),
        };
        let held = |built: &[atomos_modulekit::packages::Built]| {
            super::held(Some(&recorded), (&tree, built), &catalogue, Some(&shell))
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
        let network = "http://deb.debian.org/debian/pool/main/vim.deb";
        let none = crate::snapshot::Snapshot::default();
        assert_eq!(
            Origin::Archive(Mirrors::network()).addresses(vim),
            [network]
        );
        let raced = Mirrors::network().raced("debian", "http://ftp.de.debian.org/debian");
        assert_eq!(
            Origin::Archive(raced.clone()).addresses(vim),
            ["http://ftp.de.debian.org/debian/pool/main/vim.deb", network]
        );
        // A state no import of snapshot.debian.org holds: the mirrors alone
        // where it is pinned, and nowhere for a build from a record -- said
        // before anything is asked.
        let pinned = Origin::Pinned(raced, none.clone());
        assert_eq!(
            pinned.addresses(vim),
            ["http://ftp.de.debian.org/debian/pool/main/vim.deb", network]
        );
        let snapshot = Origin::Snapshot(none);
        assert_eq!(snapshot.addresses(vim), Vec::<String>::new());
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let noting = Noting::default();
        let taken = Taken::new(None, &snapshot, &noting);
        let refused = crate::pool::Fetcher::have(&taken, &wanted(vim, directory.path()))
            .expect_err("no place has it");
        assert!(
            atomos_error::said(&refused).contains(vim),
            "{}",
            atomos_error::said(&refused)
        );
        crate::pool::Fetcher::ahead(&taken, vec![wanted(vim, directory.path())]);
        assert_eq!(
            *noting.ahead.lock().expect("held by nobody"),
            Vec::<Vec<String>>::new()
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
}
