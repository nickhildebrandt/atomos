// SPDX-License-Identifier: Apache-2.0

//! A workload: a program the project runs in its cluster, from an image
//! (roadmap M5.87; research `platform-services.md` §3.1, §4.3).
//!
//! ```yaml
//! workloads:
//!   - name: shop
//!     image: registry.example.org/shop@sha256:4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011
//!     replicas: 2
//!     memory: 1GiB
//!     database: shop
//!     migrations: { command: [/rails/bin/rails, db:migrate] }
//!     key_value_stores: [shop-cache, shop-jobs]
//!     buckets: [shop-media]
//!     uses:
//!       - { workload: search, restore: together }
//!   - name: search
//!     image: docker.io/getmeili/meilisearch@sha256:9e0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeef
//!     memory: 2GiB
//!     mounts:
//!       - { volume: search-index, path: /meili_data }
//! ```
//!
//! A workload refers to what holds its data by the entry's bare name, and a
//! reference creates nothing: the entry stands at the project's top, so
//! that a workload taken out takes no data with it (§4.1). How many copies
//! run is a choice, but where it mounts a volume: then it runs once, where
//! the volume is ([`crate::workload::placement`]).
//!
//! One type for every workload, whoever declares it: the project file is
//! read into it, and a module of atomos constructs it in code; both pass the
//! same checks ([`crate::workload::Platform::of`]), the trust class a
//! parameter and never a field (§3.3).

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::observation::Metrics;
use super::units::{Program, Size, named};
use super::{at, once, validate_absolute_path};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// One workload.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    /// Its name: its identity's, `/workload/<name>`, and the name it is
    /// reached at, `<name>.<domain>`.
    pub name: Spanned<String>,
    /// The image it runs, pinned by its digest: a fact, required (§4.3).
    /// Read by the one reader of an image's reference,
    /// `atomos_oci::reference`, for every workload whoever declares it, and
    /// refused unless it names a digest; the lock list carries it (roadmap
    /// M5.35).
    pub image: Spanned<String>,
    /// The program it runs, where not the image's own entry point.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// How many copies run: a choice where it mounts no volume, a
    /// consequence (one) where it does.
    #[serde(default)]
    pub replicas: Option<Spanned<u32>>,
    /// The memory granted one copy, its request and its limit: a choice.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// The database it uses, by name: one workload's alone.
    #[serde(default)]
    pub database: Option<Spanned<String>>,
    /// How it writes its database's schema: a fact where it has a database.
    #[serde(default)]
    pub migrations: Option<Spanned<Migrations>>,
    /// The key-value stores it uses, by name: each one workload's alone.
    #[serde(default)]
    pub key_value_stores: Vec<Spanned<String>>,
    /// The buckets it uses, by name: each one workload's alone.
    #[serde(default)]
    pub buckets: Vec<Spanned<String>>,
    /// The volumes it mounts, each at the path the image expects.
    #[serde(default)]
    pub mounts: Vec<VolumeMount>,
    /// The other workloads it calls.
    #[serde(default)]
    pub uses: Vec<WorkloadUse>,
    /// Whether it keeps access rules of its own (per-service restore
    /// §5.2.5): refused wherever it is written until the per-service restore
    /// reads it ([`super::removed::OwnAccess`]).
    #[serde(default)]
    pub own_access: super::removed::Removed<super::removed::OwnAccess>,
    /// The endpoint it serves its own metrics at, where it serves any
    /// (decision 0278 section 1).
    #[serde(default)]
    pub metrics: Option<Spanned<Metrics>>,
    /// The dashboards people wrote for it, each a file of the project's
    /// repository, by its path from the project's file (decision 0278
    /// section 7).
    #[serde(default)]
    pub dashboards: Vec<Spanned<String>>,
}

impl Described for Workload {
    const BLOCK: &'static Block = {
        let (
            name,
            image,
            command,
            replicas,
            memory,
            database,
            migrations,
            key_value_stores,
            buckets,
            mounts,
            uses,
            own_access,
            metrics,
            dashboards,
        ) = match None::<&Self> {
            Some(Self {
                name,
                image,
                command,
                replicas,
                memory,
                database,
                migrations,
                key_value_stores,
                buckets,
                mounts,
                uses,
                own_access,
                metrics,
                dashboards,
            }) => (
                Some(name),
                Some(image),
                Some(command),
                Some(replicas),
                Some(memory),
                Some(database),
                Some(migrations),
                Some(key_value_stores),
                Some(buckets),
                Some(mounts),
                Some(uses),
                Some(own_access),
                Some(metrics),
                Some(dashboards),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Workload",
            help: "An application the project runs in its cluster.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the workload's name, <name>.<domain> and its identity's last part",
                    ),
                    "Its name, which it is known by and reached at, `<name>.<domain>`.",
                ),
                Field::of(
                    image,
                    "image",
                    Kind::Fact,
                    Absence::Refused(
                        "the image it runs, pinned by its digest; nothing else says which program \
                            it is",
                    ),
                    "The image it runs, named with its digest so that it is always the same \
                        image.",
                ),
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Derived("the image's own program"),
                    "The program it runs, where not the image's own entry point.",
                ),
                Field::of(
                    replicas,
                    "replicas",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a workload that mounts no volume, how many copies \
                            run; 2 is recommended; refused written beside a mount, which makes it \
                            one",
                    ),
                    "How many copies of it run, where it mounts no volume.",
                )
                .recommending(crate::workload::choices::recommended_replicas),
                Field::of(
                    memory,
                    "memory",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on every workload, the memory one copy is granted; \
                            nothing is recommended, as only the application's load says",
                    ),
                    "The memory one copy of it may use, guaranteed and at most.",
                ),
                Field::of(
                    database,
                    "database",
                    Kind::Fact,
                    Absence::Nothing("none: no database"),
                    "The database it uses, by name, which no other workload uses.",
                ),
                Field::of(
                    migrations,
                    "migrations",
                    Kind::Feature,
                    Absence::Nothing(
                        "none, where the workload has no database; beside `database` refused \
                            absent: how its schema changes is a fact only the image's maker knows \
                            (the platform-services research, \u{a7}4.3), which its `command` \
                            writes -- a block holds others, so the fact is its leaves' kind",
                    ),
                    "How it changes its database's tables when a new version comes.",
                ),
                Field::of(
                    key_value_stores,
                    "key_value_stores",
                    Kind::Fact,
                    Absence::Nothing("none: no key-value store"),
                    "The key-value stores it uses, by name, which no other workload uses.",
                ),
                Field::of(
                    buckets,
                    "buckets",
                    Kind::Fact,
                    Absence::Nothing("none: no bucket"),
                    "The buckets it uses, by name, which no other workload uses.",
                ),
                Field::of(
                    mounts,
                    "mounts",
                    Kind::List,
                    Absence::Nothing(
                        "none: no volume, and the workload is spread by the scheduler",
                    ),
                    "The volumes it mounts, each at the path the image expects.",
                ),
                Field::of(
                    uses,
                    "uses",
                    Kind::List,
                    Absence::Nothing("none"),
                    "The other workloads it calls.",
                ),
                Field::of(
                    own_access,
                    "own_access",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written, as nothing reads it before the \
                            per-service restore (roadmap M10.30, M10.31)",
                    ),
                    "Whether it keeps access rules of its own: refused until atomos reads it.",
                ),
                Field::of(
                    metrics,
                    "metrics",
                    Kind::Part,
                    Absence::Nothing(
                        "none: its folder, dashboard and data sources are there all the same \
                            (decision 0278 section 1)",
                    ),
                    "The endpoint it serves its own metrics at, where it serves any (decision \
                        0278 section 1).",
                ),
                Field::of(
                    dashboards,
                    "dashboards",
                    Kind::List,
                    Absence::Nothing("none: the dashboard atomos makes for it alone"),
                    "The dashboards people wrote for it, each a file of the project's \
                        repository, by its path from the project's \
                        file (decision 0278 section 7).",
                ),
            ],
        }
    };
}

/// How a workload writes its database's schema: exactly one source
/// (DAS-1401).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Migrations {
    /// A program of the image, run as the migrator in a step of the update
    /// before the new version rolls out (DAS-901).
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// The application migrates itself when it starts: its pods act as the
    /// migrator, which the finding `database-migrates-at-start` says.
    #[serde(default)]
    pub at_start: Option<Spanned<bool>>,
}

impl Described for Migrations {
    const BLOCK: &'static Block = {
        let (command, at_start) = match None::<&Self> {
            Some(Self { command, at_start }) => (Some(command), Some(at_start)),
            None => (None, None),
        };
        &Block {
            name: "Migrations",
            help: "How a workload changes its database's tables when a new version comes.",
            closed: true,
            fields: &[
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where `at_start` is written; beside `database` otherwise refused \
                            absent: the program of the image that migrates its schema, a fact only \
                            the image's maker knows (the platform-services research, \u{a7}4.3)",
                    ),
                    "A program of the image that changes the tables, run once before the new \
                        version starts.",
                ),
                Field::of(
                    at_start,
                    "at_start",
                    Kind::Standard,
                    Absence::Standard(
                        "the migrator's command, the standard; written `true` where the \
                            application migrates itself when it starts -- the warning \
                            `database-migrates-at-start`; `false`, which does nothing, is turned \
                            away",
                    ),
                    "That the application changes the tables itself whenever it starts, which \
                        the build warns of.",
                ),
            ],
        }
    };
}

/// A volume a workload mounts.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// The volume, by name.
    pub volume: Spanned<String>,
    /// Where the image expects it, a path in the image's own tree.
    pub path: Spanned<String>,
}

impl Described for VolumeMount {
    const BLOCK: &'static Block = {
        let (volume, path) = match None::<&Self> {
            Some(Self { volume, path }) => (Some(volume), Some(path)),
            None => (None, None),
        };
        &Block {
            name: "VolumeMount",
            help: "A volume a workload mounts.",
            closed: true,
            fields: &[
                Field::of(
                    volume,
                    "volume",
                    Kind::Fact,
                    Absence::Refused("the volume mounted, by its name"),
                    "The volume, by name.",
                ),
                Field::of(
                    path,
                    "path",
                    Kind::Fact,
                    Absence::Refused(
                        "where the volume appears in the container, an absolute path, once",
                    ),
                    "Where the image expects it, a path in the image's own tree.",
                ),
            ],
        }
    };
}

/// Another workload a workload calls.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadUse {
    /// The workload, by name.
    pub workload: Spanned<String>,
    /// Whether the two are restored as one: a choice where both keep data
    /// that is backed up (per-service restore §4.2).
    #[serde(default)]
    pub restore: Option<Spanned<Restore>>,
}

impl Described for WorkloadUse {
    const BLOCK: &'static Block = {
        let (workload, restore) = match None::<&Self> {
            Some(Self { workload, restore }) => (Some(workload), Some(restore)),
            None => (None, None),
        };
        &Block {
            name: "WorkloadUse",
            help: "Another workload a workload calls.",
            closed: true,
            fields: &[
                Field::of(
                    workload,
                    "workload",
                    Kind::Fact,
                    Absence::Refused("the workload it calls, by its name"),
                    "The workload, by name.",
                ),
                Field::of(
                    restore,
                    "restore",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where both workloads keep data that is backed up, \
                            whether they come back to one instant; `together` is recommended; \
                            refused written elsewhere",
                    ),
                    "Whether the two come back from a backup to the same moment, where both \
                        keep data that is backed up.",
                )
                .recommending(crate::workload::choices::recommended_restore),
            ],
        }
    };
}

/// Whether two workloads are restored as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restore {
    /// To one instant, as one consistency group.
    Together,
    /// Each to its own.
    Apart,
}

impl Shaped for Restore {
    const SHAPE: Shape = {
        let (Some(Self::Together | Self::Apart) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Together.word(),
                help: "To one instant, as one consistency group.",
            },
            Word {
                word: Self::Apart.word(),
                help: "Each to its own.",
            },
        ]))
    };
}

impl Restore {
    /// As the file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Together => "together",
            Self::Apart => "apart",
        }
    }
}

impl Workload {
    /// The volumes it mounts, by name.
    pub fn volumes(&self) -> impl Iterator<Item = &Spanned<String>> {
        self.mounts.iter().map(|mount| &mount.volume)
    }
}

/// A refusal of one workload's field.
fn refused(
    path: &str,
    location: crate::error::Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// Each workload on its own terms: its name, its image pinned by its
/// digest, a count of one at least, one source of its migrations, each
/// path absolute and each name it refers to once.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, workloads: &[Workload]) -> Result<(), Error> {
    for workload in workloads {
        named(
            path,
            "workloads.name",
            &workload.name,
            NAME,
            "is the workload's identity and the name it is reached at, <name>.<domain>",
        )?;
        pinned(path, &workload.image)?;
        if let Some(replicas) = &workload.replicas
            && replicas.value == 0
        {
            return Err(refused(
                path,
                at(replicas),
                "workloads.replicas",
                ("a workload that never runs", "a count of one at least"),
                "0".to_owned(),
                "write how many copies run; a workload that is not to run is taken out, and \
                 its data stays with its entries",
            ));
        }
        if let Some(migrations) = &workload.migrations {
            validate_migrations(path, migrations)?;
        }
        for mount in &workload.mounts {
            validate_absolute_path(path, &mount.path, "workloads.mounts.path")?;
        }
        let volumes: Vec<Spanned<String>> = workload.volumes().cloned().collect();
        once(path, &volumes, "workloads.mounts.volume", "volume")?;
        let paths: Vec<Spanned<String>> = workload
            .mounts
            .iter()
            .map(|mount| mount.path.clone())
            .collect();
        once(path, &paths, "workloads.mounts.path", "path")?;
        once(
            path,
            &workload.key_value_stores,
            "workloads.key_value_stores",
            "key-value store",
        )?;
        once(path, &workload.buckets, "workloads.buckets", "bucket")?;
        let used: Vec<Spanned<String>> = workload
            .uses
            .iter()
            .map(|used| used.workload.clone())
            .collect();
        once(path, &used, "workloads.uses.workload", "workload")?;
        super::observation::validate(
            path,
            "workloads",
            workload.metrics.as_ref(),
            &workload.dashboards,
        )?;
    }
    Ok(())
}

/// `image` read by the one reader of an image's reference, and pinned by its
/// digest: a tag is a name its registry can move to another image, so what
/// runs would change with no line of the project changing (§4.3).
fn pinned(path: &str, image: &Spanned<String>) -> Result<(), Error> {
    let expected = "an image reference pinned by its digest, \
                    registry.example.org/shop@sha256:<64 hexadecimal digits>";
    match atomos_oci::reference::Reference::read(&image.value) {
        Err(error) => Err(refused(
            path,
            at(image),
            "workloads.image",
            ("no image reference", expected),
            format!("{:?}: {}", image.value, error.why),
            "name the image as its registry does, pinned by the digest of the version the \
             project runs",
        )),
        Ok(reference) => match reference.version {
            atomos_oci::reference::Version::Tag(tag) => Err(refused(
                path,
                at(image),
                "workloads.image",
                (
                    "an image named by a tag, which its registry can move",
                    expected,
                ),
                format!("{:?}, the tag {tag:?}", image.value),
                "pin it by its digest, which the registry names for the version: \
                 `<repository>@sha256:<digest>`; the tag may stay in a comment",
            )),
            atomos_oci::reference::Version::Digest(_) => Ok(()),
        },
    }
}

/// Exactly one source of a workload's migrations, and `at_start` only as
/// `true`: `false` would say nothing that leaving it out does not.
fn validate_migrations(path: &str, migrations: &Spanned<Migrations>) -> Result<(), Error> {
    match (&migrations.value.command, &migrations.value.at_start) {
        (Some(_), None) => Ok(()),
        (None, Some(at_start)) if at_start.value => Ok(()),
        (None, Some(at_start)) => Err(refused(
            path,
            at(at_start),
            "workloads.migrations.at_start",
            (
                "a source that says it is none",
                "`at_start: true`, or `command` in its place",
            ),
            "false".to_owned(),
            "a field that does nothing where it is written is refused (rules.md): write the \
             command that migrates the schema, `{ command: [...] }`",
        )),
        (Some(_), Some(_)) | (None, None) => Err(refused(
            path,
            at(migrations),
            "workloads.migrations",
            (
                "not exactly one source of migrations",
                "exactly one of `command` and `at_start: true`",
            ),
            [
                ("`command`", migrations.value.command.is_some()),
                ("`at_start`", migrations.value.at_start.is_some()),
            ]
            .into_iter()
            .filter_map(|(field, written)| written.then_some(field))
            .collect::<Vec<_>>()
            .join(" and "),
            "write `{ command: [<program>, ...] }`, run as the migrator before each new version \
             rolls out, or `{ at_start: true }` where the application migrates itself when it \
             starts (DAS-1401)",
        )),
    }
}
