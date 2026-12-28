// SPDX-License-Identifier: Apache-2.0

//! A workload: a program the project runs in its cluster, from an image
//! (roadmap M5.87; research `platform-services.md` §3.1, §4.3).
//!
//! ```yaml
//! workloads:
//!   - name: shop
//!     image: registry.example.org/shop@sha256:4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011
//!     minimum_replicas: 2
//!     maximum_replicas: 8
//!     memory: 1GiB
//!     database: shop
//!     migrations: { command: [/rails/bin/rails, db:migrate] }
//!     key_value_stores: [shop-cache, shop-jobs]
//!     buckets: [shop-media]
//!     uses:
//!       - { workload: search, restore: together }
//!     environment:
//!       - { name: STRIPE_API_KEY_FILE, secret_file: vault:stripe-key }
//!   - name: search
//!     image: docker.io/getmeili/meilisearch@sha256:9e0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeef
//!     memory: 2GiB
//!     mounts:
//!       - { volume: search-index, path: /meili_data }
//!   - name: admin
//!     local_image: localhost/shop-admin:1.4
//!     memory: 256MiB
//! ```
//!
//! A workload's image comes from a registry, `image`, pinned by its digest,
//! or from the container tool of the computer that builds, `local_image`,
//! by its name and tag (Q-709): exactly one of the two (rules.md
//! S-SHAPE-3).
//!
//! A workload refers to what holds its data by the entry's bare name, and a
//! reference creates nothing: the entry stands at the project's top, so
//! that a workload taken out takes no data with it (§4.1). The fewest and
//! the most copies that run are choices, between which atomos follows the
//! workload's load (decision 0431) -- but where it mounts a volume: then it
//! runs once, where the volume is ([`crate::workload::placement`]).
//!
//! One type for every workload, whoever declares it: the project file is
//! read into it, and a module of atomos constructs it in code; both pass the
//! same checks ([`crate::workload::Platform::of`]), the trust class a
//! parameter and never a field (§3.3).

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::derived::{Availability, Derivation, Derived};
use super::environment::EnvironmentVariable;
use super::observation::Metrics;
use super::units::{Duration, Program, Share, Size, named};
use super::vault_ref::VaultRef;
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
    /// The image it runs from a registry, pinned by its digest: a fact, one
    /// of the two sources of its image (rules.md S3; §4.3). Read by the one
    /// reader of an image's reference, `atomos_oci::reference`, for every
    /// workload whoever declares it, and refused unless it names a digest;
    /// the lock list carries it (roadmap M5.35).
    #[serde(default)]
    pub image: Option<Spanned<String>>,
    /// The image it runs from the container tool of the computer that
    /// builds, Podman's or Docker's, by its host, name and tag: the other source
    /// of its image (Q-709, D-20261226-2106; [decision 0371] point 3). Read
    /// by `atomos_oci::local::Name`; the build takes it by that name and
    /// says the digest it took.
    ///
    /// [decision 0371]: ../../../../docs/decisions/0371-the-image-store.md
    #[serde(default)]
    pub local_image: Option<Spanned<String>>,
    /// The program it runs, where not the image's own entry point.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// The fewest copies that run, however idle it is: a choice where it
    /// mounts no volume, a consequence (one) where it does.
    #[serde(default)]
    pub minimum_replicas: Option<Spanned<u32>>,
    /// The most copies that run, however busy it is: a choice where it
    /// mounts no volume, a consequence (one) where it does. Between the
    /// two, its processor and memory use decide (decision 0431); equal to
    /// the fewest, it runs that many always.
    #[serde(default)]
    pub maximum_replicas: Option<Spanned<u32>>,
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
    /// The variables it is given that take a secret of the project's
    /// vault, each by its name, each from one source (roadmap M5.37,
    /// [`super::environment`]).
    #[serde(default)]
    pub environment: Vec<EnvironmentVariable>,
    /// The secrets it reads as files under `/run/secrets/` with no
    /// variable, each named by its entry.
    #[serde(default)]
    pub secret_files: Vec<Spanned<VaultRef>>,
    /// The entries of the project's vault the build makes for it, and
    /// changes by overlapping generations when an operator asks: never a
    /// person's ([`super::environment`]).
    #[serde(default)]
    pub generated: Vec<Spanned<VaultRef>>,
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
    /// Its maximum tolerable period of disruption (MTPD, ISO 22301 8.2.2;
    /// BSI 200-4): how long it may be down before the harm is unacceptable.
    /// A fact only the organisation knows; absent, it states none, and none
    /// is judged (decision 0084), but what the workloads that depend on it
    /// tolerate ([`crate::workload::objectives`]).
    #[serde(default)]
    pub tolerable_downtime: Option<Spanned<Duration>>,
    /// Its recovery time objective (RTO, ISO 22300; BSI 200-4): within how
    /// long it is to serve again at its minimum level. Absent, derived from
    /// `tolerable_downtime`; written, less than `tolerable_downtime`.
    #[serde(default)]
    pub recovery_time: Option<Spanned<Duration>>,
    /// Its recovery point objective (RPO, ISO 22300; BSI 200-4): how much
    /// of its data, as time, a recovery may lose. Absent, none.
    #[serde(default)]
    pub recovery_point: Option<Spanned<Duration>>,
    /// The access its minimum business continuity objective (MBCO, ISO
    /// 22300; ISO/IEC 27031) asks back first: a fact, assumed `write` --
    /// recovery means full service -- where it is not written (D5).
    #[serde(default)]
    pub minimum_access: Option<Spanned<Access>>,
    /// The share of its capacity its minimum business continuity objective
    /// asks back first: a fact, assumed `100%` where it is not written (D5).
    #[serde(default)]
    pub minimum_capacity: Option<Spanned<Share>>,
    /// The protection need of its data's confidentiality (BSI 200-2
    /// §8.2.1): a fact; absent, `normal`, the baseline the standard
    /// protection is built for, unless what depends on it needs more.
    #[serde(default)]
    pub confidentiality: Option<Spanned<ProtectionNeed>>,
    /// The protection need of its data's integrity, as `confidentiality`.
    #[serde(default)]
    pub integrity: Option<Spanned<ProtectionNeed>>,
    /// The protection need of its availability: a consequence of
    /// `tolerable_downtime` by the bounds atomos fixes after BSI 200-2's
    /// example, never written -- read as any value at all, so that a file
    /// that writes it is refused saying where it follows from, whatever it
    /// writes.
    #[serde(default)]
    pub availability: Option<Spanned<Derived<Availability>>>,
    /// What the supplier of its image says of it (decision 0281, R3;
    /// roadmap M4.105): the image's bill of materials and its statements on
    /// vulnerabilities, each a file of the project's repository by its path
    /// from the project's file, read by its content -- CycloneDX's JSON or
    /// OpenVEX -- and held to the digest `image` is pinned by, as a copy's
    /// are to the bytes copied ([`crate::inputs::workload_documents`]).
    #[serde(default)]
    pub security_documents: Vec<Spanned<String>>,
}

/// What a workload's minimum business continuity objective asks back first
/// (ISO 22300's MBCO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Its data read, nothing written: a recovery may start there.
    Read,
    /// Its whole service, writes too: the conservative assumption.
    Write,
}

impl Access {
    /// As the file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// A protection need, BSI 200-2 §8.2.1's three categories, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionNeed {
    /// The harm a loss does is limited and manageable: the baseline the
    /// standard protection is built for.
    Normal,
    /// The harm can be considerable.
    High,
    /// The harm can reach an existentially threatening, catastrophic
    /// extent.
    VeryHigh,
}

impl ProtectionNeed {
    /// As the file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::High => "high",
            Self::VeryHigh => "very_high",
        }
    }
}

impl Shaped for Access {
    const SHAPE: Shape = {
        let (Some(Self::Read | Self::Write) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Read.word(),
                help: "Its data read, nothing written: a recovery may start there.",
            },
            Word {
                word: Self::Write.word(),
                help: "Its whole service, writes too: the conservative assumption.",
            },
        ]))
    };
}

impl Shaped for ProtectionNeed {
    const SHAPE: Shape = {
        let (Some(Self::Normal | Self::High | Self::VeryHigh) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Normal.word(),
                help: "The harm a loss does is limited and manageable: the baseline the \
                    standard protection is built for.",
            },
            Word {
                word: Self::High.word(),
                help: "The harm can be considerable.",
            },
            Word {
                word: Self::VeryHigh.word(),
                help: "The harm can reach an existentially threatening, catastrophic extent.",
            },
        ]))
    };
}

impl Described for Workload {
    const BLOCK: &'static Block = {
        let (
            name,
            image,
            local_image,
            command,
            minimum_replicas,
            maximum_replicas,
            memory,
            database,
            migrations,
            key_value_stores,
            buckets,
            mounts,
            uses,
            environment,
            secret_files,
            generated,
            own_access,
            metrics,
            dashboards,
            tolerable_downtime,
            recovery_time,
            recovery_point,
            minimum_access,
            minimum_capacity,
            confidentiality,
            integrity,
            availability,
            security_documents,
        ) = match None::<&Self> {
            Some(Self {
                name,
                image,
                local_image,
                command,
                minimum_replicas,
                maximum_replicas,
                memory,
                database,
                migrations,
                key_value_stores,
                buckets,
                mounts,
                uses,
                environment,
                secret_files,
                generated,
                own_access,
                metrics,
                dashboards,
                tolerable_downtime,
                recovery_time,
                recovery_point,
                minimum_access,
                minimum_capacity,
                confidentiality,
                integrity,
                availability,
                security_documents,
            }) => (
                Some(name),
                Some(image),
                Some(local_image),
                Some(command),
                Some(minimum_replicas),
                Some(maximum_replicas),
                Some(memory),
                Some(database),
                Some(migrations),
                Some(key_value_stores),
                Some(buckets),
                Some(mounts),
                Some(uses),
                Some(environment),
                Some(secret_files),
                Some(generated),
                Some(own_access),
                Some(metrics),
                Some(dashboards),
                Some(tolerable_downtime),
                Some(recovery_time),
                Some(recovery_point),
                Some(minimum_access),
                Some(minimum_capacity),
                Some(confidentiality),
                Some(integrity),
                Some(availability),
                Some(security_documents),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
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
                    Absence::Nothing(
                        "none; one of `image` and `local_image` is written: the image it runs \
                            from a registry, pinned by its digest",
                    ),
                    "The image it runs from a registry, named with its digest so that it is \
                        always the same image.",
                ),
                Field::of(
                    local_image,
                    "local_image",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; one of `image` and `local_image` is written: the image it runs \
                            from the container tool of the computer that builds, Podman's or \
                            Docker's, by its name and tag as that tool resolves it in its own \
                            storage (`shop:1.4`), never from a registry; the build takes it and \
                            says its digest (Q-709)",
                    ),
                    "The image it runs from the container tool of the computer that builds, by \
                        the name and tag it was built with; the build takes it and says the \
                        digest it took.",
                ),
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Derived("the image's own program"),
                    "The program it runs, where not the image's own entry point.",
                ),
                Field::of(
                    minimum_replicas,
                    "minimum_replicas",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a workload that mounts no volume, the fewest \
                            copies that run; 2 is recommended, or the `maximum_replicas` written \
                            where that is fewer; refused written beside a mount, which makes it \
                            one",
                    ),
                    "The fewest copies of it that run, however idle it is, where it mounts no \
                        volume.",
                )
                .recommending(crate::workload::choices::recommended_minimum_replicas),
                Field::of(
                    maximum_replicas,
                    "maximum_replicas",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: on a workload that mounts no volume, the most copies \
                            that run under load; nothing is recommended, as only the operator \
                            knows the bound; refused written beside a mount, which makes it one",
                    ),
                    "The most copies of it that run, however busy it is, where it mounts no \
                        volume: between the fewest and the most, its processor and memory use \
                        decide; equal to the fewest, that many run always.",
                ),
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
                    Absence::Nothing("none: it calls no other workload"),
                    "The other workloads it calls.",
                ),
                Field::of(
                    environment,
                    "environment",
                    Kind::List,
                    Absence::Nothing(
                        "none: no variable of its environment takes a secret of the project's \
                            vault",
                    ),
                    "The variables it is given that take a secret of the project's vault, each \
                        by its name, each from one source.",
                ),
                Field::of(
                    secret_files,
                    "secret_files",
                    Kind::Fact,
                    Absence::Nothing("none: it reads no secret as a file without a variable"),
                    "The secrets it reads as files under `/run/secrets/` with no variable, each \
                        named by its entry.",
                ),
                Field::of(
                    generated,
                    "generated",
                    Kind::Fact,
                    Absence::Nothing("none: the build makes no entry of the vault for it"),
                    "The entries of the project's vault the build makes for it -- 256 random \
                        bits nobody chose -- and changes by overlapping generations when an \
                        operator asks: never a person's.",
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
                    "The endpoint it serves its own metrics at, where it serves any.",
                ),
                Field::of(
                    dashboards,
                    "dashboards",
                    Kind::Fact,
                    Absence::Nothing("none: the dashboard atomos makes for it alone"),
                    "The dashboards people wrote for it, each a file of the project's \
                        repository, by its path from the project's file.",
                ),
                Field::of(
                    tolerable_downtime,
                    "tolerable_downtime",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: it states none, and none is judged but what the workloads that \
                            depend on it tolerate (decision 0084)",
                    ),
                    "Its maximum tolerable period of disruption (MTPD, ISO 22301 8.2.2; BSI \
                        200-4): how long it may be down before the harm is unacceptable.",
                ),
                Field::of(
                    recovery_time,
                    "recovery_time",
                    Kind::Fact,
                    Absence::Derived("derived from `tolerable_downtime`"),
                    "Its recovery time objective (RTO, ISO 22300; BSI 200-4): within how long \
                        it is to serve again at its minimum level; less than \
                        `tolerable_downtime`.",
                ),
                Field::of(
                    recovery_point,
                    "recovery_point",
                    Kind::Fact,
                    Absence::Nothing(
                        "none stated: nothing is judged against it, but what the workloads that \
                            depend on it state (decision 0084)",
                    ),
                    "Its recovery point objective (RPO, ISO 22300; BSI 200-4): how much of its \
                        data, as time, a recovery may lose.",
                ),
                Field::of(
                    minimum_access,
                    "minimum_access",
                    Kind::Fact,
                    Absence::Assumed("`write`: recovery means full service (D5)"),
                    "The access its minimum business continuity objective (MBCO, ISO 22300; \
                        ISO/IEC 27031) asks back first.",
                ),
                Field::of(
                    minimum_capacity,
                    "minimum_capacity",
                    Kind::Fact,
                    Absence::Assumed("`100%` (D5)"),
                    "The share of its capacity its minimum business continuity objective asks \
                        back first.",
                ),
                Field::of(
                    confidentiality,
                    "confidentiality",
                    Kind::Fact,
                    Absence::Assumed(
                        "`normal`, the baseline the standard protection is built for, unless \
                            what depends on it needs more",
                    ),
                    "The protection need of its data's confidentiality (BSI 200-2, section 8.2.1).",
                ),
                Field::of(
                    integrity,
                    "integrity",
                    Kind::Fact,
                    Absence::Assumed(
                        "`normal`, the baseline the standard protection is built for, unless \
                            what depends on it needs more",
                    ),
                    "The protection need of its data's integrity, as `confidentiality`.",
                ),
                Field::of(
                    availability,
                    "availability",
                    Kind::Consequence,
                    Absence::Derived(Availability::FOLLOWS),
                    "The protection need of its availability.",
                ),
                Field::of(
                    security_documents,
                    "security_documents",
                    Kind::Fact,
                    Absence::Nothing("none: no supplier's document is read for the image"),
                    "The documents the supplier of its image publishes of it -- the image's bill \
                        of materials and its statements on vulnerabilities, CycloneDX's JSON or \
                        OpenVEX --, each a file of the project's repository by its path from the \
                        project's file, held to the digest `image` is pinned by.",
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

/// Where a workload's image comes from: the one of its two keys it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source<'a> {
    /// From a registry, pinned by its digest: `image`.
    Registry(&'a Spanned<String>),
    /// From the container tool of the computer that builds: `local_image`.
    Local(&'a Spanned<String>),
}

impl Workload {
    /// Where its image comes from: `None` only for a workload whose lines
    /// the reading of the configuration refuses, which writes neither key or
    /// both.
    #[must_use]
    pub fn source(&self) -> Option<Source<'_>> {
        match (&self.image, &self.local_image) {
            (Some(image), None) => Some(Source::Registry(image)),
            (None, Some(local)) => Some(Source::Local(local)),
            (Some(_), Some(_)) | (None, None) => None,
        }
    }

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
/// digest, counts of one at least and the most no fewer than the fewest,
/// one source of its migrations, each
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
        sourced(path, workload)?;
        for (field, written) in [
            ("workloads.minimum_replicas", &workload.minimum_replicas),
            ("workloads.maximum_replicas", &workload.maximum_replicas),
        ] {
            if let Some(replicas) = written
                && replicas.value == 0
            {
                return Err(refused(
                    path,
                    at(replicas),
                    field,
                    ("a workload that never runs", "a count of one at least"),
                    "0".to_owned(),
                    "write how many copies run; a workload that is not to run is taken out, \
                     and its data stays with its entries",
                ));
            }
        }
        within_the_most(path, workload)?;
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
        within_tolerable_downtime(path, workload)?;
        super::environment::validate(
            path,
            &workload.environment,
            &workload.secret_files,
            &workload.generated,
        )?;
        if let Some(availability) = &workload.availability {
            return Err(refused(
                path,
                at(availability),
                "workloads.availability",
                (
                    "a consequence written: availability's protection need",
                    "no such line: it follows from `tolerable_downtime`",
                ),
                "`availability` written".to_owned(),
                &format!("take it out: {}", Availability::FOLLOWS),
            ));
        }
        super::files::validate_documents(
            path,
            &workload.security_documents,
            "workloads.security_documents",
        )?;
    }
    Ok(())
}

/// A written `maximum_replicas` at least the written `minimum_replicas`:
/// the most copies are never fewer than the fewest. Equal holds -- the
/// workload then runs that many always (decision 0431).
fn within_the_most(path: &str, workload: &Workload) -> Result<(), Error> {
    let (Some(minimum), Some(maximum)) = (&workload.minimum_replicas, &workload.maximum_replicas)
    else {
        return Ok(());
    };
    if minimum.value <= maximum.value {
        return Ok(());
    }
    Err(crate::error::Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is to run {} copies at the fewest and {} at the most",
            workload.name.value, minimum.value, maximum.value
        ),
        primary: crate::error::Anchor {
            file: None,
            location: at(maximum),
            field: "workloads.maximum_replicas".to_owned(),
            note: "the most copies that run, however busy it is".to_owned(),
        },
        related: vec![crate::error::Anchor {
            file: None,
            location: at(minimum),
            field: "workloads.minimum_replicas".to_owned(),
            note: "the fewest copies that run, however idle it is".to_owned(),
        }],
        remedy: "write a `maximum_replicas` of at least the `minimum_replicas`: equal, it runs \
                 that many always; above, atomos adds copies under load up to it and gives them \
                 back (decision 0431)"
            .to_owned(),
    }
    .at())
}

/// A written `recovery_time` less than the written `tolerable_downtime`:
/// the time to resume ends before the time after which the harm is
/// unacceptable (BSI 200-4 ch. 7; ISO 22300:2025 §3.1.58; decision 0084:
/// "a `recovery_time` above `tolerable_downtime` is an error", with its
/// note of 2026-12-30, D-20261230-1927-8: equal is an error too).
fn within_tolerable_downtime(path: &str, workload: &Workload) -> Result<(), Error> {
    let (Some(recovery_time), Some(tolerable_downtime)) =
        (&workload.recovery_time, &workload.tolerable_downtime)
    else {
        return Ok(());
    };
    if recovery_time.value.milliseconds() < tolerable_downtime.value.milliseconds() {
        return Ok(());
    }
    Err(crate::error::Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is to be resumed within {}, which is not less than the {} after which its \
             disruption is unacceptable",
            workload.name.value, recovery_time.value, tolerable_downtime.value
        ),
        primary: crate::error::Anchor {
            file: None,
            location: at(recovery_time),
            field: "workloads.recovery_time".to_owned(),
            note: "the recovery time objective (RTO)".to_owned(),
        },
        related: vec![crate::error::Anchor {
            file: None,
            location: at(tolerable_downtime),
            field: "workloads.tolerable_downtime".to_owned(),
            note: "the maximum tolerable period of disruption (MTPD)".to_owned(),
        }],
        remedy: "write a `recovery_time` less than the `tolerable_downtime`, or take it out \
                 and let it be derived; a recovery that ends no sooner than the disruption \
                 becomes unacceptable is a plan to fail (BSI 200-4, ISO 22300, decision 0084)"
            .to_owned(),
    }
    .at())
}

/// Exactly one source of its image, each read by its reader (rules.md S3):
/// `image` from a registry, pinned; `local_image` from the computer that
/// builds, named with its tag.
fn sourced(path: &str, workload: &Workload) -> Result<(), Error> {
    match workload.source() {
        Some(Source::Registry(image)) => pinned(path, image),
        Some(Source::Local(local)) => local_named(path, local),
        None => {
            let written: Vec<&str> = [
                ("`image`", workload.image.is_some()),
                ("`local_image`", workload.local_image.is_some()),
            ]
            .into_iter()
            .filter_map(|(field, written)| written.then_some(field))
            .collect();
            Err(refused(
                path,
                at(&workload.name),
                "workloads.image",
                (
                    "not exactly one source of its image",
                    "exactly one of `image` and `local_image`",
                ),
                if written.is_empty() {
                    "neither".to_owned()
                } else {
                    written.join(" and ")
                },
                "write `image: <registry>/<repository>@sha256:<digest>` for an image a \
                 registry serves, or `local_image: <name>:<tag>` for one the container \
                 tool of the computer that builds holds, Podman's or Docker's (Q-709)",
            ))
        }
    }
}

/// `local_image` read by the one reader of such a name,
/// `atomos_oci::local::Name`: an image reference with its tag, no digest --
/// the build finds the digest and says it, for an image the person rebuilds
/// -- with a host or without one, as the tool resolves it in its own storage.
fn local_named(path: &str, local: &Spanned<String>) -> Result<(), Error> {
    atomos_oci::local::Name::read(&local.value)
        .map(|_| ())
        .map_err(|error| {
            refused(
                path,
                at(local),
                "workloads.local_image",
                (
                    "no name of an image of this computer",
                    "the image's name and tag as its container tool names it, shop:1.4",
                ),
                format!("{:?}: {}", local.value, error.why),
                "write the name and tag the image was built with (`docker build --tag \
                 shop:1.4 .` or `podman build --tag shop:1.4 .`); the build asks Podman, else \
                 Docker, for it by that name and never reads a registry",
            )
        })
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
