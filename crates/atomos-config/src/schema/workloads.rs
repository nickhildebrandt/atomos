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
//!   - name: search
//!     image: docker.io/getmeili/meilisearch@sha256:9e0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeef
//!     memory: 2GiB
//!     mounts:
//!       - { volume: search-index, path: /meili_data }
//! ```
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

use super::observation::Metrics;
use super::units::{Duration, Program, Share, Size, named};
use super::{at, once, validate_absolute_path};
use crate::error::Error;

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
    /// Whether it keeps access rules of its own (per-service restore
    /// §5.2.5): a fact; absent, assumed that it does.
    #[serde(default)]
    pub own_access: Option<Spanned<bool>>,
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
    /// `tolerable_downtime`; written, at most `tolerable_downtime`.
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
    /// `tolerable_downtime` by BSI 200-2's scale, never written -- read as
    /// any value at all, so that a file that writes it is refused saying
    /// where it follows from, whatever it writes.
    #[serde(default)]
    pub availability: Option<Spanned<serde::de::IgnoredAny>>,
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
    pub fn word(self) -> &'static str {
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
    pub fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::High => "high",
            Self::VeryHigh => "very_high",
        }
    }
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

/// A volume a workload mounts.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// The volume, by name.
    pub volume: Spanned<String>,
    /// Where the image expects it, a path in the image's own tree.
    pub path: Spanned<String>,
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

/// Whether two workloads are restored as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restore {
    /// To one instant, as one consistency group.
    Together,
    /// Each to its own.
    Apart,
}

impl Restore {
    /// As the file writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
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
        pinned(path, &workload.image)?;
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
                "take it out: BSI 200-2 defines the availability category by the tolerable \
                 downtime -- more than 24 hours normal, one to 24 hours high, less than one hour \
                 very high -- so it is derived from `tolerable_downtime` and printed, never \
                 said twice (decision 0084)",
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

/// A written `recovery_time` within the written `tolerable_downtime`: the
/// time to resume cannot exceed the time after which the harm is
/// unacceptable (BSI 200-4; decision 0084: "a `recovery_time` above
/// `tolerable_downtime` is an error"). Equal holds.
fn within_tolerable_downtime(path: &str, workload: &Workload) -> Result<(), Error> {
    let (Some(recovery_time), Some(tolerable_downtime)) =
        (&workload.recovery_time, &workload.tolerable_downtime)
    else {
        return Ok(());
    };
    if recovery_time.value.milliseconds() <= tolerable_downtime.value.milliseconds() {
        return Ok(());
    }
    Err(crate::error::Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is to be resumed within {}, later than the {} after which its disruption \
             is unacceptable",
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
        remedy: "write a `recovery_time` of at most the `tolerable_downtime`, or take it out \
                 and let it be derived; a recovery that ends after the disruption became \
                 unacceptable is a plan to fail (BSI 200-4, decision 0084)"
            .to_owned(),
    }
    .at())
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
