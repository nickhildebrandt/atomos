// SPDX-License-Identifier: Apache-2.0

//! A migration: one declared transition of a component's state from one
//! generation to the next (atomos-migrations §2.3).
//!
//! A module writes a [`Declaration`], a record of every field, and
//! [`Migration::declare`] holds it to the rules a declaration alone can
//! break. A [`Migration`] that exists keeps them, so that the planner, the
//! simulation and the executor never meet one that does not:
//!
//! - **Generations only go up** (Q-383): `from` is before `to`.
//! - **No step without a limit** (rule 5, decision 0051): a [`MigrationStep`] is a
//!   [`Operation`] and its [`Limit`], and a migration has one at least.
//! - **Steps are operations, not scripts** (rule 1): [`Operation`] is the
//!   closed list atomos implements and tests once, `job.run` the one
//!   general one. Progress is marked on the data (rule 2): an operation
//!   atomos implements marks where it rewrites -- a ZFS user property, a
//!   schema's row, a blob's form, the pool's own `compatibility` -- and
//!   `job.run`, whose command atomos does not know, names its [`Marker`];
//!   a marker is never a version.
//! - **Irreversible implies after finalisation** (rule 3): an
//!   [`Reversibility::Irreversible`] migration is a contract or a convert,
//!   never an expand.
//! - **`Invisible` needs proof** (rule 4): only a scope of two or more
//!   instances, rolled or changed online together, with the stage-3 claim
//!   that runs it under load named; otherwise it declares its pause or
//!   outage.
//! - **An application's own command runs after a snapshot** (rule 1): a
//!   migration with a `job.run` is snapshotted, its first step the
//!   snapshot. A snapshotted migration begins with the steps
//!   [`SnapshotFirst`] makes, and one that rewrites a database --
//!   `sql.apply`, `cnpg.major_upgrade`, `job.run` -- begins with the
//!   database's own backup among them, never with a ZFS snapshot alone
//!   (the coordinator, item 6.4 of 2026-12-22).
//! - **What fails is said before** ([`FailurePolicy`]): undone where the
//!   migration is compatible or checkpointed, restored where it took a
//!   snapshot first, held otherwise -- never continued.
//!
//! What only the declarations of a whole build show -- a gap between
//! generations, a contract before its expand -- is [`crate::migration::check`]'s.

use std::fmt;
use std::num::NonZeroU32;
use std::panic::Location;

use crate::limit::Limit;
use crate::migration::application::SnapshotFirst;
use crate::migration::names::{Generation, Identifier, Name, Percent};

/// What makes the planner put a migration in a plan (§2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    /// A component's generation rises in the target images.
    Version,
    /// A fact of the fleet becomes true: the storage machines change the
    /// S3 store's stripe.
    Topology(Predicate),
    /// A project enables a feature that needs a new generation.
    Feature(Name),
}

/// The kind of consistency group a migration's subject lives in (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupKind {
    /// The replicas of a stateless service.
    Replicas,
    /// A `CloudNativePG` cluster.
    DatabaseCluster,
    /// A workload's S3 store.
    ObjectStore,
    /// The k3s servers' etcd.
    Etcd,
    /// A VRRP router pair.
    RouterPair,
}

impl GroupKind {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Replicas => "replicas",
            Self::DatabaseCluster => "database-cluster",
            Self::ObjectStore => "object-store",
            Self::Etcd => "etcd",
            Self::RouterPair => "router-pair",
        }
    }
}

/// Where a migration's subject lives (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// One machine, pod or VM instance.
    Unit,
    /// A consistency group of at least `members` instances.
    Group {
        /// What kind of group.
        kind: GroupKind,
        /// The fewest members the group has where the migration runs.
        members: NonZeroU32,
    },
    /// A k3s cluster: one server, or three and more (Q-580).
    Cluster,
    /// A site.
    Site,
    /// A project.
    Project,
}

impl Scope {
    /// Whether the scope has two instances or more wherever the migration
    /// runs, so that one may leave service while another serves (rule 4):
    /// a group of two members or more. A cluster is not, since one server
    /// is a cluster too (Q-580); how many it has is the planner's to read.
    #[must_use]
    pub fn redundant(self) -> bool {
        match self {
            Self::Group { members, .. } => members.get() >= 2,
            Self::Unit | Self::Cluster | Self::Site | Self::Project => false,
        }
    }
}

/// How often and how much a background migration converts while the
/// store serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Throttle {
    /// The items one batch converts, committed whole or abandoned.
    pub batch: NonZeroU32,
    /// The seconds between two batches.
    pub interval: NonZeroU32,
}

/// How a migration runs (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Shape {
    /// Unit by unit: admitted, isolated, migrated, verified, rejoined,
    /// observed.
    Rolling,
    /// Once for the whole group: `exclusive`, every member stopped, or
    /// online while it serves.
    Collective {
        /// Whether every member is stopped for it.
        exclusive: bool,
    },
    /// A throttled, resumable conversion of stored data while it serves.
    Background(Throttle),
}

/// When in a rollout a migration runs (§2.2): an expand before and during
/// the roll, a contract and a convert after the group's finalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// Compatible with the generation before; runs before or during the
    /// roll.
    Expand,
    /// Removes what the generation before needed, after finalisation; it
    /// names the expand whose change it completes, where it completes one
    /// (the parallel change: expand, migrate, contract).
    Contract {
        /// The expand of the same component this contract completes.
        completes: Option<Name>,
    },
    /// Converts stored data into the new form, after finalisation.
    Convert,
}

impl Phase {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Expand => "expand",
            Self::Contract { .. } => "contract",
            Self::Convert => "convert",
        }
    }
}

/// What can be done about a migration once it ran (§2.2;
/// update-compatibility §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reversibility {
    /// Nothing the generation before cannot read (class 0).
    Compatible,
    /// Checkpointed when the trial starts and restored on a fallback
    /// (class P).
    Checkpointed,
    /// A snapshot taken first and restored on failure, then fixed forward
    /// (class U).
    Snapshotted,
    /// Nothing brings the old form back: only after finalisation.
    Irreversible,
}

impl Reversibility {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::Checkpointed => "checkpointed",
            Self::Snapshotted => "snapshotted",
            Self::Irreversible => "irreversible",
        }
    }
}

/// A fact of the observed state a migration needs, checked before the
/// plan and again at admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Predicate {
    /// Every member of the scope is healthy.
    MembersHealthy,
    /// Every replica has applied all its primary sent: a replication lag
    /// of zero.
    ReplicationCaughtUp,
    /// The S3 store heals nothing: its backlog is empty.
    HealingBacklogEmpty,
    /// A backup taken within the recovery point and verified.
    BackupVerified,
    /// At least so many hundredths of the storage are free.
    FreeCapacity {
        /// Hundredths of the storage, at least.
        percent: Percent,
    },
    /// PostgreSQL's transaction IDs leave room for a backfill.
    TransactionIdHeadroom,
    /// The storage machines changed the S3 store's stripe.
    StripeChanged,
}

impl fmt::Display for Predicate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MembersHealthy => formatter.write_str("members-healthy"),
            Self::ReplicationCaughtUp => formatter.write_str("replication-caught-up"),
            Self::HealingBacklogEmpty => formatter.write_str("healing-backlog-empty"),
            Self::BackupVerified => formatter.write_str("backup-verified"),
            Self::FreeCapacity { percent } => write!(formatter, "free-capacity\t{percent}"),
            Self::TransactionIdHeadroom => formatter.write_str("transaction-id-headroom"),
            Self::StripeChanged => formatter.write_str("stripe-changed"),
        }
    }
}

/// Where a step marks on the data that it ran (rule 2), so that a restore
/// takes the mark back with the data. A form, never a version number
/// (CONTRIBUTING §13a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Marker {
    /// A ZFS user property on the dataset, `atomos:<name>`.
    ZfsProperty(Name),
    /// A row of the schema's own table of migrations.
    SchemaRow {
        /// The table.
        table: Identifier,
    },
    /// Each blob row's encoding, the form it is in.
    BlobForm,
}

impl fmt::Display for Marker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZfsProperty(name) => write!(formatter, "zfs-property\tatomos:{name}"),
            Self::SchemaRow { table } => write!(formatter, "schema-row\t{table}"),
            Self::BlobForm => formatter.write_str("blob-form"),
        }
    }
}

/// A container image by its digest: `<repository>@sha256:<64 hex digits>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Image(&'static str);

impl Image {
    /// The image `reference`.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for a reference that is no
    /// repository followed by `@sha256:` and 64 lower-case hexadecimal
    /// digits; at run time otherwise.
    #[must_use]
    pub const fn new(reference: &'static str) -> Self {
        assert!(
            is_pinned(reference.as_bytes()),
            "an image is pinned by its digest: <repository>@sha256:<64 hex digits>"
        );
        Self(reference)
    }
}

impl fmt::Display for Image {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Whether `bytes` are a repository, `@sha256:` and 64 lower-case
/// hexadecimal digits.
const fn is_pinned(bytes: &[u8]) -> bool {
    const SEPARATOR: &[u8] = b"@sha256:";
    const DIGITS: usize = 64;
    let tail = SEPARATOR.len() + DIGITS;
    if bytes.len() <= tail {
        return false;
    }
    let start = bytes.len() - tail;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let fits = if index < start {
            byte.is_ascii_graphic() && byte != b'@'
        } else if index < start + SEPARATOR.len() {
            byte == SEPARATOR[index - start]
        } else {
            byte.is_ascii_digit() || (byte >= b'a' && byte <= b'f')
        };
        if !fits {
            return false;
        }
        index += 1;
    }
    true
}

/// A third-party application's own migration command, run as a job
/// (rule 1, the one general operation): in the pod sandbox, under its
/// migrator role, after a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Job {
    /// The image it runs, by digest.
    pub image: Image,
    /// The command and its arguments.
    pub command: &'static [&'static str],
    /// The database role it runs as: the application's migrator.
    pub role: Name,
    /// Where the application marks what it migrated.
    pub marker: Marker,
}

/// What a step does: one of the operations atomos implements and tests once
/// (rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// A Kubernetes node cordoned and drained through the Eviction API.
    Drain,
    /// A `CloudNativePG` cluster's primary handed to the replica with no lag.
    CnpgSwitchover,
    /// A `CloudNativePG` cluster raised to a new PostgreSQL major in place
    /// (Q-605).
    CnpgMajorUpgrade,
    /// A `CloudNativePG` on-demand backup with its WAL position, restored by
    /// point-in-time recovery: a database's one snapshot -- never a ZFS
    /// snapshot of an instance's volume (the coordinator, item 6.4 of
    /// 2026-12-22, decided (a)).
    CnpgBackup,
    /// SQL changes applied in the migration's phase, an expand or a
    /// contract, in the lock-light forms (rule 7).
    SqlApply {
        /// The schema's table of migrations that marks each applied.
        table: Identifier,
    },
    /// The application's volumes snapshotted, all at one moment.
    ZfsSnapshot,
    /// The application's volumes rolled back to the snapshot.
    ZfsRollback,
    /// A pool's `compatibility` raised, enabling the features it names.
    ZpoolRaiseCompatibility,
    /// Kubernetes' stored objects rewritten in their storage version.
    K8sStorageVersionMigration {
        /// The resource.
        resource: Identifier,
    },
    /// S3 blobs recoded batch by batch, each blob row marked with its form.
    S3Recode,
    /// A VRRP member's priority lowered, so that its partner takes over.
    VrrpDemote,
    /// A machine's next version written into its free slot and started.
    ImageHop,
    /// An application's own migration command.
    JobRun(Job),
}

impl Operation {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Drain => "drain",
            Self::CnpgSwitchover => "cnpg.switchover",
            Self::CnpgMajorUpgrade => "cnpg.major_upgrade",
            Self::CnpgBackup => "cnpg.backup",
            Self::SqlApply { .. } => "sql.apply",
            Self::ZfsSnapshot => "zfs.snapshot",
            Self::ZfsRollback => "zfs.rollback",
            Self::ZpoolRaiseCompatibility => "zpool.raise_compatibility",
            Self::K8sStorageVersionMigration { .. } => "k8s.storage_version_migration",
            Self::S3Recode => "s3.recode",
            Self::VrrpDemote => "vrrp.demote",
            Self::ImageHop => "image.hop",
            Self::JobRun(_) => "job.run",
        }
    }

    /// Whether the operation takes a snapshot a failure is restored from:
    /// the volumes' or the database's.
    #[must_use]
    pub fn snapshots(self) -> bool {
        matches!(self, Self::ZfsSnapshot | Self::CnpgBackup)
    }

    /// Whether the operation rewrites a database: SQL applied, a major
    /// upgrade, or an application's own command, which runs under the
    /// application's database migrator role. A restore brings such a
    /// database back only from its own backup, never from a ZFS snapshot
    /// of an instance's volume (the coordinator, item 6.4 of 2026-12-22).
    #[must_use]
    pub fn rewrites_database(self) -> bool {
        matches!(
            self,
            Self::SqlApply { .. } | Self::CnpgMajorUpgrade | Self::JobRun(_)
        )
    }
}

/// One step of a migration: a operation, and how long it may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationStep {
    /// What it does.
    pub operation: Operation,
    /// How long it may take (decision 0051).
    pub limit: Limit,
}

/// What shows that a migration did what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// A claim of the machine, by its name.
    Claim(Name),
    /// An invariant of the data, by its name.
    Invariant(Name),
}

/// What a cost model rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Basis {
    /// Modelled, not yet measured: the plan says so.
    Modelled,
    /// Measured by the stage-3 claim named.
    Measured {
        /// The claim.
        claim: Name,
    },
}

/// How long a pause or an outage lasts: a range, never a point it cannot
/// defend (§2.9), and what it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CostModel {
    /// The fewest seconds.
    least: u64,
    /// The most seconds.
    most: u64,
    /// What it rests on.
    basis: Basis,
}

impl CostModel {
    /// From `least` to `most` seconds, resting on `basis`.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for `least` past `most`; at run time
    /// otherwise.
    #[must_use]
    pub const fn new(least: u64, most: u64, basis: Basis) -> Self {
        assert!(least <= most, "a range runs from its least to its most");
        Self { least, most, basis }
    }

    /// The fewest seconds.
    #[must_use]
    pub fn least(self) -> u64 {
        self.least
    }

    /// The most seconds.
    #[must_use]
    pub fn most(self) -> u64 {
        self.most
    }

    /// What it rests on.
    #[must_use]
    pub fn basis(self) -> Basis {
        self.basis
    }
}

/// What a migration does to a service's availability (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Impact {
    /// No request fails under load, as the stage-3 claim named shows.
    Invisible {
        /// The claim that runs it under load with no failed request.
        claim: Name,
    },
    /// One instance pauses, for as long as the model says.
    Pause(CostModel),
    /// The service is unavailable, for as long as the model says.
    Outage(CostModel),
}

impl Impact {
    /// Its class, as the plan shows it.
    #[must_use]
    pub fn class(self) -> ImpactClass {
        match self {
            Self::Invisible { .. } => ImpactClass::Invisible,
            Self::Pause(_) => ImpactClass::Pause,
            Self::Outage(_) => ImpactClass::Outage,
        }
    }
}

/// An impact's class, without its proof or its model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImpactClass {
    /// No request fails.
    Invisible,
    /// One instance pauses.
    Pause,
    /// The service is unavailable.
    Outage,
}

impl ImpactClass {
    /// The word the plan and a declaration's canonical form write.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Invisible => "invisible",
            Self::Pause => "pause",
            Self::Outage => "outage",
        }
    }
}

/// What happens when a step or a check fails. There is no "continue".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FailurePolicy {
    /// The steps undone: a compatible or checkpointed migration's.
    Revert,
    /// The unit held out of service, its budget kept consumed, and the fix
    /// a new version.
    Hold,
    /// The snapshot taken first restored, then fixed forward.
    Restore,
}

impl FailurePolicy {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Revert => "revert",
            Self::Hold => "hold",
            Self::Restore => "restore",
        }
    }
}

/// Every field of a migration, as a module writes it for one of its
/// components ([`crate::migration::Component::migration`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Declaration {
    /// The generation it starts from: the group's effective generation.
    pub from: Generation,
    /// The generation it leaves.
    pub to: Generation,
    /// Its name among the component's migrations of this edge.
    pub name: Name,
    /// What puts it in a plan.
    pub trigger: Trigger,
    /// Where its subject lives.
    pub scope: Scope,
    /// How it runs.
    pub shape: Shape,
    /// When in a rollout it runs.
    pub phase: Phase,
    /// What can be done about it once it ran.
    pub reversibility: Reversibility,
    /// What the observed state must say before it runs.
    pub preconditions: Vec<Predicate>,
    /// What it does, in order, each step idempotent.
    pub steps: Vec<MigrationStep>,
    /// What shows it did it.
    pub verification: Vec<Check>,
    /// What it does to availability.
    pub impact: Impact,
    /// What happens when it fails.
    pub on_failure: FailurePolicy,
}

/// Why a declaration is no migration: each a rule of §2.3 it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// `to` is not after `from`: generations only go up (Q-383).
    #[error("{component} goes from {from} to {to}: a generation only goes up")]
    Backwards {
        /// The component.
        component: Name,
        /// Where it starts.
        from: Generation,
        /// Where it ends.
        to: Generation,
    },
    /// No step.
    #[error("{0} has no step: a migration does something")]
    Empty(Name),
    /// Irreversible in an expand (rule 3).
    #[error(
        "{0} is irreversible in an expand: what cannot be undone waits for the group's \
         finalisation, a contract or a convert"
    )]
    IrreversibleBeforeFinalisation(Name),
    /// Invisible where no other instance serves, or not rolled or online
    /// (rule 4).
    #[error(
        "{0} says it is invisible, which needs a group of two instances or more, rolled one by \
         one or changed online together: declare its pause or outage"
    )]
    InvisibleWithoutProof(Name),
    /// Every member stopped, and less than an outage said.
    #[error("{0} stops every member of its group, which is an outage, and says less")]
    ExclusiveWithoutOutage(Name),
    /// A background migration outside a convert (§2.5 point 3).
    #[error("{0} runs in the background, which is a conversion after finalisation: a convert")]
    BackgroundOutsideConvert(Name),
    /// SQL changes in a convert: `sql.apply` is an expand's or a contract's
    /// (rule 7).
    #[error("{0} applies SQL in a convert: sql.apply is an expand's or a contract's")]
    SqlOutsideExpandOrContract(Name),
    /// An application's own command run without a snapshot before (rule 1).
    #[error("{0} runs an application's own command, which needs it snapshotted first")]
    JobWithoutSnapshot(Name),
    /// Snapshotted, and the first step takes no snapshot.
    #[error("{0} is snapshotted, and its first step takes no snapshot")]
    SnapshotNotFirst(Name),
    /// Snapshotted, rewriting a database, and the snapshot it begins with
    /// holds no backup of the database.
    #[error(
        "{0} rewrites a database, and the snapshot it begins with holds no cnpg.backup: a \
         database is restored from its own backup, never from a ZFS snapshot"
    )]
    DatabaseNotBackedUp(Name),
    /// Restored on failure, and not snapshotted.
    #[error("{0} is restored on failure, which needs it snapshotted")]
    RestoreWithoutSnapshot(Name),
    /// Undone on failure, and neither compatible nor checkpointed.
    #[error("{0} is undone on failure, which only a compatible or checkpointed migration can be")]
    RevertWithoutUndo(Name),
}

/// A declaration that keeps every rule a declaration alone can break, of
/// its component, and the line it was declared at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// The component whose state it changes.
    component: Name,
    /// What the module wrote.
    declaration: Declaration,
    /// Where it wrote it.
    at: &'static Location<'static>,
}

impl Migration {
    /// The migration of `component` that `declaration` declares, at the
    /// caller's line.
    ///
    /// # Errors
    ///
    /// [`Refusal`], the first rule of §2.3 the declaration breaks.
    #[track_caller]
    pub fn declare(component: Name, declaration: Declaration) -> Result<Self, Refusal> {
        let at = Location::caller();
        refusal(component, &declaration).map_or(
            Ok(Self {
                component,
                declaration,
                at,
            }),
            Err,
        )
    }

    /// The component whose state it changes.
    #[must_use]
    pub fn component(&self) -> Name {
        self.component
    }

    /// What the module wrote.
    #[must_use]
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }

    /// The line it was declared at.
    #[must_use]
    pub fn at(&self) -> &'static Location<'static> {
        self.at
    }

    /// Its identifier, as the module `module` declares it.
    #[must_use]
    pub fn id(&self, module: &'static str) -> MigrationId {
        MigrationId {
            module,
            component: self.component,
            from: self.declaration.from,
            to: self.declaration.to,
            name: self.declaration.name,
        }
    }
}

/// The first rule of §2.3 that `declaration` of `component` breaks.
fn refusal(component: Name, declaration: &Declaration) -> Option<Refusal> {
    let Declaration {
        from,
        to,
        name,
        scope,
        shape,
        phase,
        reversibility,
        steps,
        impact,
        on_failure,
        ..
    } = declaration;
    let (name, reversibility) = (*name, *reversibility);
    let saved = SnapshotFirst::saves(steps);
    let online = matches!(
        shape,
        Shape::Rolling | Shape::Collective { exclusive: false }
    );
    if from >= to {
        Some(Refusal::Backwards {
            component,
            from: *from,
            to: *to,
        })
    } else if steps.is_empty() {
        Some(Refusal::Empty(name))
    } else if reversibility == Reversibility::Irreversible && *phase == Phase::Expand {
        Some(Refusal::IrreversibleBeforeFinalisation(name))
    } else if matches!(impact, Impact::Invisible { .. }) && !(scope.redundant() && online) {
        Some(Refusal::InvisibleWithoutProof(name))
    } else if *shape == (Shape::Collective { exclusive: true })
        && impact.class() != ImpactClass::Outage
    {
        Some(Refusal::ExclusiveWithoutOutage(name))
    } else if matches!(shape, Shape::Background(_)) && *phase != Phase::Convert {
        Some(Refusal::BackgroundOutsideConvert(name))
    } else if *phase == Phase::Convert
        && steps
            .iter()
            .any(|step| matches!(step.operation, Operation::SqlApply { .. }))
    {
        Some(Refusal::SqlOutsideExpandOrContract(name))
    } else if reversibility != Reversibility::Snapshotted
        && steps
            .iter()
            .any(|step| matches!(step.operation, Operation::JobRun(_)))
    {
        Some(Refusal::JobWithoutSnapshot(name))
    } else if reversibility == Reversibility::Snapshotted && !(saved.volumes || saved.database) {
        Some(Refusal::SnapshotNotFirst(name))
    } else if reversibility == Reversibility::Snapshotted
        && !saved.database
        && steps.iter().any(|step| step.operation.rewrites_database())
    {
        Some(Refusal::DatabaseNotBackedUp(name))
    } else if *on_failure == FailurePolicy::Restore && reversibility != Reversibility::Snapshotted {
        Some(Refusal::RestoreWithoutSnapshot(name))
    } else if *on_failure == FailurePolicy::Revert
        && !matches!(
            reversibility,
            Reversibility::Compatible | Reversibility::Checkpointed
        )
    {
        Some(Refusal::RevertWithoutUndo(name))
    } else {
        None
    }
}

/// A migration's identifier: `<module>/<component>/<from>-><to>/<name>`,
/// made of its fields, never written by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MigrationId {
    /// The module that declares it.
    pub module: &'static str,
    /// The component.
    pub component: Name,
    /// The generation it starts from.
    pub from: Generation,
    /// The generation it leaves.
    pub to: Generation,
    /// Its name.
    pub name: Name,
}

impl fmt::Display for MigrationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            module,
            component,
            from,
            to,
            name,
        } = self;
        write!(formatter, "{module}/{component}/{from}->{to}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::{Just, Strategy, prop_assert, prop_oneof, proptest};

    use super::{
        Basis, Check, CostModel, Declaration, FailurePolicy, GroupKind, Image, Impact, ImpactClass,
        Job, Marker, Migration, MigrationStep, Operation, Phase, Predicate, Refusal, Reversibility,
        Scope, Shape, Throttle, Trigger, is_pinned,
    };
    use crate::limit::Limit;
    use crate::migration::names::{Generation, Identifier, Name, Percent};

    const COMPONENT: Name = Name::new("store");
    const NAME: Name = Name::new("rewrite");
    const CLAIM: Name = Name::new("serves-under-load");
    const MODEL: CostModel = CostModel::new(10, 60, Basis::Modelled);
    const DIGEST: &str = "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A step of `operation`, a minute at most.
    fn step(operation: Operation) -> MigrationStep {
        MigrationStep {
            operation,
            limit: Limit::minutes(1),
        }
    }

    /// A declaration of these fields, from generation 1 to 2, its steps a
    /// snapshot first and an image hop.
    fn declaration(
        scope: Scope,
        shape: Shape,
        phase: Phase,
        reversibility: Reversibility,
        impact: Impact,
        on_failure: FailurePolicy,
    ) -> Declaration {
        Declaration {
            from: Generation::of(&[1]),
            to: Generation::of(&[2]),
            name: NAME,
            trigger: Trigger::Version,
            scope,
            shape,
            phase,
            reversibility,
            preconditions: vec![Predicate::MembersHealthy],
            steps: vec![step(Operation::ZfsSnapshot), step(Operation::ImageHop)],
            verification: vec![Check::Claim(CLAIM)],
            impact,
            on_failure,
        }
    }

    /// A declaration every rule admits: a rolled, compatible expand of a
    /// group of three that pauses one instance and is undone on failure.
    fn admitted() -> Declaration {
        declaration(
            group(3),
            Shape::Rolling,
            Phase::Expand,
            Reversibility::Compatible,
            Impact::Pause(MODEL),
            FailurePolicy::Revert,
        )
    }

    fn group(members: u32) -> Scope {
        Scope::Group {
            kind: GroupKind::DatabaseCluster,
            members: NonZeroU32::new(members).unwrap_or(NonZeroU32::MIN),
        }
    }

    const SCOPES: [Scope; 6] = [
        Scope::Unit,
        Scope::Group {
            kind: GroupKind::Replicas,
            members: NonZeroU32::MIN,
        },
        Scope::Group {
            kind: GroupKind::Etcd,
            members: NonZeroU32::new(2).unwrap(),
        },
        Scope::Cluster,
        Scope::Site,
        Scope::Project,
    ];
    const SHAPES: [Shape; 4] = [
        Shape::Rolling,
        Shape::Collective { exclusive: false },
        Shape::Collective { exclusive: true },
        Shape::Background(Throttle {
            batch: NonZeroU32::MIN,
            interval: NonZeroU32::MIN,
        }),
    ];
    const PHASES: [Phase; 3] = [
        Phase::Expand,
        Phase::Contract { completes: None },
        Phase::Convert,
    ];
    const REVERSIBILITIES: [Reversibility; 4] = [
        Reversibility::Compatible,
        Reversibility::Checkpointed,
        Reversibility::Snapshotted,
        Reversibility::Irreversible,
    ];
    const IMPACTS: [Impact; 3] = [
        Impact::Invisible { claim: CLAIM },
        Impact::Pause(MODEL),
        Impact::Outage(MODEL),
    ];
    const POLICIES: [FailurePolicy; 3] = [
        FailurePolicy::Revert,
        FailurePolicy::Hold,
        FailurePolicy::Restore,
    ];

    /// Whether atomos-migrations section 2.3 admits a declaration of these
    /// fields, said from the rules' own words rather than from the code.
    fn section_2_3_admits(
        scope: Scope,
        shape: Shape,
        phase: Phase,
        reversibility: Reversibility,
        impact: Impact,
        on_failure: FailurePolicy,
    ) -> bool {
        let instances_at_least_two = match scope {
            Scope::Group { members, .. } => members.get() >= 2,
            // One server is a cluster too (Q-580).
            _ => false,
        };
        let rolling_or_online = matches!(
            shape,
            Shape::Rolling | Shape::Collective { exclusive: false }
        );
        // Rule 3: irreversible only after finalisation.
        let rule_3 = !(reversibility == Reversibility::Irreversible && phase == Phase::Expand);
        // Rule 4: invisible needs two instances, rolling or online.
        let rule_4 = !matches!(impact, Impact::Invisible { .. })
            || (instances_at_least_two && rolling_or_online);
        // Section 2.5 point 2: an exclusive pass stops every member, an
        // outage; point 3: background migrations after finalisation.
        let exclusive =
            shape != Shape::Collective { exclusive: true } || matches!(impact, Impact::Outage(_));
        let background = !matches!(shape, Shape::Background(_)) || phase == Phase::Convert;
        // Section 2.7: undone only where compatible or checkpointed;
        // restored only from the snapshot taken first.
        let failure = match on_failure {
            FailurePolicy::Revert => matches!(
                reversibility,
                Reversibility::Compatible | Reversibility::Checkpointed
            ),
            FailurePolicy::Restore => reversibility == Reversibility::Snapshotted,
            FailurePolicy::Hold => true,
        };
        rule_3 && rule_4 && exclusive && background && failure
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: combinatorial, exhaustive. Oracle: specification.
    #[test]
    fn a_declaration_is_a_migration_exactly_where_section_2_3_admits_it() {
        // Combinatorial, exhaustive: scope x shape x phase x reversibility
        // x impact x failure policy; oracle: rules 3 and 4 of section 2.3,
        // section 2.5's points 2 and 3, and section 2.7's undo.
        let mut admitted = 0;
        for scope in SCOPES {
            for shape in SHAPES {
                for phase in PHASES {
                    for reversibility in REVERSIBILITIES {
                        for impact in IMPACTS {
                            for on_failure in POLICIES {
                                let fields =
                                    (scope, shape, phase, reversibility, impact, on_failure);
                                let declared = Migration::declare(
                                    COMPONENT,
                                    declaration(
                                        scope,
                                        shape,
                                        phase,
                                        reversibility,
                                        impact,
                                        on_failure,
                                    ),
                                );
                                assert_eq!(
                                    declared.is_ok(),
                                    section_2_3_admits(
                                        scope,
                                        shape,
                                        phase,
                                        reversibility,
                                        impact,
                                        on_failure
                                    ),
                                    "{fields:?}: {declared:?}"
                                );
                                admitted += usize::from(declared.is_ok());
                            }
                        }
                    }
                }
            }
        }
        // Some of every partition are admitted, so no rule refuses all.
        assert!(admitted > 0);
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn each_refusal_names_the_rule_it_breaks() {
        // Partition: one declaration per refusal, breaking that rule alone.
        /// A refusal, the change to an admitted declaration that breaks its
        /// rule alone, and what it says.
        type Case<'a> = (Refusal, &'a dyn Fn(&mut Declaration), &'a str);
        let refused = |change: &dyn Fn(&mut Declaration)| {
            let mut declaration = admitted();
            change(&mut declaration);
            Migration::declare(COMPONENT, declaration)
                .map(|_| ())
                .unwrap_err()
        };
        let cases: [Case<'_>; 12] = [
            (
                Refusal::Backwards {
                    component: COMPONENT,
                    from: Generation::of(&[2]),
                    to: Generation::of(&[2]),
                },
                &|declaration| declaration.from = Generation::of(&[2]),
                "store goes from 2 to 2: a generation only goes up",
            ),
            (
                Refusal::Empty(NAME),
                &|declaration| declaration.steps.clear(),
                "rewrite has no step",
            ),
            (
                Refusal::IrreversibleBeforeFinalisation(NAME),
                &|declaration| {
                    declaration.reversibility = Reversibility::Irreversible;
                    declaration.on_failure = FailurePolicy::Hold;
                },
                "irreversible in an expand",
            ),
            (
                Refusal::InvisibleWithoutProof(NAME),
                &|declaration| {
                    declaration.scope = Scope::Unit;
                    declaration.impact = Impact::Invisible { claim: CLAIM };
                },
                "needs a group of two instances or more",
            ),
            (
                Refusal::InvisibleWithoutProof(NAME),
                &|declaration| {
                    declaration.shape = Shape::Collective { exclusive: true };
                    declaration.impact = Impact::Invisible { claim: CLAIM };
                },
                "rolled one by one or changed online together",
            ),
            (
                Refusal::ExclusiveWithoutOutage(NAME),
                &|declaration| declaration.shape = Shape::Collective { exclusive: true },
                "stops every member of its group",
            ),
            (
                Refusal::BackgroundOutsideConvert(NAME),
                &|declaration| declaration.shape = SHAPES[3],
                "runs in the background",
            ),
            (
                Refusal::SqlOutsideExpandOrContract(NAME),
                &|declaration| {
                    declaration.phase = Phase::Convert;
                    declaration.steps.push(step(Operation::SqlApply {
                        table: Identifier::new("schema_migrations"),
                    }));
                },
                "applies SQL in a convert",
            ),
            (
                Refusal::JobWithoutSnapshot(NAME),
                &|declaration| declaration.steps.push(step(Operation::JobRun(job()))),
                "needs it snapshotted first",
            ),
            (
                Refusal::SnapshotNotFirst(NAME),
                &|declaration| {
                    declaration.reversibility = Reversibility::Snapshotted;
                    declaration.on_failure = FailurePolicy::Restore;
                    declaration.steps.reverse();
                },
                "its first step takes no snapshot",
            ),
            (
                Refusal::RestoreWithoutSnapshot(NAME),
                &|declaration| declaration.on_failure = FailurePolicy::Restore,
                "needs it snapshotted",
            ),
            (
                Refusal::RevertWithoutUndo(NAME),
                &|declaration| {
                    declaration.phase = Phase::Convert;
                    declaration.reversibility = Reversibility::Irreversible;
                },
                "only a compatible or checkpointed migration",
            ),
        ];
        for (expected, change, says) in cases {
            let refusal = refused(change);
            assert_eq!(refusal, expected);
            assert!(refusal.to_string().contains(says), "{refusal}");
        }
    }

    fn job() -> Job {
        Job {
            image: Image::new(DIGEST),
            command: &["app", "migrate"],
            role: Name::new("app-migrator"),
            marker: Marker::SchemaRow {
                table: Identifier::new("app_migrations"),
            },
        }
    }

    /// Verifies: REQ-MIGRATIONS-2, REQ-MIGRATIONS-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_snapshotted_migration_that_rewrites_a_database_begins_with_its_backup() {
        // Partition over the snapshot a snapshotted migration begins with,
        // against each operation that rewrites a database; oracle: item 6.4
        // of 2026-12-22 (a database by its own backup, never a ZFS
        // snapshot) and rule 1.
        let snapshotted = |steps: Vec<Operation>| {
            let mut declaration = admitted();
            declaration.reversibility = Reversibility::Snapshotted;
            declaration.on_failure = FailurePolicy::Restore;
            declaration.steps = steps.into_iter().map(step).collect();
            Migration::declare(COMPONENT, declaration).map(|_| ())
        };
        let sql = Operation::SqlApply {
            table: Identifier::new("schema_migrations"),
        };
        for rewrite in [sql, Operation::CnpgMajorUpgrade, Operation::JobRun(job())] {
            // The volumes' snapshot alone: the database would not come back.
            let refusal = snapshotted(vec![Operation::ZfsSnapshot, rewrite]).unwrap_err();
            assert_eq!(refusal, Refusal::DatabaseNotBackedUp(NAME));
            assert!(
                refusal
                    .to_string()
                    .contains("holds no cnpg.backup: a database is restored from its own backup"),
                "{}",
                atomos_error::said(&refusal)
            );
            // A backup after another step is no snapshot first.
            assert_eq!(
                snapshotted(vec![
                    Operation::ZfsSnapshot,
                    Operation::ImageHop,
                    Operation::CnpgBackup,
                    rewrite
                ]),
                Err(Refusal::DatabaseNotBackedUp(NAME))
            );
            // The backup first, or among the leading snapshots: admitted.
            assert_eq!(snapshotted(vec![Operation::CnpgBackup, rewrite]), Ok(()));
            assert_eq!(
                snapshotted(vec![Operation::ZfsSnapshot, Operation::CnpgBackup, rewrite]),
                Ok(())
            );
        }
        // What rewrites no database needs the volumes' snapshot alone.
        assert_eq!(
            snapshotted(vec![Operation::ZfsSnapshot, Operation::ImageHop]),
            Ok(())
        );
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_job_runs_after_a_snapshot_and_is_restored_from_it() {
        // Rule 1: job.run, the one general operation, with a snapshot
        // before.
        let mut declaration = admitted();
        declaration.reversibility = Reversibility::Snapshotted;
        declaration.on_failure = FailurePolicy::Restore;
        declaration.steps = vec![step(Operation::CnpgBackup), step(Operation::JobRun(job()))];
        let migration = Migration::declare(COMPONENT, declaration.clone())
            .map_err(|refusal| atomos_error::said(&refusal));
        assert_eq!(
            migration.as_ref().map(Migration::declaration),
            Ok(&declaration)
        );
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_migration_keeps_the_line_it_was_declared_at_and_its_id_is_made_of_its_fields() {
        let line = line!() + 1;
        let migration = Migration::declare(COMPONENT, admitted()).unwrap();
        assert_eq!(
            (migration.at().file(), migration.at().line()),
            (file!(), line)
        );
        assert_eq!(
            migration.id("example").to_string(),
            "example/store/1->2/rewrite"
        );
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_scope_is_redundant_with_a_group_of_two_instances_or_more() {
        // Boundary: one member and two; oracle: rule 4, and Q-580 (one
        // server is a cluster too).
        let redundant: Vec<bool> = SCOPES.iter().map(|scope| scope.redundant()).collect();
        assert_eq!(redundant, [false, false, true, false, false, false]);
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn an_image_is_pinned_by_its_digest() {
        // Partition: a pinned reference; a tag; a short digest; upper-case
        // digits; no repository; an at sign in the repository.
        assert!(is_pinned(DIGEST.as_bytes()));
        assert_eq!(Image::new(DIGEST).to_string(), DIGEST);
        let digest = &DIGEST[DIGEST.len() - 64..];
        for refused in [
            "registry.example/app:1.0".to_owned(),
            format!("app@sha256:{}", &digest[1..]),
            format!("app@sha256:{}", digest.to_uppercase()),
            format!("@sha256:{digest}"),
            format!("a@b@sha256:{digest}"),
            format!("app@sha512:{digest}"),
        ] {
            assert!(!is_pinned(refused.as_bytes()), "{refused}");
        }
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "pinned by its digest")]
    fn an_image_by_a_tag_does_not_construct() {
        let _ = Image::new(std::hint::black_box("registry.example/app:latest"));
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "from its least to its most")]
    fn a_range_that_ends_before_it_starts_does_not_construct() {
        let _ = CostModel::new(std::hint::black_box(2), 1, Basis::Modelled);
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_operation_is_written_with_the_word_rule_1_gives_it() {
        // Oracle: the names atomos-migrations sections 2.2 and 2.3 give the
        // operations (rule 1), phases, reversibilities, groups and failure
        // policies, and the markers of rule 2; each variant once.
        let operations = [
            Operation::Drain,
            Operation::CnpgSwitchover,
            Operation::CnpgMajorUpgrade,
            Operation::CnpgBackup,
            Operation::SqlApply {
                table: Identifier::new("schema_migrations"),
            },
            Operation::ZfsSnapshot,
            Operation::ZfsRollback,
            Operation::ZpoolRaiseCompatibility,
            Operation::K8sStorageVersionMigration {
                resource: Identifier::new("ingresses.networking.k8s.io"),
            },
            Operation::S3Recode,
            Operation::VrrpDemote,
            Operation::ImageHop,
            Operation::JobRun(job()),
        ];
        assert_eq!(
            operations.map(Operation::word),
            [
                "drain",
                "cnpg.switchover",
                "cnpg.major_upgrade",
                "cnpg.backup",
                "sql.apply",
                "zfs.snapshot",
                "zfs.rollback",
                "zpool.raise_compatibility",
                "k8s.storage_version_migration",
                "s3.recode",
                "vrrp.demote",
                "image.hop",
                "job.run",
            ]
        );
        let snapshots: Vec<bool> = operations
            .iter()
            .map(|operation| operation.snapshots())
            .collect();
        assert_eq!(
            snapshots,
            [
                false, false, false, true, false, true, false, false, false, false, false, false,
                false
            ]
        );
        // What rewrites a database: SQL, a major upgrade, and a job, which
        // runs under the application's database migrator role (rule 1).
        let rewrite: Vec<bool> = operations
            .iter()
            .map(|operation| operation.rewrites_database())
            .collect();
        assert_eq!(
            rewrite,
            [
                false, false, true, false, true, false, false, false, false, false, false, false,
                true
            ]
        );
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_phase_reversibility_policy_group_predicate_and_marker_has_its_word() {
        // Oracle: the names of sections 2.2 and 2.3 and rule 2's markers.
        assert_eq!(PHASES.map(Phase::word), ["expand", "contract", "convert"]);
        assert_eq!(
            REVERSIBILITIES.map(Reversibility::word),
            ["compatible", "checkpointed", "snapshotted", "irreversible"]
        );
        assert_eq!(
            POLICIES.map(FailurePolicy::word),
            ["revert", "hold", "restore"]
        );
        assert_eq!(
            [
                GroupKind::Replicas,
                GroupKind::DatabaseCluster,
                GroupKind::ObjectStore,
                GroupKind::Etcd,
                GroupKind::RouterPair,
            ]
            .map(GroupKind::word),
            [
                "replicas",
                "database-cluster",
                "object-store",
                "etcd",
                "router-pair"
            ]
        );
        let predicates = [
            Predicate::MembersHealthy,
            Predicate::ReplicationCaughtUp,
            Predicate::HealingBacklogEmpty,
            Predicate::BackupVerified,
            Predicate::FreeCapacity {
                percent: Percent::new(20),
            },
            Predicate::TransactionIdHeadroom,
            Predicate::StripeChanged,
        ]
        .map(|predicate| predicate.to_string());
        assert_eq!(
            predicates,
            [
                "members-healthy",
                "replication-caught-up",
                "healing-backlog-empty",
                "backup-verified",
                "free-capacity\t20",
                "transaction-id-headroom",
                "stripe-changed",
            ]
        );
        let markers = [
            Marker::ZfsProperty(Name::new("recoded")),
            Marker::SchemaRow {
                table: Identifier::new("schema_migrations"),
            },
            Marker::BlobForm,
        ]
        .map(|marker| marker.to_string());
        assert_eq!(
            markers,
            [
                "zfs-property\tatomos:recoded",
                "schema-row\tschema_migrations",
                "blob-form"
            ]
        );
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_cost_model_says_its_range_and_basis_and_an_impact_its_class() {
        let measured = CostModel::new(5, 9, Basis::Measured { claim: CLAIM });
        assert_eq!(
            (measured.least(), measured.most(), measured.basis()),
            (5, 9, Basis::Measured { claim: CLAIM })
        );
        let classes: Vec<&str> = IMPACTS.iter().map(|impact| impact.class().word()).collect();
        assert_eq!(classes, ["invisible", "pause", "outage"]);
        assert_eq!(Impact::Outage(measured).class(), ImpactClass::Outage);
    }

    fn any_operation() -> impl Strategy<Value = Operation> {
        prop_oneof![
            Just(Operation::Drain),
            Just(Operation::CnpgSwitchover),
            Just(Operation::CnpgMajorUpgrade),
            Just(Operation::CnpgBackup),
            Just(Operation::SqlApply {
                table: Identifier::new("schema_migrations")
            }),
            Just(Operation::ZfsSnapshot),
            Just(Operation::ZfsRollback),
            Just(Operation::ZpoolRaiseCompatibility),
            Just(Operation::K8sStorageVersionMigration {
                resource: Identifier::new("ingresses.networking.k8s.io")
            }),
            Just(Operation::S3Recode),
            Just(Operation::VrrpDemote),
            Just(Operation::ImageHop),
            Just(Operation::JobRun(job())),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-2. Technique: property. Oracle: invariant.
        #[test]
        fn every_migration_that_constructs_keeps_rules_1_3_and_4(
            scope in 0..SCOPES.len(),
            shape in 0..SHAPES.len(),
            phase in 0..PHASES.len(),
            reversibility in 0..REVERSIBILITIES.len(),
            impact in 0..IMPACTS.len(),
            on_failure in 0..POLICIES.len(),
            steps in proptest::collection::vec(any_operation(), 0..4),
        ) {
            // Property; oracle: rules 3 and 4 of section 2.3 and rule 1's
            // snapshot before a job, each as its own words say it. Rule 5
            // holds by type: a step cannot be written without its limit.
            let mut declaration = declaration(
                SCOPES[scope],
                SHAPES[shape],
                PHASES[phase],
                REVERSIBILITIES[reversibility],
                IMPACTS[impact],
                POLICIES[on_failure],
            );
            declaration.steps = steps
                .into_iter()
                .map(|operation| MigrationStep { operation, limit: Limit::seconds(30) })
                .collect();
            if let Ok(migration) = Migration::declare(COMPONENT, declaration) {
                let declared = migration.declaration();
                prop_assert!(!(declared.reversibility == Reversibility::Irreversible
                    && declared.phase == Phase::Expand));
                let invisible = matches!(declared.impact, Impact::Invisible { .. });
                let online = matches!(declared.shape, Shape::Rolling | Shape::Collective { exclusive: false });
                // Two instances or more: a group of two members or more,
                // never a unit, a cluster (one server may be one, Q-580), a
                // site or a project.
                let two_or_more = matches!(
                    declared.scope,
                    Scope::Group { members, .. } if members.get() >= 2
                );
                prop_assert!(!invisible || (two_or_more && online));
                prop_assert!(!declared.steps.is_empty());
                if declared.steps.iter().any(|step| matches!(step.operation, Operation::JobRun(_))) {
                    prop_assert!(declared.steps[0].operation.snapshots());
                }
                // Item 6.4: a snapshotted migration that applies SQL,
                // upgrades a major or runs a job backs the database up in
                // the snapshot it begins with.
                let rewrites = declared.steps.iter().any(|step| matches!(
                    step.operation,
                    Operation::SqlApply { .. } | Operation::CnpgMajorUpgrade | Operation::JobRun(_)
                ));
                if declared.reversibility == Reversibility::Snapshotted && rewrites {
                    prop_assert!(declared
                        .steps
                        .iter()
                        .take_while(|step| matches!(step.operation, Operation::ZfsSnapshot | Operation::CnpgBackup))
                        .any(|step| step.operation == Operation::CnpgBackup));
                }
            }
        }
    }
}
