// SPDX-License-Identifier: Apache-2.0

//! A workload's references: the fields that name an entry or another
//! workload (research `platform-services.md` §3.1, §3.2). A reference names
//! what its own lines created, by its bare name, and creates nothing.
//!
//! Every kind of reference answers the same six questions -- [`Reference`]
//! -- each with a typed value or why it does not apply, taking the
//! referrer's [`Scope`] as a parameter and never branching on anything else
//! about whose the workload is. [`resolved`] holds the references to what
//! the rules ask of them before anything is derived.

use std::collections::{BTreeMap, BTreeSet};

use atomos_yaml::Spanned;

use super::derivation::{
    Answer, Credential, Instance, Object, Observation, Projection, Protection, Reach, Reason,
};
use super::registry::ReferenceKind;
use super::{Declaration, Platform, Running, Trust, anchor, contradiction, invalid};
use crate::error::{Error, Location};
use crate::schema::at;
use crate::schema::buckets::Bucket;
use crate::schema::database_clusters::{Database, DatabaseCluster};
use crate::schema::key_value_stores::KeyValueStore;
use crate::schema::volumes::Volume;
use crate::schema::workloads::{Restore, VolumeMount, Workload, WorkloadUse};

/// Whose a workload is, as every derivation takes it: its trust class and
/// the trust domain its identity is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope<'a> {
    /// Its trust class.
    pub trust: Trust,
    /// The project's domain, its trust domain (Q-365).
    pub domain: &'a str,
}

impl Scope<'_> {
    /// The SPIFFE ID of the workload `name`: `spiffe://<domain>/workload/
    /// <name>` for the project's, `.../plane/<name>` for the plane's
    /// (§12.2).
    #[must_use]
    pub fn identity(&self, name: &str) -> String {
        format!(
            "spiffe://{}/{}/{name}",
            self.domain,
            self.trust.identity_path()
        )
    }
}

/// The six things every reference derives (§3.2).
pub trait Reference {
    /// Its kind, as the registry knows it.
    fn kind(&self) -> ReferenceKind;
    /// Where the reference is written: the line every derivation of it
    /// follows from, where it is written in a file.
    fn written(&self) -> Option<Location>;
    /// Which written entry, and the objects each reference needs that have
    /// no alternative.
    fn instance(&self, scope: Scope<'_>) -> Answer<Instance>;
    /// How the workload proves who it is, and how that is renewed.
    fn credential(&self, scope: Scope<'_>) -> Answer<Credential>;
    /// Which network path opens, to the referrer alone.
    fn reach(&self, scope: Scope<'_>) -> Answer<Reach>;
    /// What appears in the container, and how the image finds it.
    fn projection(&self, scope: Scope<'_>) -> Answer<Projection>;
    /// What is measured, shown and alerted.
    fn observation(&self, scope: Scope<'_>) -> Answer<Observation>;
    /// What is backed up, and what can be restored: the entry's, inherited.
    fn protection(&self, scope: Scope<'_>) -> Answer<Protection>;
}

/// The name a PostgreSQL role of `workload` takes: its name, a hyphen made
/// an underscore -- a name has no underscore, so two workloads' never meet
/// -- and the role's (DAS-100).
#[must_use]
pub fn role(workload: &str, of: &str) -> String {
    format!("{}_{of}", workload.replace('-', "_"))
}

/// The port on the pod's loopback a workload's `index`-th reference of a
/// kind is projected at: the protocol's own, counted up (§12.2).
fn counted(port: u16, index: usize) -> u16 {
    port.saturating_add(u16::try_from(index).unwrap_or(u16::MAX))
}

/// `database: <name>`.
#[derive(Debug)]
pub struct DatabaseReference<'a> {
    /// The referrer.
    pub workload: &'a Workload,
    /// The database.
    pub database: &'a Database,
    /// Its cluster.
    pub cluster: &'a DatabaseCluster,
}

impl Reference for DatabaseReference<'_> {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::Database
    }

    fn written(&self) -> Option<Location> {
        self.workload.database.as_ref().map(at)
    }

    fn instance(&self, _scope: Scope<'_>) -> Answer<Instance> {
        let name = &self.workload.name.value;
        Answer::Derived(Instance {
            entry: format!(
                "the database {} of the cluster {}",
                self.database.name.value, self.cluster.name.value
            ),
            objects: ["owner", "migrator", "runtime"]
                .into_iter()
                .map(|of| Object::Role(role(name, of)))
                .collect(),
        })
    }

    fn credential(&self, _scope: Scope<'_>) -> Answer<Credential> {
        let name = &self.workload.name.value;
        Answer::Derived(Credential::ClientCertificates {
            roles: vec![role(name, "migrator"), role(name, "runtime")],
        })
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        // A stable Service pair per application, whichever cluster holds
        // its database (roadmap M5.9, 2026-12-20).
        let workload = &self.workload.name.value;
        Answer::Derived(Reach {
            from: workload.clone(),
            to: format!("{workload}-database-rw and {workload}-database-ro"),
            port: Some(5432),
            through: Some("the node's pooler"),
        })
    }

    fn projection(&self, _scope: Scope<'_>) -> Answer<Projection> {
        Answer::Derived(Projection::Binding {
            directory: "/bindings/database".to_owned(),
            kind: "postgresql",
            address: "127.0.0.1:5432".to_owned(),
        })
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec![
                "connections against the limit",
                "the longest transaction",
                "statements' totals",
            ],
        })
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(Protection::Archived)
    }
}

/// One of `key_value_stores: [<name>, ...]`.
#[derive(Debug)]
pub struct KeyValueStoreReference<'a> {
    /// The referrer.
    pub workload: &'a Workload,
    /// The store.
    pub store: &'a KeyValueStore,
    /// Its place among the referrer's stores.
    pub index: usize,
}

impl Reference for KeyValueStoreReference<'_> {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::KeyValueStore
    }

    fn written(&self) -> Option<Location> {
        self.workload.key_value_stores.get(self.index).map(at)
    }

    fn instance(&self, scope: Scope<'_>) -> Answer<Instance> {
        Answer::Derived(Instance {
            entry: format!("the key-value store {}", self.store.name.value),
            objects: vec![Object::AclUser(scope.identity(&self.workload.name.value))],
        })
    }

    fn credential(&self, scope: Scope<'_>) -> Answer<Credential> {
        Answer::Derived(Credential::Identity {
            id: scope.identity(&self.workload.name.value),
        })
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        Answer::Derived(Reach {
            from: self.workload.name.value.clone(),
            to: self.store.name.value.clone(),
            port: Some(6379),
            through: Some("the node's proxy"),
        })
    }

    fn projection(&self, _scope: Scope<'_>) -> Answer<Projection> {
        Answer::Derived(Projection::Binding {
            directory: format!("/bindings/{}", self.store.name.value),
            kind: "redis",
            address: format!("127.0.0.1:{}", counted(6379, self.index)),
        })
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["memory against its maxmemory", "evicted keys", "commands"],
        })
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(super::entry::store_protection(self.store))
    }
}

/// One of `buckets: [<name>, ...]`.
#[derive(Debug)]
pub struct BucketReference<'a> {
    /// The referrer.
    pub workload: &'a Workload,
    /// The bucket.
    pub bucket: &'a Bucket,
}

impl Reference for BucketReference<'_> {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::Bucket
    }

    fn written(&self) -> Option<Location> {
        self.workload
            .buckets
            .iter()
            .find(|name| name.value == self.bucket.name.value)
            .map(at)
    }

    fn instance(&self, _scope: Scope<'_>) -> Answer<Instance> {
        Answer::Derived(Instance {
            entry: format!("the bucket {}", self.bucket.name.value),
            objects: vec![Object::AccessKey(self.workload.name.value.clone())],
        })
    }

    fn credential(&self, _scope: Scope<'_>) -> Answer<Credential> {
        Answer::Derived(Credential::AccessKey {
            file: format!("/bindings/{}/credentials", self.bucket.name.value),
        })
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        Answer::Derived(Reach {
            from: self.workload.name.value.clone(),
            to: "the object storage's servers".to_owned(),
            port: None,
            through: Some("the gateway beside it in its pod"),
        })
    }

    fn projection(&self, _scope: Scope<'_>) -> Answer<Projection> {
        Answer::Derived(Projection::Binding {
            directory: format!("/bindings/{}", self.bucket.name.value),
            kind: "s3",
            address: "127.0.0.1:9000".to_owned(),
        })
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["objects and bytes stored", "requests by outcome"],
        })
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(super::entry::bucket_protection(self.bucket))
    }
}

/// One of `mounts: [{volume, path}, ...]`.
#[derive(Debug)]
pub struct VolumeReference<'a> {
    /// The referrer.
    pub workload: &'a Workload,
    /// The mount.
    pub mount: &'a VolumeMount,
    /// The volume.
    pub volume: &'a Volume,
}

impl Reference for VolumeReference<'_> {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::Volume
    }

    fn written(&self) -> Option<Location> {
        Some(at(&self.mount.volume))
    }

    fn instance(&self, _scope: Scope<'_>) -> Answer<Instance> {
        Answer::Derived(Instance {
            entry: format!("the volume {}", self.volume.name.value),
            objects: vec![Object::Mount(self.mount.path.value.clone())],
        })
    }

    fn credential(&self, _scope: Scope<'_>) -> Answer<Credential> {
        Answer::NotApplicable(Reason(
            "a volume is mounted by the node it is on, and nothing that crosses a network \
             proves who mounts it",
        ))
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        Answer::NotApplicable(Reason("a mounted volume opens no network path"))
    }

    fn projection(&self, _scope: Scope<'_>) -> Answer<Projection> {
        Answer::Derived(Projection::Mounted {
            path: self.mount.path.value.clone(),
        })
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["bytes used against its pool's free room"],
        })
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        Answer::Derived(super::entry::volume_protection(self.volume))
    }
}

/// One of `uses: [{workload, restore}, ...]`.
#[derive(Debug)]
pub struct WorkloadReference<'a> {
    /// The referrer.
    pub workload: &'a Workload,
    /// The use.
    pub used: &'a WorkloadUse,
}

impl Reference for WorkloadReference<'_> {
    fn kind(&self) -> ReferenceKind {
        ReferenceKind::Workload
    }

    fn written(&self) -> Option<Location> {
        Some(at(&self.used.workload))
    }

    fn instance(&self, _scope: Scope<'_>) -> Answer<Instance> {
        Answer::Derived(Instance {
            entry: format!("the workload {}", self.used.workload.value),
            objects: Vec::new(),
        })
    }

    fn credential(&self, scope: Scope<'_>) -> Answer<Credential> {
        Answer::Derived(Credential::Identity {
            id: scope.identity(&self.workload.name.value),
        })
    }

    fn reach(&self, _scope: Scope<'_>) -> Answer<Reach> {
        Answer::Derived(Reach {
            from: self.workload.name.value.clone(),
            to: self.used.workload.value.clone(),
            port: None,
            through: None,
        })
    }

    fn projection(&self, scope: Scope<'_>) -> Answer<Projection> {
        let used = &self.used.workload.value;
        Answer::Derived(Projection::Binding {
            directory: format!("/bindings/uses-{used}"),
            kind: "workload",
            address: format!("{used}.{}", scope.domain),
        })
    }

    fn observation(&self, _scope: Scope<'_>) -> Answer<Observation> {
        Answer::Derived(Observation {
            measured: vec!["requests between the two by outcome and latency"],
        })
    }

    fn protection(&self, _scope: Scope<'_>) -> Answer<Protection> {
        let used = self.used.workload.value.clone();
        match self.used.restore.as_ref().map(|restore| restore.value) {
            Some(Restore::Together) => Answer::Derived(Protection::RestoredWith(used)),
            Some(Restore::Apart) => Answer::Derived(Protection::RestoredApart(used)),
            None => Answer::NotApplicable(Reason(
                "one of the two keeps no data that is backed up, so there is nothing to \
                 restore together",
            )),
        }
    }
}

/// Every reference `running` makes, in the order its lines write them.
#[must_use]
pub fn of<'p>(
    platform: &'p Platform<'_>,
    running: &'p Running<'_>,
) -> Vec<Box<dyn Reference + 'p>> {
    let workload = running.declaration.declared;
    let mut references: Vec<Box<dyn Reference + 'p>> = Vec::new();
    if let Some((cluster, database)) = workload
        .database
        .as_ref()
        .and_then(|name| platform.database(&name.value))
    {
        references.push(Box::new(DatabaseReference {
            workload,
            database,
            cluster: cluster.declared,
        }));
    }
    references.extend(
        workload
            .key_value_stores
            .iter()
            .enumerate()
            .filter_map(|(index, name)| Some((index, platform.key_value_store(&name.value)?)))
            .map(|(index, store)| -> Box<dyn Reference + 'p> {
                Box::new(KeyValueStoreReference {
                    workload,
                    store: store.declared,
                    index,
                })
            }),
    );
    references.extend(
        workload
            .buckets
            .iter()
            .filter_map(|name| platform.bucket(&name.value))
            .map(|bucket| -> Box<dyn Reference + 'p> {
                Box::new(BucketReference {
                    workload,
                    bucket: bucket.declared,
                })
            }),
    );
    references.extend(
        workload
            .mounts
            .iter()
            .filter_map(|mount| Some((mount, platform.volume(&mount.volume.value)?)))
            .map(|(mount, volume)| -> Box<dyn Reference + 'p> {
                Box::new(VolumeReference {
                    workload,
                    mount,
                    volume: volume.declared,
                })
            }),
    );
    for used in &workload.uses {
        references.push(Box::new(WorkloadReference { workload, used }));
    }
    references
}

/// Each name a workload refers to, with whose it is.
struct Referred<'a> {
    /// The workload that refers.
    by: &'a Running<'a>,
    /// The name, where it is written.
    name: &'a Spanned<String>,
    /// Its field.
    field: &'static str,
}

/// Every reference of `platform` held to the rules (§4.1, §4.3; DAS-1401;
/// DDS-006): each resolves to a written entry of the same trust, each entry
/// is one workload's, a database a workload refers to is reached by
/// certificate alone and its workload says how it migrates, a use names
/// another workload, `restore` is written only where both keep backed-up
/// data, and a cluster's databases are one workload's or one consistency
/// group's.
///
/// # Errors
///
/// The first [`Error`] found.
pub fn resolved(platform: &Platform<'_>) -> Result<(), Error> {
    let mut owners: BTreeMap<(ReferenceKind, &str), Referred<'_>> = BTreeMap::new();
    for running in &platform.workloads {
        let workload = running.declaration.declared;
        let file = running.declaration.file;
        migrations_where_a_database_is(file, workload)?;
        derived_names_fit(file, workload)?;
        let named = workload
            .database
            .iter()
            .map(|name| (name, "workloads.database", ReferenceKind::Database))
            .chain(workload.key_value_stores.iter().map(|name| {
                (
                    name,
                    "workloads.key_value_stores",
                    ReferenceKind::KeyValueStore,
                )
            }))
            .chain(
                workload
                    .buckets
                    .iter()
                    .map(|name| (name, "workloads.buckets", ReferenceKind::Bucket)),
            )
            .chain(
                workload
                    .volumes()
                    .map(|name| (name, "workloads.mounts.volume", ReferenceKind::Volume)),
            );
        for (name, field, kind) in named {
            let what = kind.word();
            let trust = entry_trust(platform, kind, &name.value)
                .ok_or_else(|| unresolved(platform, file, name, field, kind))?;
            if trust != running.declaration.trust {
                return Err(invalid(
                    file,
                    at(name),
                    field,
                    (
                        "a reference across trust classes",
                        "an entry of the workload's own trust class",
                    ),
                    format!(
                        "{:?}, the {}'s, from a workload of the {}'s",
                        name.value,
                        trust.word(),
                        running.declaration.trust.word()
                    ),
                    "the plane's and the project's never share a cluster, a store, a bucket or \
                     a volume (DDS-006): declare the workload's own",
                ));
            }
            let key = (kind, name.value.as_str());
            if let Some(first) = owners.get(&key) {
                return Err(contradiction(
                    file,
                    format!(
                        "the {what} {:?} is referred to by {:?} and {:?}",
                        name.value, first.by.declaration.declared.name.value, workload.name.value
                    ),
                    (at(name), field, "the second workload's reference"),
                    vec![anchor(at(first.name), first.field, "the first's")],
                    &format!(
                        "give each workload a {what} of its own: what one keeps is restored, \
                         reached and limited as its own (DDS-006)"
                    ),
                ));
            }
            owners.insert(
                key,
                Referred {
                    by: running,
                    name,
                    field,
                },
            );
        }
        certificate_alone(platform, running)?;
        for used in &workload.uses {
            used_resolves(platform, running, used)?;
        }
    }
    consistency_groups(platform)
}

/// A database a workload refers to is reached by certificate alone: a
/// password is for an outside system that cannot present one (DAS-206).
fn certificate_alone(platform: &Platform<'_>, running: &Running<'_>) -> Result<(), Error> {
    let workload = running.declaration.declared;
    let file = running.declaration.file;
    if let Some((_, database)) = workload
        .database
        .as_ref()
        .and_then(|name| platform.database(&name.value))
        && let (Some(method), Some(named)) = (&database.password_authentication, &workload.database)
    {
        return Err(contradiction(
            file,
            format!(
                "the database {:?} takes a password, and the workload {:?} refers to it",
                database.name.value, workload.name.value
            ),
            (at(named), "workloads.database", "a workload's reference"),
            vec![anchor(
                at(method),
                "database_clusters.databases.password_authentication",
                "a password, for an outside system that cannot present a certificate",
            )],
            "take `password_authentication` out: a workload reaches its database by \
             certificate, through the node's pooler, and needs no password (DAS-206)",
        ));
    }
    Ok(())
}

/// The trust of the entry of `kind` named `name`, where there is one.
fn entry_trust(platform: &Platform<'_>, kind: ReferenceKind, name: &str) -> Option<Trust> {
    match kind {
        ReferenceKind::Database => platform.database(name).map(|(cluster, _)| cluster.trust),
        ReferenceKind::KeyValueStore => platform.key_value_store(name).map(|store| store.trust),
        ReferenceKind::Bucket => platform.bucket(name).map(|bucket| bucket.trust),
        ReferenceKind::Volume => platform.volume(name).map(|volume| volume.trust),
        ReferenceKind::Workload => platform
            .workload(name)
            .map(|running| running.declaration.trust),
    }
}

/// The refusal of a reference to an entry nobody wrote.
fn unresolved(
    platform: &Platform<'_>,
    file: &str,
    name: &Spanned<String>,
    field: &str,
    kind: ReferenceKind,
) -> Error {
    let what = kind.word();
    let names: Vec<&str> = match kind {
        ReferenceKind::Database => platform
            .database_clusters
            .iter()
            .flat_map(|cluster| cluster.declared.databases.value.iter())
            .map(|database| database.name.value.as_str())
            .collect(),
        ReferenceKind::KeyValueStore => names_of(&platform.key_value_stores, |store| &store.name),
        ReferenceKind::Bucket => names_of(&platform.buckets, |bucket| &bucket.name),
        ReferenceKind::Volume => names_of(&platform.volumes, |volume| &volume.name),
        ReferenceKind::Workload => platform
            .workloads
            .iter()
            .map(|running| running.declaration.declared.name.value.as_str())
            .collect(),
    };
    invalid(
        file,
        at(name),
        field,
        (
            "a reference to what nobody wrote",
            "the name of what the project writes",
        ),
        format!(
            "{:?}; the {what}s written are {}",
            name.value,
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            }
        ),
        &format!(
            "a reference creates nothing (§4.1): name a {what} the project writes as an entry \
             of its own, or write it there"
        ),
    )
}

/// The names of `declarations`.
fn names_of<'p, T>(
    declarations: &'p [Declaration<'_, T>],
    name: impl Fn(&T) -> &Spanned<String>,
) -> Vec<&'p str> {
    declarations
        .iter()
        .map(|declaration| name(declaration.declared).value.as_str())
        .collect()
}

/// The longest name of a workload with a database: its Services'
/// `<name>-database-rw` is one DNS label, and its roles' `<name>_migrator`
/// one PostgreSQL identifier, each 63 characters at most -- a longer name
/// PostgreSQL would cut, and two roles would meet.
pub const NAME_WITH_A_DATABASE: usize = 63 - "-database-rw".len();

/// A workload with a database is named short enough for the names derived
/// of it ([`NAME_WITH_A_DATABASE`]).
fn derived_names_fit(file: &str, workload: &Workload) -> Result<(), Error> {
    let name = &workload.name;
    if workload.database.is_none() || name.value.len() <= NAME_WITH_A_DATABASE {
        return Ok(());
    }
    let expected =
        format!("a name of {NAME_WITH_A_DATABASE} characters at most, beside `database`");
    Err(invalid(
        file,
        at(name),
        "workloads.name",
        ("a name too long for the names derived of it", &expected),
        format!("{:?}, {} characters", name.value, name.value.len()),
        &format!(
            "shorten it: its database's Service `{}-database-rw` is one DNS label and its \
             roles `<name>_owner`, `_migrator` and `_runtime` PostgreSQL identifiers, 63 \
             characters at most each",
            name.value
        ),
    ))
}

/// `migrations` exactly where `database` is: a fact the workload states,
/// refused absent (DAS-1401) and refused where nothing reads it.
fn migrations_where_a_database_is(file: &str, workload: &Workload) -> Result<(), Error> {
    match (&workload.database, &workload.migrations) {
        (Some(database), None) => Err(invalid(
            file,
            at(database),
            "workloads.migrations",
            (
                "a database and no word of how its schema is written",
                "`migrations` beside `database`",
            ),
            format!("{:?}, and no `migrations`", workload.name.value),
            "write `migrations: { command: [<program>, ...] }`, run as the migrator before \
             each new version rolls out, or `migrations: { at_start: true }` where the \
             application migrates itself when it starts (DAS-1401): which it does, only the \
             image's maker knows",
        )),
        (None, Some(migrations)) => Err(invalid(
            file,
            at(migrations),
            "workloads.migrations",
            (
                "migrations of no database",
                "`migrations` only beside `database`",
            ),
            format!("{:?}, and no `database`", workload.name.value),
            "take it out, or name the workload's database: a field that does nothing where it \
             is written is refused (rules.md)",
        )),
        _ => Ok(()),
    }
}

/// A use names another workload of the same trust, and writes `restore`
/// only where both keep data that is backed up.
fn used_resolves(
    platform: &Platform<'_>,
    running: &Running<'_>,
    used: &WorkloadUse,
) -> Result<(), Error> {
    let workload = running.declaration.declared;
    let file = running.declaration.file;
    if used.workload.value == workload.name.value {
        return Err(invalid(
            file,
            at(&used.workload),
            "workloads.uses.workload",
            ("a workload that uses itself", "another workload"),
            format!("{:?}", used.workload.value),
            "take it out: a workload reaches itself without a line",
        ));
    }
    let trust =
        entry_trust(platform, ReferenceKind::Workload, &used.workload.value).ok_or_else(|| {
            unresolved(
                platform,
                file,
                &used.workload,
                "workloads.uses.workload",
                ReferenceKind::Workload,
            )
        })?;
    if trust != running.declaration.trust {
        return Err(invalid(
            file,
            at(&used.workload),
            "workloads.uses.workload",
            (
                "a use across trust classes",
                "a workload of the same trust class",
            ),
            format!("{:?}, the {}'s", used.workload.value, trust.word()),
            "a project's workload reaches the plane through the platform services' references, \
             never as another workload",
        ));
    }
    if let Some(restore) = &used.restore
        && let Some(other) = platform.workload(&used.workload.value)
        && !platform.restore_applies(workload, other.declaration.declared)
    {
        return Err(invalid(
            file,
            at(restore),
            "workloads.uses.restore",
            (
                "a choice written where it does not apply",
                "`restore` only where both workloads keep data that is backed up",
            ),
            restore.value.word().to_owned(),
            "take it out: one of the two keeps no data that is backed up, so there is nothing \
             to restore together or apart (per-service restore §4.2)",
        ));
    }
    Ok(())
}

/// A cluster's databases are one workload's, or one consistency group's --
/// workloads joined by uses restored together (DDS-006, Q-362 as amended).
fn consistency_groups(platform: &Platform<'_>) -> Result<(), Error> {
    let together = super::restored_together(platform);
    for cluster in &platform.database_clusters {
        let users: Vec<(&Running<'_>, &Spanned<String>)> = platform
            .workloads
            .iter()
            .filter_map(|running| {
                let named = running.declaration.declared.database.as_ref()?;
                cluster
                    .declared
                    .databases
                    .value
                    .iter()
                    .any(|database| database.name.value == named.value)
                    .then_some((running, named))
            })
            .collect();
        let Some((first, first_named)) = users.first() else {
            continue;
        };
        let group = joined(&together, first.declaration.declared.name.value.as_str());
        if let Some((apart, named)) = users
            .iter()
            .find(|(running, _)| !group.contains(running.declaration.declared.name.value.as_str()))
        {
            return Err(contradiction(
                apart.declaration.file,
                format!(
                    "the cluster {:?} holds the databases of {:?} and {:?}, which are not \
                     restored together",
                    cluster.declared.name.value,
                    first.declaration.declared.name.value,
                    apart.declaration.declared.name.value
                ),
                (
                    at(named),
                    "workloads.database",
                    "the second workload's database",
                ),
                vec![anchor(
                    at(first_named),
                    "workloads.database",
                    "the first workload's database",
                )],
                "give each workload a cluster of its own, or join the two by `uses` with \
                 `restore: together`: a cluster restores as one, so it holds one service's \
                 databases or one consistency group's (DDS-006)",
            ));
        }
    }
    Ok(())
}

/// The workloads `start` is joined to by `together`, itself among them.
fn joined<'n>(together: &[(&'n str, &'n str)], start: &'n str) -> BTreeSet<&'n str> {
    let mut group = BTreeSet::from([start]);
    loop {
        let grown: Vec<&str> = together
            .iter()
            .filter_map(
                |(one, other)| match (group.contains(one), group.contains(other)) {
                    (true, false) => Some(*other),
                    (false, true) => Some(*one),
                    _ => None,
                },
            )
            .collect();
        if grown.is_empty() {
            return group;
        }
        group.extend(grown);
    }
}
