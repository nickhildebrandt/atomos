// SPDX-License-Identifier: Apache-2.0

//! The workload core (roadmap M5.87, part 1; research
//! `platform-services.md` §3, §4): workloads, the stateful entries they keep
//! their data in, and the references between them -- one model for the
//! project's and for atomos's own, checked one way.
//!
//! **State written, wiring derived** (the owner, 2026-12-18 night): every
//! database cluster, key-value store, bucket and volume is an entry of its
//! own, created by its own lines and by nothing else; a workload refers to
//! each by its bare name, and a reference creates nothing. What follows
//! from the lines with no alternative -- where an entry stands where that
//! is no choice, a workload's copies where it mounts a volume, the objects
//! and paths each reference needs -- is derived here and printed with the
//! line it follows from (decision 0100).
//!
//! **One path** (§3.3): a [`Workload`] and each entry are one type whoever
//! declares them. The project file is read into them; a module of atomos
//! constructs them in code. Both reach the model through
//! [`Platform::of`], the one constructor, which takes each declarer's
//! [`Trust`] as a parameter -- never a field anyone writes -- and refuses
//! what the rules refuse alike for both.
//!
//! What is here:
//!
//! - [`names`]: one name, one thing -- the namespaces, the reserved names;
//! - [`placement`]: where data lives, written where it is a choice;
//! - [`derivation`], [`reference`](mod@reference), [`entry`] and [`registry`]: the six
//!   derivations every reference states, the four every entry states, and
//!   the registry whose contract refuses a kind that leaves one unsaid;
//! - [`findings`]: what a workload's lines raise, `local-state` among them;
//! - [`objectives`]: the continuity objectives a workload states, and what
//!   each workload and entry needs by the maximum principle (roadmap M5.23);
//! - [`choices`]: the choices of the entries and the workloads, each where
//!   it applies (D7);
//! - [`shown`]: what `atomos validate` prints of them;
//! - [`objects`]: what k3s is given of each workload, derived from its
//!   value alone (roadmap M5.87, part 2);
//! - [`projection`]: what a workload is given of its secrets, the files
//!   under `/run/secrets` and the variables that name them (roadmap M5.37);
//! - [`disruption`]: what a set of copies is, and how it is spread, how
//!   many of it a drain takes at once and how long its copies wait for a
//!   lost machine -- one derivation for containers, virtual machines and
//!   atomos's own services (roadmap M5.12);
//! - [`kept`]: the entries a version keeps, whose removal is an act the
//!   velocity brake counts where the machine executes it;
//! - [`admission`]: what a workload's namespace admits -- no object
//!   written by hand (roadmap M5.88).
//!
//! **The plane's own state is a consequence of the plane** (§3.3, §12.3
//! item 2): a module of atomos constructs its workloads and their entries
//! in code ([`Declared::by_the_plane`]), never sized or placed by the
//! project. They stand on the plane's machine, the project's `plane`, at
//! whose line `validate` prints them; and a name the plane takes, the
//! project's file cannot.

pub mod admission;
pub mod choices;
pub mod derivation;
pub mod disruption;
pub mod entry;
pub mod findings;
pub mod kept;
pub mod names;
pub mod objectives;
pub mod objects;
pub mod placement;
pub mod projection;
pub mod reference;
pub mod registry;
pub mod shown;

use std::collections::BTreeSet;

use atomos_yaml::Spanned;

use crate::error::{Anchor, Error, Location};
use crate::project::{Attachment, Entry, ImageFile, Instances, Project};
use crate::schema::buckets::Bucket;
use crate::schema::database_clusters::{Database, DatabaseCluster};
use crate::schema::key_value_stores::KeyValueStore;
use crate::schema::volumes::Volume;
use crate::schema::workloads::{Restore, Workload};
use crate::schema::{Config, at};
use placement::Placement;

/// Who a workload or an entry is of, which decides what it may share and
/// how it is named to the rest (§3.3): a consequence of who declares it,
/// never written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trust {
    /// Constructed by a module atomos ships, part of the Management Plane.
    Plane,
    /// Declared by the project: its file's `workloads` and entries.
    Project,
}

impl Trust {
    /// As a message names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Plane => "plane",
            Self::Project => "project",
        }
    }

    /// The path below the trust domain a workload's SPIFFE ID takes
    /// (§12.2): `/plane/<name>` for the plane's, `/workload/<name>` for the
    /// project's.
    #[must_use]
    pub fn identity_path(self) -> &'static str {
        match self {
            Self::Plane => "plane",
            Self::Project => "workload",
        }
    }
}

/// What one declarer writes: the project file, or a module of atomos in
/// code. A module's values carry no line (`Location::UNKNOWN`), and its
/// `file` names it.
#[derive(Debug, Clone, Copy)]
pub struct Declared<'a> {
    /// Whose it is.
    pub trust: Trust,
    /// Where it is written, for every refusal of it: the project file's
    /// path, or the module's name.
    pub file: &'a str,
    /// Its workloads.
    pub workloads: &'a [Workload],
    /// Its database clusters.
    pub database_clusters: &'a [DatabaseCluster],
    /// Its key-value stores.
    pub key_value_stores: &'a [KeyValueStore],
    /// Its buckets.
    pub buckets: &'a [Bucket],
    /// Its volumes.
    pub volumes: &'a [Volume],
}

/// What a module of atomos constructs for the plane, in code: its own
/// workloads and the entries they keep their data in, sized by the module
/// (§3.3).
#[derive(Debug, Default)]
pub struct Constructed {
    /// The module's workloads.
    pub workloads: Vec<Workload>,
    /// Its database clusters.
    pub database_clusters: Vec<DatabaseCluster>,
    /// Its key-value stores.
    pub key_value_stores: Vec<KeyValueStore>,
    /// Its buckets.
    pub buckets: Vec<Bucket>,
    /// Its volumes.
    pub volumes: Vec<Volume>,
}

impl<'a> Declared<'a> {
    /// What the module `module` constructs for the plane: of the trust
    /// class `plane`, whose every refusal names the module.
    #[must_use]
    pub fn by_the_plane(constructed: &'a Constructed, module: &'a str) -> Self {
        Self {
            trust: Trust::Plane,
            file: module,
            workloads: &constructed.workloads,
            database_clusters: &constructed.database_clusters,
            key_value_stores: &constructed.key_value_stores,
            buckets: &constructed.buckets,
            volumes: &constructed.volumes,
        }
    }

    /// What the project file at `file` declares.
    #[must_use]
    pub fn by_the_project(project: &'a Project, file: &'a str) -> Self {
        Self {
            trust: Trust::Project,
            file,
            workloads: &project.workloads,
            database_clusters: &project.database_clusters,
            key_value_stores: &project.key_value_stores,
            buckets: &project.buckets,
            volumes: &project.volumes,
        }
    }

    /// Whether it declares nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.workloads.is_empty()
            && self.database_clusters.is_empty()
            && self.key_value_stores.is_empty()
            && self.buckets.is_empty()
            && self.volumes.is_empty()
    }
}

/// One machine of the project, or one site, by name, with the line that
/// names it in the project file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine<'a> {
    /// Its name.
    pub name: &'a str,
    /// The line that names it: a machine's entry's `name`, the project's
    /// `plane`, a site's `cluster` block.
    pub at: Location,
}

/// The site whose cluster runs the workloads, and how many members its
/// cluster has: where a workload the scheduler spreads may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster<'a> {
    /// The site, at its `cluster` block.
    pub site: Machine<'a>,
    /// How many machines its `cluster` block names: its members.
    pub members: usize,
}

/// What the project offers the workloads and their entries.
#[derive(Debug, Clone, Default)]
pub struct Context<'a> {
    /// The project's domain, which a workload's identity and name are under.
    pub domain: Option<&'a str>,
    /// Every machine's name: a workload takes none of them.
    pub machines: Vec<&'a str>,
    /// The machines that may hold a workload's data, each a single machine
    /// of the project that provides no network ([`Context::of`]).
    pub holders: Vec<Machine<'a>>,
    /// The machines whose files say they provide a network, of those read:
    /// a router, which never depends on the cluster (the owner's F11).
    pub providers: Vec<&'a str>,
    /// Every network's name, and the subdomain each network's resolver
    /// holds: a workload takes none of them.
    pub networks: Vec<&'a str>,
    /// The subdomains the project's networks hold apart from their names.
    pub subdomains: Vec<&'a str>,
    /// The machine the plane runs on, whole -- the project's `plane`, at
    /// its line -- where the project writes one: what the plane's own
    /// workloads and entries stand on.
    pub plane: Option<Machine<'a>>,
    /// The site whose cluster runs the workloads, at its `cluster` block,
    /// with its members: the project's first that has one (a second is
    /// refused where workloads are declared, `project::cluster`), none
    /// where no site has one.
    pub cluster: Option<Cluster<'a>>,
}

impl<'a> Context<'a> {
    /// What `project` offers, its machines' `files` read -- each machine's
    /// entry, its file's path and the file -- or none, where only the
    /// project is read.
    ///
    /// The machines that may hold a workload's data are its single
    /// machines that provide no network. A class's machines have no
    /// identity to place data on (rules.md, "Single machine or class"); a
    /// router pair holds no workload's data, but for the plane's own on the
    /// one member `plane` names (`of_the_plane`); and a router never depends
    /// on the cluster (F11, a hard rule), so a machine whose file provides a
    /// network holds nothing -- known where its file is read, as `atomos
    /// validate` and a build read every machine's. Until the cluster's own
    /// declaration lands (roadmap M5.1), every other single machine is one;
    /// then the cluster's machines are.
    #[must_use]
    pub fn of(project: &'a Project, files: &[(&Entry, &str, &ImageFile)]) -> Self {
        Self::providing(project, |entry| {
            files.iter().any(|(read, _, machine)| {
                read.name.value == entry.name.value
                    && machine.networks.iter().any(Attachment::provides)
            })
        })
    }

    /// What `project` offers, as [`Context::of`] says it, its machines
    /// assembled: a machine that provides a network is one of `machines`
    /// that does ([`Config::provides_a_network`]).
    #[must_use]
    pub fn of_assembled(project: &'a Project, machines: &[&Config]) -> Self {
        Self::providing(project, |entry| {
            machines.iter().any(|machine| {
                machine.name.value == entry.name.value && machine.provides_a_network()
            })
        })
    }

    /// What `project` offers, `runs_a_network` saying of each entry whether
    /// its machine provides a network.
    fn providing(project: &'a Project, runs_a_network: impl Fn(&Entry) -> bool) -> Self {
        let providers: Vec<&'a str> = project
            .machines
            .iter()
            .filter(|entry| runs_a_network(entry))
            .map(|entry| entry.name.value.as_reference())
            .collect();
        Self {
            domain: project.domain.as_ref().map(|domain| domain.value.as_str()),
            machines: project
                .machines
                .iter()
                .map(|entry| entry.name.value.as_reference())
                .collect(),
            holders: project
                .machines
                .iter()
                .filter(|entry| {
                    entry.instances.value == Instances::One
                        && entry.pair.is_none()
                        && !providers.contains(&entry.name.value.as_reference())
                })
                .map(|entry| Machine {
                    name: entry.name.value.as_reference(),
                    at: at(&entry.name),
                })
                .collect(),
            providers,
            networks: project
                .networks
                .iter()
                .map(|network| network.name.value.as_str())
                .collect(),
            subdomains: project
                .networks
                .iter()
                .filter_map(|network| network.subdomain.as_ref())
                .map(|subdomain| subdomain.value.as_str())
                .collect(),
            plane: project.plane.as_ref().map(|plane| Machine {
                name: plane.value.as_str(),
                at: at(plane),
            }),
            cluster: project.sites.iter().find_map(|site| {
                site.cluster.as_ref().map(|block| Cluster {
                    site: Machine {
                        name: site.name.value.as_str(),
                        at: at(block),
                    },
                    members: block.value.machines.len(),
                })
            }),
        }
    }

    /// What the plane's own workloads and entries are placed by: the
    /// plane's machine alone, at the project's `plane` line, so that where
    /// each stands is a consequence of the plane (§3.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] where the project writes no plane: a module that
    /// constructs the plane's state for a project with none.
    fn of_the_plane(&self, module: &str) -> Result<Self, Error> {
        let Some(plane) = &self.plane else {
            return Err(invalid(
                module,
                Location { line: 0, column: 0 },
                "plane",
                (
                    "the plane's state, in a project with no plane",
                    "the project's `plane`, the machine the plane runs on",
                ),
                format!("what {module} constructs"),
                "write the project's `plane`: the plane's workloads and their entries stand on \
                 its machine, whole (Q-511)",
            ));
        };
        Ok(Self {
            holders: vec![plane.clone()],
            ..self.clone()
        })
    }

    /// Whether where data lives is a choice: several machines may hold it
    /// (§4.3, "the rule for placement").
    #[must_use]
    pub fn placement_is_a_choice(&self) -> bool {
        self.holders.len() > 1
    }
}

/// A workload or an entry, with whose it is and where it is written.
#[derive(Debug)]
pub struct Declaration<'a, T> {
    /// What is declared.
    pub declared: &'a T,
    /// Whose it is.
    pub trust: Trust,
    /// Where it is written.
    pub file: &'a str,
    /// Where it stands.
    pub placement: Placement,
}

/// How many copies of a workload run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Copies {
    /// Between its `minimum_replicas` and its `maximum_replicas`, as its
    /// load asks (decision 0431): that many always where the two are equal.
    Bounded {
        /// The fewest, and the line that writes it.
        least: (u32, Location),
        /// The most, and the line that writes it.
        most: (u32, Location),
    },
    /// One, as it mounts the volume named at that line: a consequence.
    One {
        /// The volume.
        volume: String,
        /// Where the workload mounts it.
        at: Location,
    },
    /// Either bound not written where it is a choice: refused by
    /// [`choices`].
    Unwritten,
}

impl Copies {
    /// The fewest that run, where known.
    #[must_use]
    pub fn least(&self) -> Option<u32> {
        match self {
            Self::Bounded { least, .. } => Some(least.0),
            Self::One { .. } => Some(1),
            Self::Unwritten => None,
        }
    }

    /// The most that run, where known.
    #[must_use]
    pub fn most(&self) -> Option<u32> {
        match self {
            Self::Bounded { most, .. } => Some(most.0),
            Self::One { .. } => Some(1),
            Self::Unwritten => None,
        }
    }
}

/// A workload, checked: its declaration, where it runs and how many copies.
#[derive(Debug)]
pub struct Running<'a> {
    /// The workload, whose it is, and where it runs: with its local
    /// entries where it has any, else spread by the scheduler.
    pub declaration: Declaration<'a, Workload>,
    /// How many copies run.
    pub copies: Copies,
    /// Whether its copies may run on one machine alone, or on several
    /// ([`disruption::Eligible`]).
    pub eligible: disruption::Eligible,
}

/// Everything declared, checked: the one model every derivation and every
/// print reads.
#[derive(Debug, Default)]
pub struct Platform<'a> {
    /// The workloads.
    pub workloads: Vec<Running<'a>>,
    /// The database clusters.
    pub database_clusters: Vec<Declaration<'a, DatabaseCluster>>,
    /// The key-value stores.
    pub key_value_stores: Vec<Declaration<'a, KeyValueStore>>,
    /// The buckets.
    pub buckets: Vec<Declaration<'a, Bucket>>,
    /// The volumes.
    pub volumes: Vec<Declaration<'a, Volume>>,
    /// The site whose cluster runs the workloads, with its members
    /// ([`Context::cluster`]).
    pub cluster: Option<Cluster<'a>>,
}

impl<'a> Platform<'a> {
    /// Check what `declared` say against each other and against `context`,
    /// and place it: the one way to the model, for the project's lines and
    /// for what a module constructs alike.
    ///
    /// # Errors
    ///
    /// The first [`Error`] found: a name taken twice or reserved, a
    /// reference that does not resolve or crosses what it may not, a
    /// placement written where it is a consequence or not shared by a
    /// workload's local entries, a choice written where it does not apply,
    /// the standard written, a continuity objective weaker than what
    /// depends on it needs, an ordinal set with more members than the
    /// machines it may run on ([`disruption::fits`]).
    pub fn of(context: &Context<'a>, declared: &[Declared<'a>]) -> Result<Self, Error> {
        for one in declared {
            crate::schema::workloads::validate(one.file, one.workloads)?;
            crate::schema::database_clusters::validate(one.file, one.database_clusters)?;
            crate::schema::key_value_stores::validate(one.file, one.key_value_stores)?;
            crate::schema::buckets::validate(one.file, one.buckets)?;
            crate::schema::volumes::validate(one.file, one.volumes)?;
        }
        names::apart(context, declared)?;
        let mut platform = Self {
            cluster: context.cluster.clone(),
            ..Self::default()
        };
        let of_the_plane = match declared.iter().find(|one| one.trust == Trust::Plane) {
            Some(module) => Some(context.of_the_plane(module.file)?),
            None => None,
        };
        for one in declared {
            let context = match (&of_the_plane, one.trust) {
                (Some(plane), Trust::Plane) => plane,
                _ => context,
            };
            for cluster in one.database_clusters {
                platform.database_clusters.push(Declaration {
                    placement: placement::of_cluster(context, one.file, cluster)?.of(one.trust),
                    declared: cluster,
                    trust: one.trust,
                    file: one.file,
                });
            }
            for store in one.key_value_stores {
                platform.key_value_stores.push(Declaration {
                    placement: placement::of_store(context, one.file, store)?.of(one.trust),
                    declared: store,
                    trust: one.trust,
                    file: one.file,
                });
            }
            for bucket in one.buckets {
                standard_not_written(one.file, "buckets.backed_up", bucket.backed_up.as_ref())?;
                platform.buckets.push(Declaration {
                    placement: Placement::ObjectStorage,
                    declared: bucket,
                    trust: one.trust,
                    file: one.file,
                });
            }
            for volume in one.volumes {
                standard_not_written(one.file, "volumes.backed_up", volume.backed_up.as_ref())?;
                platform.volumes.push(Declaration {
                    placement: placement::of_volume(context, one.file, volume)?.of(one.trust),
                    declared: volume,
                    trust: one.trust,
                    file: one.file,
                });
            }
        }
        for cluster in &platform.database_clusters {
            connection_limits(cluster)?;
            for database in &cluster.declared.databases.value {
                crate::schema::once(
                    cluster.file,
                    &database.reachable_from,
                    "database_clusters.databases.reachable_from",
                    "network",
                )?;
                for network in &database.reachable_from {
                    network_declared(context, cluster.file, network)?;
                }
                a_password_is_reached(cluster.file, database)?;
            }
        }
        if let Some(first) = declared.iter().find_map(|one| one.workloads.first()) {
            the_domain_is_written(context, declared, first)?;
        }
        for one in declared {
            let plane = match (&of_the_plane, one.trust) {
                (Some(plane), Trust::Plane) => plane.holders.first(),
                _ => None,
            };
            for workload in one.workloads {
                let running = platform.running(one, workload, plane)?;
                platform.workloads.push(running);
            }
        }
        reference::resolved(&platform)?;
        objectives::held(&platform)?;
        Ok(platform)
    }

    /// The workload `workload` of `one`, checked against the entries: its
    /// copies and where it runs.
    fn running(
        &self,
        one: &Declared<'a>,
        workload: &'a Workload,
        plane: Option<&Machine<'_>>,
    ) -> Result<Running<'a>, Error> {
        namespaced(one.file, workload)?;
        let written = workload
            .minimum_replicas
            .as_ref()
            .map(|least| (least, "workloads.minimum_replicas"))
            .or_else(|| {
                workload
                    .maximum_replicas
                    .as_ref()
                    .map(|most| (most, "workloads.maximum_replicas"))
            });
        let copies = match (
            workload.mounts.first(),
            written,
            &workload.minimum_replicas,
            &workload.maximum_replicas,
        ) {
            (Some(mount), Some((replicas, field)), _, _) => {
                return Err(contradiction(
                    one.file,
                    format!(
                        "{:?} writes its copies, and mounts the volume {:?}, which one machine \
                         holds at a time",
                        workload.name.value, mount.volume.value
                    ),
                    (
                        at(replicas),
                        field,
                        "how many copies run: a consequence here",
                    ),
                    vec![anchor(
                        at(&mount.volume),
                        "workloads.mounts.volume",
                        "a volume on one machine's pool, mounted by one copy alone",
                    )],
                    "take `minimum_replicas` and `maximum_replicas` out: a workload that keeps \
                     its state on a volume runs once, where the volume is, and copies sharing \
                     one volume cannot be (the owner, 2026-12-20; decision 0378) -- so it gets \
                     no more copies under load either (decision 0431); keep its state in a \
                     database, a key-value store or a bucket, and it may",
                ));
            }
            (Some(mount), None, _, _) => Copies::One {
                volume: mount.volume.value.clone(),
                at: at(&mount.volume),
            },
            (None, _, Some(least), Some(most)) => Copies::Bounded {
                least: (least.value, at(least)),
                most: (most.value, at(most)),
            },
            (None, _, _, _) => Copies::Unwritten,
        };
        let placement = match (placement::of_workload(self, one.file, workload)?, plane) {
            (Placement::Spread, Some(plane)) => Placement::Plane {
                machines: BTreeSet::from([plane.name.to_owned()]),
                at: plane.at,
            },
            (placement, _) => placement.of(one.trust),
        };
        let machines = placement.machines().map_or(
            self.cluster.as_ref().map_or(0, |cluster| cluster.members),
            BTreeSet::len,
        );
        let running = Running {
            eligible: disruption::Eligible::of(machines),
            declaration: Declaration {
                declared: workload,
                trust: one.trust,
                file: one.file,
                placement,
            },
            copies,
        };
        if let Some(set) = disruption::derived(&running) {
            disruption::fits(&set, machines, one.file)?;
        }
        Ok(running)
    }

    /// The cluster that holds the database `name`, and the database.
    #[must_use]
    pub fn database(
        &self,
        name: &str,
    ) -> Option<(&Declaration<'a, DatabaseCluster>, &'a Database)> {
        self.database_clusters.iter().find_map(|cluster| {
            cluster
                .declared
                .databases
                .value
                .iter()
                .find(|database| database.name.value == name)
                .map(|database| (cluster, database))
        })
    }

    /// The key-value store `name`.
    #[must_use]
    pub fn key_value_store(&self, name: &str) -> Option<&Declaration<'a, KeyValueStore>> {
        self.key_value_stores
            .iter()
            .find(|store| store.declared.name.value == name)
    }

    /// The bucket `name`.
    #[must_use]
    pub fn bucket(&self, name: &str) -> Option<&Declaration<'a, Bucket>> {
        self.buckets
            .iter()
            .find(|bucket| bucket.declared.name.value == name)
    }

    /// The volume `name`.
    #[must_use]
    pub fn volume(&self, name: &str) -> Option<&Declaration<'a, Volume>> {
        self.volumes
            .iter()
            .find(|volume| volume.declared.name.value == name)
    }

    /// The workload `name`.
    #[must_use]
    pub fn workload(&self, name: &str) -> Option<&Running<'a>> {
        self.workloads
            .iter()
            .find(|running| running.declaration.declared.name.value == name)
    }

    /// Whether `workload` keeps data that is backed up: a database, a store
    /// that does not evict, a bucket or a volume, none of them written out
    /// of the backup.
    #[must_use]
    pub fn keeps_backed_up_data(&self, workload: &Workload) -> bool {
        let kept =
            |backed_up: Option<&Spanned<bool>>| backed_up.is_none_or(|written| written.value);
        workload.database.is_some()
            || workload.key_value_stores.iter().any(|name| {
                self.key_value_store(&name.value).is_some_and(|store| {
                    !store.declared.evicting.value && kept(store.declared.backed_up.as_ref())
                })
            })
            || workload.buckets.iter().any(|name| {
                self.bucket(&name.value)
                    .is_some_and(|bucket| kept(bucket.declared.backed_up.as_ref()))
            })
            || workload.volumes().any(|name| {
                self.volume(&name.value)
                    .is_some_and(|volume| kept(volume.declared.backed_up.as_ref()))
            })
    }

    /// Whether `restore` is a choice of the use of `other` by `user`: both
    /// keep data that is backed up (per-service restore §4.2).
    #[must_use]
    pub fn restore_applies(&self, user: &Workload, other: &Workload) -> bool {
        self.keeps_backed_up_data(user) && self.keeps_backed_up_data(other)
    }
}

/// The uses that join two workloads into one consistency group, by the two
/// workloads' names: each written `together`, and each not written where
/// `restore` is a choice -- both keep data that is backed up -- which
/// [`choices`] refuses recommending `together`, so that the one refusal a
/// person meets first is the line to write rather than a contradiction it
/// would answer. A use where `restore` is no choice joins nothing: a
/// workload that keeps nothing restores nothing with anyone.
#[must_use]
pub fn restored_together<'p>(platform: &'p Platform<'_>) -> Vec<(&'p str, &'p str)> {
    platform
        .workloads
        .iter()
        .flat_map(|running| {
            let user = running.declaration.declared;
            user.uses
                .iter()
                .filter(move |used| match &used.restore {
                    Some(restore) => restore.value == Restore::Together,
                    None => platform
                        .workload(&used.workload.value)
                        .is_some_and(|other| {
                            platform.restore_applies(user, other.declaration.declared)
                        }),
                })
                .map(move |used| (user.name.value.as_str(), used.workload.value.as_str()))
        })
        .collect()
}

/// A workload is named short enough for its namespace,
/// `workload-<name>`, one DNS label ([`objects::NAMESPACED_NAME`]).
fn namespaced(file: &str, workload: &Workload) -> Result<(), Error> {
    let name = &workload.name;
    if name.value.len() <= objects::NAMESPACED_NAME {
        return Ok(());
    }
    Err(invalid(
        file,
        at(name),
        "workloads.name",
        (
            "a name too long for its namespace",
            &format!("a name of {} characters at most", objects::NAMESPACED_NAME),
        ),
        format!("{:?}, {} characters", name.value, name.value.len()),
        &format!(
            "shorten it: the workload runs in a namespace of its own, `workload-{}`, one DNS \
             label of 63 characters at most",
            name.value
        ),
    ))
}

/// A database's connection limit: a choice where its cluster holds several
/// databases, and a consequence -- the cluster's connections less those
/// atomos reserves -- where it holds one (DAS-106), so refused written there.
fn connection_limits(cluster: &Declaration<'_, DatabaseCluster>) -> Result<(), Error> {
    let databases = &cluster.declared.databases.value;
    match databases.as_slice() {
        [alone] => match &alone.connection_limit {
            Some(limit) => Err(invalid(
                cluster.file,
                at(limit),
                "database_clusters.databases.connection_limit",
                (
                    "a consequence written: the limit of a cluster's one database",
                    "no such line: it follows",
                ),
                limit.value.to_string(),
                &format!(
                    "take it out: {:?} is the cluster's one database, and its share is the \
                     cluster's connections less those atomos reserves (DAS-106), which \
                     `validate` prints",
                    alone.name.value
                ),
            )),
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

/// A password is for an outside system, which reaches the database only
/// from the networks its `reachable_from` names: written without them, it
/// does nothing, and is refused (rules.md: nothing written where nothing is
/// meant).
fn a_password_is_reached(file: &str, database: &Database) -> Result<(), Error> {
    match &database.password_authentication {
        Some(method) if database.reachable_from.is_empty() => Err(invalid(
            file,
            at(method),
            "database_clusters.databases.password_authentication",
            (
                "a password no outside system can present",
                "`reachable_from` beside it, the networks the outside system is on",
            ),
            method.value.word().to_owned(),
            &format!(
                "name the networks the outside system reaches {:?} from, or take the line out: \
                 a workload of the project reaches its database by certificate",
                database.name.value
            ),
        )),
        _ => Ok(()),
    }
}

/// A network a database is reached from: one of the project's.
fn network_declared(
    context: &Context<'_>,
    file: &str,
    network: &Spanned<String>,
) -> Result<(), Error> {
    if context.networks.contains(&network.value.as_str()) {
        return Ok(());
    }
    Err(invalid(
        file,
        at(network),
        "database_clusters.databases.reachable_from",
        ("a network the project does not have", "one of its networks"),
        format!(
            "{:?}; its networks are {}",
            network.value,
            context.networks.join(", ")
        ),
        "name a network of the project's `networks`: a reference names a thing the project \
         declares",
    ))
}

/// A workload's identity is a SPIFFE ID in the project's trust domain, its
/// domain (Q-365), and its name `<name>.<domain>`: a project that declares
/// one writes its domain.
fn the_domain_is_written(
    context: &Context<'_>,
    declared: &[Declared<'_>],
    first: &Workload,
) -> Result<(), Error> {
    if context.domain.is_some() {
        return Ok(());
    }
    let file = declared
        .iter()
        .find(|one| !one.workloads.is_empty())
        .map_or("", |one| one.file);
    Err(invalid(
        file,
        at(&first.name),
        "workloads",
        (
            "a workload in a project with no domain",
            "a `domain:` beside the workloads",
        ),
        format!("{:?}, and no domain", first.name.value),
        "write the project's domain: a workload's identity is a SPIFFE ID in the project's \
         trust domain (Q-365), and its name is <name>.<domain>",
    ))
}

/// The standard written: a yes that says only what leaving it out says.
fn standard_not_written(
    file: &str,
    field: &str,
    written: Option<&Spanned<bool>>,
) -> Result<(), Error> {
    match written {
        Some(backed_up) if backed_up.value => Err(invalid(
            file,
            at(backed_up),
            field,
            (
                "the standard written",
                "nothing, or `false` to depart from it",
            ),
            "true".to_owned(),
            "take it out: what keeps data is backed up as the standard, and the standard \
             written states nothing (rules.md, D6); write `false` only for content that is \
             fetched or rebuilt",
        )),
        _ => Ok(()),
    }
}

/// A refusal of one field.
pub(crate) fn invalid(
    file: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: file.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// One line a contradiction involves.
pub(crate) fn anchor(location: Location, field: &str, note: &str) -> Anchor {
    Anchor {
        file: None,
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}

/// A contradiction between lines of `file`, every line it involves named.
pub(crate) fn contradiction(
    file: &str,
    problem: String,
    (location, field, note): (Location, &str, &str),
    related: Vec<Anchor>,
    remedy: &str,
) -> Error {
    crate::error::Contradiction {
        path: file.to_owned(),
        problem,
        primary: anchor(location, field, note),
        related,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// The names of `machines`, as a set: the order of a placement means
/// nothing (§4.3).
#[must_use]
pub fn as_set(machines: &[Spanned<String>]) -> BTreeSet<String> {
    machines
        .iter()
        .map(|machine| machine.value.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Copies, Location};

    /// Verifies: M5.272. Technique: partition. Oracle: specification.
    /// Decision 0431: a workload's copies lie between its two bounds; one
    /// that mounts a volume runs once, both bounds one; where either bound
    /// is not written, neither is known.
    #[test]
    fn the_fewest_and_the_most_copies_are_each_kind_s_own() {
        let at = Location { line: 1, column: 1 };
        let bounded = Copies::Bounded {
            least: (2, at),
            most: (5, at),
        };
        let once = Copies::One {
            volume: "data".to_owned(),
            at,
        };
        assert_eq!((bounded.least(), bounded.most()), (Some(2), Some(5)));
        assert_eq!((once.least(), once.most()), (Some(1), Some(1)));
        assert_eq!(
            (Copies::Unwritten.least(), Copies::Unwritten.most()),
            (None, None)
        );
    }
}
