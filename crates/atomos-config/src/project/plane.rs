// SPDX-License-Identifier: Apache-2.0

//! The project's kind, and where its atomos Management Plane runs (Q-511,
//! Q-515, Q-621, Q-622; roadmap M9.56).
//!
//! **The kind is derived, never written.** A project is *managed* as soon
//! as a machine of it provides something to others -- serves a network, a
//! VPN access among them, offers a service, ends a site link, holds its
//! site's backups -- or it has two administrators or more; it is
//! an *image project* otherwise: laptops, desktops, kiosks, devices, one
//! administrator, and no plane (Q-511, Q-515, Q-621). Every reason is a
//! fact of the files ([`Trigger`]), none a kind of machine (Q-344, Q-623,
//! D-20261223-0828). A cluster, the boundary's last trigger (Q-621), has no
//! spelling in the language yet: it joins [`Trigger`] with the block that
//! writes one. A shared key is one administrator: the list holds each key
//! once, so a team that shares one identity is one entry (Q-515).
//!
//! **A managed project has exactly one plane, written** (Q-511: "chosen
//! explicitly in the YAML"; Q-394: never placed by atomos): the project's
//! `plane`, the one field naming the machine it runs on. Where it is not written,
//! [`crate::choices`] refuses the files with the triggers and the machine
//! best suited ([`best`]); where it is, the project is managed by it -- there
//! is no plane of an image project to write. A second plane cannot be
//! written: `plane` is one field, and names one machine -- a second `plane`
//! is a key written twice, and a list or a block where the machine's name
//! goes is no name, each refused at its line by the reader. Nothing is
//! written beneath it: the plane is one module, indivisible (Q-511), so no
//! component of it is switched off, placed apart or its data listed. A
//! machine's file with no project beside it (`crate::project::alone`,
//! atomos's own, the prober's among them) is never managed, whatever it
//! provides: a plane is chosen in writing, and it has no file to write one
//! in ([`Project::lone`]).
//!
//! **Where it runs best** is one placement model ([`best`]), from facts
//! the configuration has, in this order: a machine the internet does not
//! reach and that serves no network to others -- a plane on the perimeter
//! is where an attack arrives first (Q-345's precedent, read without kinds
//! of machine, D-20261223-0828); one with no desktop session, as the people
//! working at it are no place for the project's management (Q-622); one
//! with a redundant pool, which repairs what it reads; one that never
//! sleeps. Its cores, its memory and whether it stands where only its
//! administrators reach it are not facts of the files before the machine
//! is installed (M17.3 attests them), so the model reads none of them;
//! the floor the installer holds the machine to is the requirements'
//! (`crate::requirements`). Ties go to the machine the project lists
//! first.

use std::fmt;

use atomos_yaml::Spanned;

use super::{Entry, Instances, MachineFile, Project, refused};
use crate::error::{Error, Location};
use crate::schema::networks::Internet;
use crate::schema::{Sleep, at};

/// Why a project is managed: one fact of its files (Q-511, Q-515, Q-621).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// A machine serves a network to others: `role: provider` -- a VPN
    /// access among them, a network devices reach through `WireGuard`,
    /// whose tunnel its provider ends (`network_plan::tunnels_ended`
    /// refuses one nobody ends).
    Network {
        /// The machine.
        machine: String,
        /// The network it serves.
        network: String,
        /// Whether devices reach it through `WireGuard`: a VPN access.
        access: bool,
    },
    /// A machine offers a service of its own.
    Service {
        /// The machine.
        machine: String,
        /// The service, by its name.
        service: String,
    },
    /// A site link between two machines.
    Link {
        /// The link, by its name.
        link: String,
    },
    /// A pool of a machine holds its site's backups: a backup hub.
    Backups {
        /// The machine.
        machine: String,
    },
    /// Two administrators or more, each an identity of its own (Q-515).
    Administrators {
        /// How many the project admits.
        count: usize,
    },
}

/// As the refusal of a managed project without a plane names it.
impl fmt::Display for Trigger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network {
                machine,
                network,
                access: false,
            } => write!(formatter, "{machine} serves {network}"),
            Self::Network {
                machine,
                network,
                access: true,
            } => write!(
                formatter,
                "{machine} serves {network}, a VPN access through WireGuard"
            ),
            Self::Service { machine, service } => {
                write!(formatter, "{machine} offers the service {service}")
            }
            Self::Link { link } => write!(formatter, "the site link {link} joins two machines"),
            Self::Backups { machine } => write!(formatter, "{machine} holds its site's backups"),
            Self::Administrators { count } => {
                write!(formatter, "the project has {count} administrators")
            }
        }
    }
}

/// What a project is (Q-511).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// No machine provides anything to another, one administrator at most,
    /// and no plane written: no plane, no CA, no directory, no telemetry.
    Image,
    /// It has one plane, or needs one: why, each reason of its files --
    /// none where the plane written is all that makes it one.
    Managed(Vec<Trigger>),
}

/// Every reason of `project` and of the machines of it `files` are -- each
/// its entry, its file's path and the file read -- to be managed, in the
/// project's order: what each machine provides, then what the project's
/// file says. A pure function of the files.
#[must_use]
pub fn triggers(project: &Project, files: &[(&Entry, &str, &MachineFile)]) -> Vec<Trigger> {
    let mut found: Vec<Trigger> = Vec::new();
    // A pair's two members provide what its one file says, and are one
    // machine to the project: each reason is said once.
    let mut add = |trigger: Trigger| {
        if !found.contains(&trigger) {
            found.push(trigger);
        }
    };
    for (entry, _, file) in files {
        let machine = || entry.known_as().to_owned();
        for attachment in file
            .networks
            .iter()
            .filter(|attachment| attachment.provides())
        {
            let network = &attachment.network.value;
            add(Trigger::Network {
                machine: machine(),
                network: network.clone(),
                access: project
                    .network(network)
                    .is_some_and(|declared| declared.wireguard.is_some()),
            });
        }
        for service in &file.services {
            add(Trigger::Service {
                machine: machine(),
                service: service.name.value.clone(),
            });
        }
        if file
            .pools
            .iter()
            .any(crate::schema::storage::Pool::holds_backups)
        {
            add(Trigger::Backups { machine: machine() });
        }
    }
    for link in &project.links {
        add(Trigger::Link {
            link: link.name.value.clone(),
        });
    }
    let count = administrators(project);
    if count >= 2 {
        add(Trigger::Administrators { count });
    }
    found
}

/// How many administrators `project` admits: each an identity, its key its
/// own -- the list holds a key once, so a key several people share is one
/// (Q-515). A person who asked to be one and is not admitted yet is none.
#[must_use]
pub fn administrators(project: &Project) -> usize {
    project
        .administrators
        .iter()
        .filter(|entry| entry.admitted.is_some())
        .count()
}

/// The kind of `project`, whose machines `files` are: managed where any
/// [`triggers`] holds or a plane is written, an image project otherwise.
#[must_use]
pub fn kind(project: &Project, files: &[(&Entry, &str, &MachineFile)]) -> Kind {
    let found = triggers(project, files);
    if project.lone || found.is_empty() && project.plane.is_none() {
        Kind::Image
    } else {
        Kind::Managed(found)
    }
}

/// What a machine is to its project's plane, as every part of atomos after
/// the check reads it (Q-511): a value for each state there is, and none
/// for a plane in an image project, which no project can be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Management {
    /// A machine of an image project: versions pushed to it or carried on
    /// a stick, no plane to report to.
    Image,
    /// A machine of a managed project that consumes the plane another
    /// machine runs.
    Consumer {
        /// The machine the plane runs on.
        plane: String,
    },
    /// The machine the project's plane runs on.
    Plane {
        /// Where it stands on the perimeter while another machine of the
        /// project does not: the warning's
        /// ([`crate::warnings::PLANE_ON_THE_PERIMETER`]).
        perimeter: Option<Perimeter>,
    },
}

/// A plane on the perimeter, where another machine is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Perimeter {
    /// Why its machine is on the perimeter: what the internet reaches,
    /// what it serves.
    pub why: Vec<String>,
    /// The machine the placement model would put it on instead.
    pub instead: String,
    /// Where the project writes the plane's machine.
    pub at: Location,
}

/// What each machine of `files` is to the plane of `project`, in their
/// order: its [`Management`].
#[must_use]
pub fn managed(project: &Project, files: &[(&Entry, &str, &MachineFile)]) -> Vec<Management> {
    let Some(plane) = &project.plane else {
        // Unwritten in a managed project, the choices refused it before.
        return files.iter().map(|_| Management::Image).collect();
    };
    let on = plane;
    let perimeter = || {
        let (_, _, file) = files
            .iter()
            .find(|(entry, ..)| entry.name.value == on.value)?;
        let why = Facts::of(project, file).perimeter;
        if why.is_empty() {
            return None;
        }
        let instead = best(project, files)?;
        Facts::of_named(project, files, &instead)
            .is_some_and(|facts| facts.perimeter.is_empty())
            .then(|| Perimeter {
                why,
                instead,
                at: at(on),
            })
    };
    files
        .iter()
        .map(|(entry, ..)| {
            if entry.name.value == on.value {
                Management::Plane {
                    perimeter: perimeter(),
                }
            } else {
                Management::Consumer {
                    plane: on.value.clone(),
                }
            }
        })
        .collect()
}

/// What the placement model reads of one machine: each fact a reason
/// against it, said as a person reads it.
#[derive(Debug, Default)]
struct Facts {
    /// What the internet reaches of it, what it serves to others: the
    /// perimeter's.
    perimeter: Vec<String>,
    /// A desktop session it carries.
    desktop: bool,
    /// None of its pools is redundant.
    unmirrored: bool,
    /// It may sleep.
    sleeps: bool,
}

impl Facts {
    /// The facts of the machine whose file `file` is, of `project`.
    fn of(project: &Project, file: &MachineFile) -> Self {
        let mut perimeter = Vec::new();
        for attachment in &file.networks {
            let network = &attachment.network.value;
            if attachment.provides() {
                perimeter.push(format!("it serves {network}"));
            } else if attachment.pppoe.is_some()
                || project
                    .network(network)
                    .and_then(|declared| declared.internet.as_ref())
                    .is_some_and(|internet| internet.value == Internet::Exposed)
            {
                perimeter.push(format!("the internet reaches it on {network}"));
            }
        }
        Self {
            perimeter,
            desktop: file.desktop.is_some(),
            unmirrored: !file
                .pools
                .iter()
                .any(|pool| pool.mirrored.value && pool.disks.value >= 2),
            sleeps: file
                .sleep
                .as_ref()
                .is_some_and(|sleep| sleep.value == Sleep::Allowed),
        }
    }

    /// The facts of the machine `name` of `files`, where it is read.
    fn of_named(
        project: &Project,
        files: &[(&Entry, &str, &MachineFile)],
        name: &str,
    ) -> Option<Self> {
        files
            .iter()
            .find(|(entry, ..)| entry.name.value == name)
            .map(|(_, _, file)| Self::of(project, file))
    }

    /// Its place in the model's order: lower is better.
    fn rank(&self) -> (bool, bool, bool, bool) {
        (
            !self.perimeter.is_empty(),
            self.desktop,
            self.unmirrored,
            self.sleeps,
        )
    }

    /// Why it is recommended, as the refusal says it.
    fn said(&self) -> String {
        let mut said = vec![if self.perimeter.is_empty() {
            "the internet reaches nothing of it and it serves no network".to_owned()
        } else {
            format!(
                "no machine of the project stands off the perimeter, and on it {}",
                self.perimeter.join(", ")
            )
        }];
        if !self.desktop {
            said.push("nobody works at it in a desktop session".to_owned());
        }
        if !self.unmirrored {
            said.push("a pool of it is redundant".to_owned());
        }
        // A machine that writes `sleep: allowed` is the model's last resort:
        // the line goes with the plane, said at once so that the choices the
        // refusal proposes hold together.
        said.push(if self.sleeps {
            "it writes `sleep: allowed`, which goes once the plane is written there, as the \
             plane's machine never sleeps"
                .to_owned()
        } else {
            "it never sleeps".to_owned()
        });
        said.join("; ")
    }
}

/// The machine of `files` the placement model puts the plane of `project`
/// on: a single machine (`instances: one`), the best by the model's order,
/// the first the project lists among equals. None where no single machine
/// is read.
#[must_use]
pub fn best(project: &Project, files: &[(&Entry, &str, &MachineFile)]) -> Option<String> {
    candidates(project, files)
        .min_by_key(|(_, facts)| facts.rank())
        .map(|(entry, _)| entry.name.value.clone())
}

/// Why the placement model recommends the machine `name` of `files`.
pub(crate) fn recommended_because(
    project: &Project,
    files: &[(&Entry, &str, &MachineFile)],
    name: &str,
) -> String {
    Facts::of_named(project, files, name).map_or_else(String::new, |facts| facts.said())
}

/// Every single machine of `files` the field has -- never one of the test
/// world alone (decision 0277 §5) -- with its facts, in the project's order.
fn candidates<'a>(
    project: &'a Project,
    files: &'a [(&'a Entry, &'a str, &'a MachineFile)],
) -> impl Iterator<Item = (&'a Entry, Facts)> + 'a {
    files
        .iter()
        .filter(|(entry, _, file)| {
            entry.instances.value == Instances::One
                && file
                    .target
                    .as_ref()
                    .is_none_or(|target| target.value.delivered())
        })
        .map(move |(entry, _, file)| (*entry, Facts::of(project, file)))
}

impl Project {
    /// The plane's place on its own terms: a single machine of the
    /// project's -- never a class, whose devices are any number, nor a
    /// router pair, whose two members would be two planes.
    pub(super) fn check_plane(&self, path: &str) -> Result<(), Error> {
        let Some(plane) = &self.plane else {
            return Ok(());
        };
        let named: &Spanned<String> = plane;
        let Some(entry) = self
            .machines
            .iter()
            .find(|entry| entry.name.value == named.value)
        else {
            return Err(refused(
                path,
                at(named),
                "plane",
                ("a machine the project does not have", "one of its machines"),
                format!("{:?}", named.value),
                "name a single machine of the project's `machines`, the one the plane runs on",
            ));
        };
        match entry.instances.value {
            Instances::One => Ok(()),
            Instances::Many => Err(refused(
                path,
                at(named),
                "plane",
                (
                    "a class as the plane's machine",
                    "a single machine, `instances: one`",
                ),
                format!("{:?}, a class", named.value),
                "the plane runs on one machine, with its own keys in its own TPM: a class's \
                 devices are any number",
            )),
            Instances::Pair => Err(refused(
                path,
                at(named),
                "plane",
                (
                    "a router pair as the plane's machine",
                    "a single machine, `instances: one`",
                ),
                format!("{:?}, `instances: pair`", named.value),
                "a pair's two members would each run the plane, and a project has one: put it \
                 on a single machine",
            )),
        }
    }
}
