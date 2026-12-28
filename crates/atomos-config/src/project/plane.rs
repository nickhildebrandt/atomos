// SPDX-License-Identifier: Apache-2.0

//! The project's kind, and where its atomos Management Plane runs (Q-511,
//! Q-621, Q-622; roadmap M9.56).
//!
//! **The kind is derived, never written.** A project is *managed* as soon
//! as its files say one of these: a machine of it serves a VPN access,
//! offers a service of its own, ends a site link or holds its site's
//! backups; it is an *image project* otherwise, with no plane (Q-511,
//! Q-621). A network served is none of them (D-20261229-2348-3, on the
//! owner's words of D-20261229-2152-12): the machine that serves it routes,
//! filters, hands out its addresses and answers its names from its own
//! image, and asks no plane for any of it, so a project of such a machine
//! alone, or with the machines it serves, has none until something else
//! asks it. Every reason is a fact of the files ([`Trigger`]), none
//! a kind of machine (Q-344, Q-623, D-20261223-0828). A cluster, the
//! boundary's last reason (Q-621), is not one of them yet, though a site's
//! `cluster` writes one: the gap roadmap M9.56 names. How many
//! administrators the project has is none: who is one follows its groups,
//! from Identity where the plane runs it and from the project's file
//! without it, several either way (D-20261227-1526-31), so a team of
//! administrators needs no plane for being one.
//!
//! **A managed project has exactly one plane, written** (Q-511: "chosen
//! explicitly in the YAML"; Q-394: never placed by atomos): the project's
//! `plane`, the one field naming the machine it runs on -- a single machine,
//! or one member of a router pair by its own name (`<pair>-a`, `<pair>-b`;
//! the coordinator's ruling of 2026-12-29 on Q-622, which lets a router host
//! it): the pair's one file is read as its two members before anything is
//! derived ([`super::Member`]), so the member `plane` names is the plane's
//! machine and its partner a consumer of it, as any other machine is, and
//! no part of the plane is the partner's. Lost, that member is not
//! replaced by its partner: the partner serves the pair's networks on by
//! VRRP, its own function never depending on the plane (Q-622, F11), and
//! the plane is down until its member is back or the plane's signed move
//! takes it elsewhere (Q-511; roadmap M9.58), never by itself
//! (D-20261226-1644, D-20261227-2253). Where it is not written,
//! [`crate::choices`] refuses the files with the triggers and the machine
//! best suited ([`super::placement::best`]); where it is, the project is managed by it -- there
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
//! **Where it runs best** is the one placement model's
//! ([`super::placement::best`], which places the project's builds and tests
//! too), among the machines that may run it -- the single machines and the
//! pairs' members --, from facts the configuration has, in this order: one with
//! no desktop session, as the people working at it are no place for the
//! project's management (Q-622: "only a desktop should not carry them"); a
//! machine the internet does not reach and that serves no network to others --
//! a plane on the perimeter is where an attack arrives first (the perimeter
//! known by facts, never by kinds of machine: D-20261223-0828); one with a
//! redundant pool, which repairs what it reads; one that never sleeps. Its
//! cores, its memory and whether it stands where only its administrators reach
//! it are not facts of the files before the machine is installed (M17.3 attests
//! them), so the model reads none of them; the floor the installer holds the
//! machine to is the requirements' (`crate::requirements`), and it holds the
//! plane's machine alone: a pair's named member, never its partner. Ties go to
//! the machine the project lists first, a pair's member `a` before `b`.

use std::fmt;

use atomos_yaml::Spanned;

use super::pair::Member;
use super::placement::{self, Facts, Placement};
use super::{Entry, ImageFile, Instances, Project, refused};
use crate::error::{Error, Location};
use crate::schema::at;

/// Why a project is managed: one fact of its files (Q-511, Q-621).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// A machine serves a VPN access: `role: provider` on a network the
    /// project gives a `wireguard` block, which devices reach through
    /// `WireGuard` and whose tunnel its provider ends
    /// (`network_plan::tunnels_ended` refuses one nobody ends). A network
    /// served without one is no reason (D-20261229-2348-3).
    Access {
        /// The machine.
        machine: String,
        /// The network it serves.
        network: String,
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
}

/// As the refusal of a managed project without a plane names it.
impl fmt::Display for Trigger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access { machine, network } => write!(
                formatter,
                "{machine} serves {network}, a VPN access through WireGuard"
            ),
            Self::Service { machine, service } => {
                write!(formatter, "{machine} offers the service {service}")
            }
            Self::Link { link } => write!(formatter, "the site link {link} joins two machines"),
            Self::Backups { machine } => write!(formatter, "{machine} holds its site's backups"),
        }
    }
}

/// What a project is (Q-511).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// No [`Trigger`] holds, and no plane written: no plane, no CA, no
    /// directory, no telemetry -- its machines may serve networks.
    Image,
    /// It has one plane, or needs one: why, each reason of its files --
    /// none where the plane written is all that makes it one.
    Managed(Vec<Trigger>),
}

/// Every reason of `project` and of the machines of it `files` are -- each
/// its entry, its file's path and the file read -- to be managed, in the
/// project's order: what each machine provides, then what the project's
/// file says. A pure function of the files. A network a machine serves
/// adds none unless it is a VPN access: what serving it derives -- its
/// addresses, its names, its filter, its clock -- is the machine's own
/// image's, never a `services` entry, the one list a service of its own
/// is read from.
#[must_use]
pub fn triggers(project: &Project, files: &[(&Entry, &str, &ImageFile)]) -> Vec<Trigger> {
    let mut found: Vec<Trigger> = Vec::new();
    // A pair's two members provide what its one file says, and are one
    // machine to the project: each reason is said once.
    let mut add = |trigger: Trigger| {
        if !found.contains(&trigger) {
            found.push(trigger);
        }
    };
    for (entry, _, file) in files {
        let machine = || entry.known_as();
        for network in file
            .networks
            .iter()
            .filter(|attachment| attachment.provides())
            .map(|attachment| &attachment.network.value)
            .filter(|network| {
                project
                    .network(network)
                    .is_some_and(|declared| declared.wireguard.is_some())
            })
        {
            add(Trigger::Access {
                machine: machine(),
                network: network.clone(),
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
            .any(|pool| pool.holds(crate::schema::storage::Holds::Backups))
        {
            add(Trigger::Backups { machine: machine() });
        }
    }
    for link in &project.links {
        add(Trigger::Link {
            link: link.name.value.clone(),
        });
    }
    found
}

/// The kind of `project`, whose machines `files` are: managed where any
/// [`triggers`] holds or a plane is written, an image project otherwise.
#[must_use]
pub fn kind(project: &Project, files: &[(&Entry, &str, &ImageFile)]) -> Kind {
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
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Management {
    /// A machine of an image project: versions pushed to it or carried on
    /// a stick, no plane to report to -- and why its project has none.
    Image(Unmanaged),
    /// A machine of a managed project that consumes the plane another
    /// machine runs -- a pair's member whose partner `plane` names among
    /// them, which never runs any part of it.
    Consumer {
        /// The machine the plane runs on, a pair's member by its own name.
        plane: String,
    },
    /// The machine the project's plane runs on: a single machine, or the
    /// one member of a pair `plane` names.
    Plane {
        /// Where it stands on the perimeter while another machine of the
        /// project with no desktop session does not: the warning's
        /// ([`crate::warnings::PLANE_ON_THE_PERIMETER`]).
        perimeter: Option<Perimeter>,
        /// Where the project's images are built, as its plane says it:
        /// none where not every machine of the project is read.
        builds: Option<Builds>,
    },
}

/// Why an image project's machine has no plane, as `atomos validate`
/// explains it ([`crate::decisions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Unmanaged {
    /// Its project's files hold no [`Trigger`] and write no plane.
    Untriggered,
    /// Its file is read with no project beside it ([`Project::lone`]),
    /// which has no file to write a plane in.
    Alone,
}

/// Where a managed project's images are built (Q-472; D-20261229-1147-11:
/// "Images are built in the management; the way for images built
/// elsewhere is the coordinator's to choose, signed by an administrator").
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Builds {
    /// On the pool of a single machine that holds `builds`, which the
    /// files are asked for once the plane's scheduler is built (roadmap
    /// M9.24; [`super::placement::UNPLACED`]).
    OnAPool,
    /// No single machine of the project has a pool to build on: an
    /// administrator builds the project's signed version with the plane's
    /// own atomos version and hands it to the plane, which checks the
    /// signature and rolls it out in its own order.
    ByAnAdministrator,
}

/// A plane on the perimeter, where another machine with no desktop session
/// is not.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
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
/// order: its [`Management`]. A pair is read as its two members, so that
/// where `plane` names one, its partner is told the plane runs there.
#[must_use]
pub fn managed(project: &Project, files: &[(&Entry, &str, &ImageFile)]) -> Vec<Management> {
    let Some(plane) = &project.plane else {
        // Unwritten in a managed project, the choices refused it before.
        let why = if project.lone {
            Unmanaged::Alone
        } else {
            Unmanaged::Untriggered
        };
        return files.iter().map(|_| Management::Image(why)).collect();
    };
    let on = plane;
    let facts_of = |name: &str| {
        files
            .iter()
            .find(|(entry, ..)| entry.name.value == name)
            .map(|(entry, _, file)| {
                Facts::of(project, (entry.name.value.as_reference(), file), None)
            })
    };
    // The plane on the perimeter is told so only where the model finds a
    // machine with no desktop session off it (Q-622 before Q-345): at a
    // site whose only such machines are a pair's members, the plane on one
    // of them is where the model puts it.
    let perimeter = || {
        let why = facts_of(&on.value)?.perimeter;
        if why.is_empty() {
            return None;
        }
        let instead = placement::best(project, files, Placement::Plane, None)?;
        facts_of(&instead)
            .is_some_and(|there| there.perimeter.is_empty() && !there.desktop)
            .then(|| Perimeter {
                why,
                instead,
                at: at(on),
            })
    };
    let builds = placement::builds(project, files);
    files
        .iter()
        .map(|(entry, ..)| {
            if entry.name.value == on.value {
                Management::Plane {
                    perimeter: perimeter(),
                    builds,
                }
            } else {
                Management::Consumer {
                    plane: on.value.clone(),
                }
            }
        })
        .collect()
}

impl Project {
    /// The plane's place on its own terms, read before the pairs are
    /// expanded: a single machine of the project's, or one member of a
    /// router pair by its own name -- never a class, whose devices are any
    /// number, nor a pair by the pair's name, whose two members would be
    /// two planes.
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
            if self.machines.iter().any(|entry| {
                entry.instances.value == Instances::Pair
                    && Member::BOTH
                        .iter()
                        .any(|member| member.of(&entry.name.value) == named.value)
            }) {
                return Ok(());
            }
            return Err(refused(
                path,
                at(named),
                "plane",
                ("a machine the project does not have", "one of its machines"),
                format!("{:?}", named.value),
                "name a single machine of the project's `machines`, or a member of a router \
                 pair by its own name, the one the plane runs on",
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
                    "a single machine, `instances: one`, or one member of a router pair",
                ),
                format!("{:?}, a class", named.value),
                "the plane runs on one machine, with its own keys in its own TPM: a class's \
                 devices are any number",
            )),
            Instances::Pair => {
                let [a, b] = Member::BOTH.map(|member| member.of(&named.value));
                Err(refused(
                    path,
                    at(named),
                    "plane",
                    (
                        "a router pair as the plane's machine",
                        &format!("one member of the pair, {a} or {b}"),
                    ),
                    format!("{:?}, `instances: pair`", named.value),
                    &format!(
                        "the plane runs on one member of the pair: name it, {a} or {b}. The \
                         pair's two members are built from one file, and a project has one \
                         plane; the other member serves the pair's networks on where the \
                         plane's is lost, and the plane is down until that member is back"
                    ),
                ))
            }
        }
    }
}
