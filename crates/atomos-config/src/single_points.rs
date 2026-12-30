// SPDX-License-Identifier: Apache-2.0

//! The single points of failure of a project's places (Q-613, roadmap
//! M4.95): a power feed and a switch that machines others depend on share,
//! each a finding of the risk analysis, held until acknowledged with a
//! written reason -- most are found only in operation, and the
//! configuration is where they are known first.
//!
//! **A place** is a failure domain (decision 0201): the room a machine's
//! entry names, or else its site. What the machines there draw from is a
//! fact of the building, the machine and the wiring, which atomos cannot
//! know (rules.md, the classes): a place's `power_feeds`, a machine's
//! `power_supplies` -- each key in one home (decision 0282), read together:
//! a machine of one supply, or of two on one feed, draws from one feed --
//! and a bond's `switches`. Where a fact is not written, one is assumed --
//! the assumption that makes the analysis stricter (D5) -- and the finding
//! says which fact it read for each machine; a network on a socket that is
//! no bond reaches one switch, derived and never asked (D8). A network
//! whose socket is bound at installation reaches switches nobody can know
//! before then: no build claims a single switch of it, nor holds for it
//! ([`through_one_switch`]).
//!
//! **One finding per root cause** (Q-617, roadmap M4.83): a place's single
//! feed is one finding, whichever and however many of its machines depend
//! on it, listing each -- never one per machine; so is its switching. Every
//! machine it names raises it alike, at the place's line of the project's
//! file, with one subject, one digest and one severity, so that `validate`
//! says it once and the project's file acknowledges it once. The site
//! analysis (roadmap M5.24) takes the same [`Domain`] and [`Cause`] as the
//! key of a site's single points, and so the same finding.
//!
//! **Only where it matters** (Q-617, the owner's principle: "a home server
//! providing a few services to five machines ... gets no warning"): a
//! machine counts where others depend on it -- [`crate::risk::redundancy`],
//! a known fact, never a role (the owner's decision of 2026-12-23, 08:28)
//! -- and a single point is a finding where its severity, its entry's own
//! impact raised by the most exposed of those machines against the
//! project's scale, is [`FROM`] or more. A machine nobody depends on is
//! named by none, whatever its hardware: a backup hub is named, the
//! machines it pulls from only where others depend on them -- a feed lost
//! stops them, and loses no data.
//!
//! **What is no single point here** (Q-391, Q-613): the disks of a mirror
//! of one model and batch are information the dashboard shows (roadmap
//! M7.15), not a finding: [`Cause`] names a power feed and a switch alone,
//! so that no finding of this analysis can be keyed on a disk.

use std::collections::BTreeMap;
use std::fmt;

use atomos_catalogue::{Entry, Severity};
use atomos_yaml::Spanned;

use crate::error::Location;
use crate::project::{FromTheProject, Project};
use crate::schema::Config;
use crate::warnings::{self, Warning};

/// The severity from which a single point is a finding: high -- where the
/// project's scale makes it severe, as decision 0154 as amended on
/// 2026-12-23 draws the line of proportion (the owner, 02:48). A household
/// or a small enterprise -- micro or small, by Recommendation 2003/361/EC --
/// is never told of its one feed or switch; a medium-sized one where a
/// machine that depends on it is exposed high; a large one wherever a
/// machine others depend on does ([`crate::risk::severity`]).
pub const FROM: Severity = Severity::High;

/// The field of the assembled machine a single point is said at: the
/// place's line of the project's file it is taken from.
const FIELD: &str = "single_points";

/// What is single.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// The power feed the machines draw from.
    PowerFeed,
    /// The switch the machines reach their networks through.
    Switch,
}

impl Cause {
    /// The entry its finding is.
    #[must_use]
    pub fn entry(self) -> &'static Entry {
        match self {
            Self::PowerFeed => &warnings::SINGLE_POWER_FEED,
            Self::Switch => &warnings::SINGLE_SWITCH,
        }
    }
}

/// A failure domain (decision 0201): what the machines placed there share.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Domain {
    /// A site, for its machines that name no room.
    Site {
        /// The site's name.
        site: String,
    },
    /// A room of a site.
    Room {
        /// The site's name.
        site: String,
        /// The room's name, one of its site's.
        room: String,
    },
}

/// As a finding's subject: `site berlin`, `room berlin/server-room`.
impl fmt::Display for Domain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Site { site } => write!(formatter, "site {site}"),
            Self::Room { site, room } => write!(formatter, "room {site}/{room}"),
        }
    }
}

/// A machine that depends on a single point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependent {
    /// Its name.
    pub machine: String,
    /// Why others depend on it ([`crate::risk::redundancy`]).
    pub depended_on: Vec<String>,
    /// How it depends on the point, and which fact says so: for a power
    /// feed, the facts that make it one -- its entry's `power_supplies`,
    /// its place's `power_feeds`, or both, written or assumed; for a
    /// switch, each network it reaches through one, and why one.
    pub through: Vec<String>,
}

/// One single point of failure of a place, as the risk analysis finds it in
/// proportion: the one finding of its root cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinglePoint {
    /// What is single.
    pub cause: Cause,
    /// Where.
    pub domain: Domain,
    /// Where the project's file says it: the place's `power_feeds`, where
    /// it writes one, else the place's entry.
    pub at: Location,
    /// The field `at` is in, as the project's file writes it.
    pub written: &'static str,
    /// Every machine that depends on it, by name.
    pub dependents: Vec<Dependent>,
    /// How severe it is: its entry's own impact, raised by the most exposed
    /// of its dependents, against the project's scale.
    pub severity: Severity,
}

impl SinglePoint {
    /// The facts it is acknowledged for ([`Warning::digest`]): its place and
    /// the machines that depend on it -- a machine that comes to depend on
    /// it lapses an acknowledgement, which was given without it; the words
    /// it is said in, and which fact each machine's was read from, do not.
    #[must_use]
    pub fn facts(&self) -> String {
        let machines: Vec<&str> = self
            .dependents
            .iter()
            .map(|dependent| dependent.machine.as_str())
            .collect();
        format!("{}; depended on by {}", self.domain, machines.join(", "))
    }

    /// What its finding says: each machine it names with why others depend
    /// on it and how it depends on the point, which every dependent says.
    #[must_use]
    pub fn said(&self) -> String {
        let each: Vec<String> = self
            .dependents
            .iter()
            .map(|dependent| {
                format!(
                    "{} ({}): {}",
                    dependent.machine,
                    dependent.depended_on.join("; "),
                    dependent.through.join("; ")
                )
            })
            .collect();
        let (kind, outside) = match &self.domain {
            Domain::Site { .. } => ("site", " that name no room"),
            Domain::Room { .. } => ("room", ""),
        };
        match self.cause {
            Cause::PowerFeed => format!(
                "the machines of {}{outside} that others depend on draw from one power feed: {} \
                 -- a feed lost takes down every machine it supplies, together. A second, \
                 independent feed, each machine drawing from both through a supply of its own, \
                 ends it: stated as `power_feeds: 2` on the {kind}, and `power_supplies: 2` on \
                 each machine's entry",
                self.domain,
                each.join("; ")
            ),
            Cause::Switch => format!(
                "the machines of {}{outside} that others depend on reach their networks through \
                 one switch each: {} -- a switch lost takes each it carries down. A bond whose \
                 sockets reach two independent switches, stated as `switches: 2` on the bond, \
                 ends it for its machine; where the configuration has no such bond, the \
                 machine's line says what does",
                self.domain,
                each.join("; ")
            ),
        }
    }

    /// Its finding, raised at the place's line of the project's file: alike
    /// on every machine it names.
    #[must_use]
    pub fn warning(&self) -> Warning {
        Warning::held(self.cause.entry(), self.facts(), self.said())
            .of(self.domain.to_string())
            .at(FIELD, self.at)
            .weighed(self.severity)
    }
}

/// Where a machine is placed: its failure domain, the place's
/// `power_feeds` where written, and the place's entry in the project's
/// file.
struct Placed<'p> {
    domain: Domain,
    power_feeds: Option<&'p Spanned<u8>>,
    entered: Location,
}

impl Placed<'_> {
    /// Its kind, as a person names it: `room` or `site`.
    fn kind(&self) -> &'static str {
        match self.domain {
            Domain::Site { .. } => "site",
            Domain::Room { .. } => "room",
        }
    }

    /// Whether the place writes `power_feeds` of one: its line is then the
    /// one the place's single feed is said at.
    fn fed_once(&self) -> Option<&Spanned<u8>> {
        self.power_feeds.filter(|feeds| feeds.value < 2)
    }

    /// Which facts say the machine of `entry` here draws from one feed, as
    /// its finding says them: its entry's `power_supplies` of one, its
    /// place's `power_feeds` of one, or both -- each written, or assumed
    /// (D5) where not -- as a machine of one supply draws from one feed
    /// whatever its place has, and one of two supplies on one feed draws
    /// from that one. None where it has two supplies or more on two feeds
    /// or more.
    fn one_feed(&self, entry: &crate::project::Entry) -> Option<String> {
        let kind = self.kind();
        let supply = match &entry.power_supplies {
            Some(supplies) => (supplies.value < 2)
                .then(|| "on one supply, as its entry's `power_supplies: 1` says".to_owned()),
            None => Some(
                "on one supply, as its entry's `power_supplies` is not written and one is assumed"
                    .to_owned(),
            ),
        };
        let feed = match self.power_feeds {
            Some(feeds) => (feeds.value < 2)
                .then(|| format!("on one feed, as its {kind}'s `power_feeds: 1` says")),
            None => Some(format!(
                "on one feed, as its {kind}'s `power_feeds` is not written and one is assumed"
            )),
        };
        match (supply, feed) {
            (Some(supply), Some(feed)) => Some(format!("{supply}, and {feed}")),
            (supply, feed) => supply.or(feed),
        }
    }
}

/// The place of the machine `entry` is: the room it names, else its site.
/// None for a machine of no site -- only a project read in part, as every
/// project writes its sites (Q-518) -- which nothing places.
fn placed<'p>(
    project: &'p Project,
    project_path: &str,
    entry: &crate::project::Entry,
) -> Option<Placed<'p>> {
    let site = project.site_of(project_path, entry).ok().flatten()?;
    let named = entry.room.as_ref().and_then(|room| {
        site.rooms
            .iter()
            .find(|declared| declared.name.value == room.value)
    });
    Some(match named {
        Some(room) => Placed {
            domain: Domain::Room {
                site: site.name.value.clone(),
                room: room.name.value.clone(),
            },
            power_feeds: room.power_feeds.as_ref(),
            entered: crate::schema::at(&room.name),
        },
        None => Placed {
            domain: Domain::Site {
                site: site.name.value.clone(),
            },
            power_feeds: site.power_feeds.as_ref(),
            entered: crate::schema::at(&site.name),
        },
    })
}

/// Each network of `config` that it reaches through one switch, why one,
/// and what ends it where no bond of the configuration can. Counted are
/// the networks a switch carries -- a network of the project's, or one
/// behind another router of the building, as an office's behind its
/// provider's -- and not a wireless one it joins, a tunnel it ends, nor
/// the site's uplinks to its provider, a network the internet reaches into
/// and a session it dials: those are a site's own single points (roadmap
/// M5.24). A socket that is no bond reaches one switch (D8); a bond, the
/// switches it states, one where it states none (D5); a virtual machine's
/// networks, its host's switch, mended on the host (D8). A socket the
/// configuration leaves to the machine's settings is bound at installation
/// (Q-119), and which switches it reaches cannot be known before: no
/// switch is claimed of it, and nothing held for it -- as the hardware's
/// findings are judged where the hardware is known, never by a build --
/// while [`warnings::UNBUILT_NETWORK_SOCKETS`] says at every build that
/// its socket, and so its switches, are not known yet.
#[must_use]
pub fn through_one_switch(config: &Config) -> Vec<String> {
    config
        .networks
        .iter()
        .filter(|network| {
            network.wifi.is_none()
                && !network.dials()
                && network.marked_exposed().is_none()
                && !config
                    .wireguard
                    .iter()
                    .any(|tunnel| tunnel.network.value == network.name.value)
        })
        .filter_map(|network| {
            let name = &network.name.value;
            if config.target.value == crate::schema::Target::Vm {
                return Some(format!(
                    "{name} through its host's switch, which nothing of this machine's ends: \
                     mend it on the host, or acknowledge it here"
                ));
            }
            let socket = network.socket.as_ref()?;
            let Some(bond) = config
                .bonds
                .iter()
                .find(|bond| bond.name.value == socket.value)
            else {
                return Some(format!(
                    "{name} on the socket {}, which reaches one switch",
                    socket.value
                ));
            };
            match &bond.switches {
                Some(switches) if switches.value > 1 => None,
                Some(_) => Some(format!(
                    "{name} on the bond {}, whose sockets reach one switch (`switches: 1`)",
                    bond.name.value
                )),
                None => Some(format!(
                    "{name} on the bond {}, which states no second switch (`switches` is not \
                     written: one is assumed)",
                    bond.name.value
                )),
            }
        })
        .collect()
}

/// What one machine of a place is to its single points, where others
/// depend on it.
struct Standing {
    /// Its index among the project's machines.
    index: usize,
    /// Its dependent's entry, without the networks it reaches through one
    /// switch.
    dependent: Dependent,
    /// Which facts say it draws from one power feed; none where it draws
    /// from two or more ([`Placed::one_feed`]).
    one_feed: Option<String>,
    /// What is at stake on it ([`crate::risk::assess`]).
    exposure: Severity,
    /// Each network it reaches through one switch ([`through_one_switch`]).
    switched: Vec<String>,
    /// Its project's tier, every machine's alike ([`crate::risk::Scale`]).
    tier: crate::risk::Tier,
}

/// Every single point of failure of the places of `machines`, of the
/// project `project` read from `project_path`, found in proportion -- each
/// told to every machine it names ([`Config::single_points`]), with the
/// line of the project's file it is said at. Derived where every machine of
/// the project is assembled, `none_apart` -- no file of one refused and
/// left out -- once each is: a finding names every machine that depends on
/// its place, never a subset of them, and what a machine is depended on for
/// -- the networks it serves, the backups it holds -- is all of it. Where
/// any is missing, none is derived.
pub fn derived(
    project: &Project,
    project_path: &str,
    machines: &mut [(&crate::project::Entry, String, Config)],
    none_apart: bool,
) {
    if !none_apart || machines.len() != project.machines.len() {
        return;
    }
    let mut domains: BTreeMap<Domain, (Placed<'_>, Vec<Standing>)> = BTreeMap::new();
    // Each machine others depend on, at its place: every machine has one
    // once the project's choices are settled, as every project writes its
    // sites (Q-518).
    let depended_on = machines
        .iter()
        .enumerate()
        .filter_map(|(index, (entry, _, config))| {
            let place = placed(project, project_path, entry)?;
            let depended_on = crate::risk::redundancy(config);
            (!depended_on.is_empty()).then(|| {
                let standing = Standing {
                    index,
                    dependent: Dependent {
                        machine: entry.name.value.to_string(),
                        depended_on,
                        through: Vec::new(),
                    },
                    one_feed: place.one_feed(entry),
                    exposure: crate::risk::assess(config).level,
                    switched: through_one_switch(config),
                    tier: config.scale.tier(),
                };
                (place, standing)
            })
        });
    for (place, standing) in depended_on {
        domains
            .entry(place.domain.clone())
            .or_insert_with(|| (place, Vec::new()))
            .1
            .push(standing);
    }
    for (domain, (place, standing)) in domains {
        let power = SinglePoint {
            cause: Cause::PowerFeed,
            domain: domain.clone(),
            at: place.fed_once().map_or(place.entered, crate::schema::at),
            written: written(&domain, place.fed_once().is_some()),
            dependents: Vec::new(),
            severity: Severity::Low,
        };
        let singly_fed = standing
            .iter()
            .filter(|standing| standing.one_feed.is_some())
            .collect::<Vec<_>>();
        told(power, &singly_fed, machines);
        let switch = SinglePoint {
            cause: Cause::Switch,
            domain: domain.clone(),
            at: place.entered,
            written: written(&domain, false),
            dependents: Vec::new(),
            severity: Severity::Low,
        };
        let switched = standing
            .iter()
            .filter(|standing| !standing.switched.is_empty())
            .collect::<Vec<_>>();
        told(switch, &switched, machines);
    }
}

/// The field a place's line is in, as the project's file writes it: its
/// `power_feeds` where `stated` as one, else its entry.
fn written(domain: &Domain, stated: bool) -> &'static str {
    match (domain, stated) {
        (Domain::Site { .. }, true) => "sites.power_feeds",
        (Domain::Site { .. }, false) => "sites",
        (Domain::Room { .. }, true) => "sites.rooms.power_feeds",
        (Domain::Room { .. }, false) => "sites.rooms",
    }
}

/// `point`, which the machines `depending` depend on, weighed -- its
/// entry's own impact, raised by the most exposed of them, against their
/// project's tier -- and told to each of them where it comes to [`FROM`] or
/// more; none where nothing depends on it.
fn told(
    mut point: SinglePoint,
    depending: &[&Standing],
    machines: &mut [(&crate::project::Entry, String, Config)],
) {
    let weighed = depending
        .iter()
        .map(|standing| (standing.exposure, standing.tier))
        .max()
        .zip(point.cause.entry().impact)
        .map(|((exposure, tier), impact)| {
            crate::risk::severity(crate::risk::exposed(impact, exposure), tier)
        });
    let Some(severity) = weighed.filter(|severity| *severity >= FROM) else {
        return;
    };
    point.severity = severity;
    let mut dependents: Vec<Dependent> = depending
        .iter()
        .map(|standing| Dependent {
            through: match point.cause {
                Cause::PowerFeed => standing.one_feed.iter().cloned().collect(),
                Cause::Switch => standing.switched.clone(),
            },
            ..standing.dependent.clone()
        })
        .collect();
    // By name, so that the order the project lists its machines in changes
    // neither what is said nor the digest.
    dependents.sort_by(|one, other| one.machine.cmp(&other.machine));
    point.dependents = dependents;
    for standing in depending {
        let (_, _, config) = &mut machines[standing.index];
        config.from_the_project.push(FromTheProject {
            at: point.at,
            field: FIELD,
            written: point.written,
        });
        config.single_points.push(point.clone());
    }
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Severity;

    use super::{Cause, Dependent, Domain, SinglePoint};
    use crate::schema::Config;

    /// What `config` raises by itself, its claims derived of it as a
    /// command reads it ([`crate::warnings::of_the_configuration`]).
    fn findings(config: &Config) -> Vec<crate::warnings::Warning> {
        crate::warnings::of_the_configuration(&crate::expectations::Claimed::new(config.clone()))
    }

    /// A machine that hosts a service on `lan` -- one others depend on --
    /// with `binding` beneath its attachment and `more` after its file.
    fn serving(binding: &str, more: &str) -> String {
        format!(
            "networks:\n  - network: lan\n{binding}services:\n  - name: web\n    command: \
             [/usr/sbin/nginx]\n    speaks: [https]\n    reachable_from: [lan]\n{more}"
        )
    }

    /// A desk on `lan`: a machine nobody depends on.
    const DESK: &str = "networks:\n  - network: lan\n";

    /// A socket that is no bond.
    const SOCKET: &str = "    socket: pci-0000:03:00.0\n    tagged: false\n";

    /// A network on the bond `trunk`.
    const BONDED: &str = "    socket: trunk\n    tagged: false\n";

    /// The bond `trunk` of two sockets, with `switches` beneath it.
    fn trunk(switches: &str) -> String {
        format!(
            "bonds:\n  - name: trunk\n    mode: active-backup\n    sockets: [pci-0000:03:00.0, \
             pci-0000:03:00.1]\n{switches}"
        )
    }

    /// The project `hall` of `people` at the site `berlin`, with `site`
    /// after the site's people and `rooms` its rooms' entries, and
    /// `machines` -- each its name, the room it names or none, and its file
    /// -- assembled with every other choice as recommended. Each machine
    /// writes two supplies of its own, so that its place's feeds decide
    /// its power: a machine's own supplies are
    /// `a_machine_s_supplies_and_its_place_s_feeds_are_read_together`'s.
    fn hall(
        people: u32,
        (site, rooms): (&str, &str),
        machines: &[(&str, Option<&str>, &str)],
    ) -> Vec<Config> {
        hall_with(people, (site, rooms), "", machines)
    }

    /// [`hall`], its project's file ending in `more`.
    fn hall_with(
        people: u32,
        (site, rooms): (&str, &str),
        more: &str,
        machines: &[(&str, Option<&str>, &str)],
    ) -> Vec<Config> {
        let rooms = if rooms.is_empty() {
            String::new()
        } else {
            format!("    rooms:\n{rooms}")
        };
        let mut entries = String::new();
        for (name, room, _) in machines {
            entries.push_str("  - name: ");
            entries.push_str(name);
            entries.push('\n');
            if let Some(room) = room {
                entries.push_str("    room: ");
                entries.push_str(room);
                entries.push('\n');
            }
            entries.push_str("    instances: one\n    power_supplies: 2\n");
        }
        let project = format!(
            "name: hall\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: \
             {people}\n{site}{rooms}networks:\n  - name: lan\n    range: 10.0.0.0/24\n    \
             internet: none\nmachines:\n{entries}{more}"
        );
        let files: Vec<(String, String, String)> = machines
            .iter()
            .map(|(name, _, text)| {
                (
                    (*name).to_owned(),
                    format!("{name}.atomos.yaml"),
                    (*text).to_owned(),
                )
            })
            .collect();
        let read: Vec<(&str, &str, &str)> = files
            .iter()
            .map(|(name, path, text)| (name.as_str(), path.as_str(), text.as_str()))
            .collect();
        crate::recommended::assembled(crate::project::FILE, &project, &read)
            .unwrap_or_else(|error| panic!("{}\n{project}", atomos_error::said(&error)))
    }

    /// The room `server-room`, with `more` beneath its name.
    fn server_room(more: &str) -> String {
        format!("      - name: server-room\n{more}")
    }

    /// Each finding of the analysis `machines` raise, of each machine in
    /// order: its identifier, its subject, its severity and the machines
    /// it names.
    fn found(machines: &[Config]) -> Vec<(String, &'static str, String, Severity, Vec<String>)> {
        machines
            .iter()
            .flat_map(|config| {
                config.single_points.iter().map(|point| {
                    (
                        config.name.value.to_string(),
                        point.cause.entry().id,
                        point.domain.to_string(),
                        point.severity,
                        point
                            .dependents
                            .iter()
                            .map(|dependent| dependent.machine.clone())
                            .collect(),
                    )
                })
            })
            .collect()
    }

    /// Verifies: REQ-RISK-1, REQ-RISK-2, REQ-RISK-3. Technique: partition. Oracle: specification.
    /// A room's machines -- three others depend on, and a desk nobody does -- in a large
    /// project, the room's feed unwritten and its machines on a socket that is no bond: Q-613
    /// and Q-617's one finding per root cause, one feed and one switching for the room, each
    /// naming the three and never the desk, said by each of the three alike.
    #[test]
    fn three_servers_in_one_room_of_one_feed_raise_one_finding_each_naming_all_three() {
        let room = server_room("");
        let server = serving(SOCKET, "");
        let machines = hall(
            300,
            ("", &room),
            &[
                ("web1", Some("server-room"), &server),
                ("web2", Some("server-room"), &server),
                ("web3", Some("server-room"), &server),
                ("desk", Some("server-room"), DESK),
            ],
        );
        let three = || vec!["web1".to_owned(), "web2".to_owned(), "web3".to_owned()];
        let room = "room berlin/server-room".to_owned();
        let mut expected = Vec::new();
        for machine in ["web1", "web2", "web3"] {
            for id in ["single-power-feed", "single-switch"] {
                expected.push((
                    machine.to_owned(),
                    id,
                    room.clone(),
                    Severity::High,
                    three(),
                ));
            }
        }
        assert_eq!(found(&machines), expected);
        // Each raises them as held findings of its configuration, alike:
        // one subject, one digest, one severity -- said once by `validate`.
        let raised = |config: &Config| {
            findings(config)
                .into_iter()
                .filter(|warning| warning.id().starts_with("single-"))
                .map(|warning| {
                    (
                        warning.id(),
                        warning.subject.clone(),
                        warning.digest(),
                        warning.severity,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(raised(&machines[0]).len(), 2);
        assert_eq!(raised(&machines[0]), raised(&machines[1]));
        assert_eq!(raised(&machines[0]), raised(&machines[2]));
        assert_eq!(raised(&machines[3]), []);
        let power = findings(&machines[0])
            .into_iter()
            .find(|warning| warning.id() == "single-power-feed")
            .expect("the room's feed");
        assert_eq!(
            power.text,
            "the machines of room berlin/server-room that others depend on draw from one power \
             feed: web1 (it hosts services): on one feed, as its room's `power_feeds` is not \
             written and one is assumed; web2 (it hosts services): on one feed, as its room's \
             `power_feeds` is not written and one is assumed; web3 (it hosts services): on one \
             feed, as its room's `power_feeds` is not written and one is assumed -- a feed lost \
             takes down every machine it supplies, together. A second, independent feed, each \
             machine drawing from both through a supply of its own, ends it: stated as \
             `power_feeds: 2` on the room, and `power_supplies: 2` on each machine's entry"
        );
        // Said at the room's line of the project's file, which acknowledges
        // it once for all three.
        assert!(crate::warnings::of_the_project(&machines[0], &power));
        assert_eq!(
            power.at.as_ref().map(|(field, _)| field.as_str()),
            Some("single_points")
        );
    }

    /// Verifies: REQ-RISK-1. Technique: state-transition. Oracle: specification.
    /// The room's fact unwritten, one, two, and two taken out again -- the breaker of the
    /// feed's finding: Q-613 (a single feed a warning) and D5 (unwritten, one assumed, and said
    /// so).
    #[test]
    fn a_second_feed_stated_ends_the_finding_and_taken_out_brings_it_back() {
        let server = serving(SOCKET, "");
        let feeds = |more: &str| {
            let room = server_room(more);
            hall(300, ("", &room), &[("web1", Some("server-room"), &server)])
                .remove(0)
                .single_points
                .into_iter()
                .filter(|point| point.cause == Cause::PowerFeed)
                .map(|point| {
                    (
                        point.dependents[0].through.join("; "),
                        point.written,
                        point.at.line,
                    )
                })
                .collect::<Vec<_>>()
        };
        // The room's name is the project's line 7, its `power_feeds` the
        // next.
        let assumed = || {
            (
                "on one feed, as its room's `power_feeds` is not written and one is assumed"
                    .to_owned(),
                "sites.rooms",
                7,
            )
        };
        assert_eq!(feeds(""), [assumed()]);
        assert_eq!(
            feeds("        power_feeds: 1\n"),
            [(
                "on one feed, as its room's `power_feeds: 1` says".to_owned(),
                "sites.rooms.power_feeds",
                8
            )]
        );
        assert_eq!(feeds("        power_feeds: 2\n"), []);
        assert_eq!(feeds(""), [assumed()]);
    }

    /// Verifies: REQ-RISK-1. Technique: partition (a machine's supplies unwritten, one and two,
    /// against its site's feeds unwritten, one and two). Oracle: specification (Q-613, roadmap
    /// M4.95; decision 0282, one home per key: a machine's `power_supplies` is its own fact, a
    /// place's `power_feeds` its place's, read together -- one supply, or two on one feed,
    /// draws from one feed). A storage server of two supplies beside a web server, on a site
    /// without rooms.
    #[test]
    fn a_machine_s_supplies_and_its_place_s_feeds_are_read_together() {
        let server = serving(SOCKET, "");
        let fed = |site: &str, storage: &str, web: &str| {
            let project = format!(
                "name: hall\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: \
                 300\n{site}networks:\n  - name: lan\n    range: 10.0.0.0/24\n    internet: \
                 none\nmachines:\n  - name: storage\n    instances: one\n{storage}  - name: web\n    \
                 instances: one\n{web}"
            );
            let machines = crate::recommended::assembled(
                crate::project::FILE,
                &project,
                &[
                    ("storage", "storage.atomos.yaml", server.as_str()),
                    ("web", "web.atomos.yaml", server.as_str()),
                ],
            )
            .unwrap_or_else(|error| panic!("{}\n{project}", atomos_error::said(&error)));
            machines
                .iter()
                .map(|config| {
                    config
                        .single_points
                        .iter()
                        .filter(|point| point.cause == Cause::PowerFeed)
                        .map(|point| {
                            (
                                point.written,
                                point
                                    .dependents
                                    .iter()
                                    .map(|dependent| {
                                        (dependent.machine.clone(), dependent.through.join("; "))
                                    })
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let two_feeds = "    power_feeds: 2\n";
        let one_feed = "    power_feeds: 1\n";
        let two_supplies = "    power_supplies: 2\n";
        let one_supply = "    power_supplies: 1\n";
        let assumed_supply =
            "on one supply, as its entry's `power_supplies` is not written and one is assumed";
        let assumed_feed =
            "on one feed, as its site's `power_feeds` is not written and one is assumed";
        // The finding of the site, named for those machines its facts make
        // single, on each of them alike.
        let named = |written, each: &[(&str, &str)]| {
            vec![(
                written,
                each.iter()
                    .map(|(machine, why)| ((*machine).to_owned(), (*why).to_owned()))
                    .collect::<Vec<_>>(),
            )]
        };
        // Two feeds: the web server's one supply, assumed or written, is
        // its alone, said at the site's entry.
        let web = named("sites", &[("web", assumed_supply)]);
        assert_eq!(fed(two_feeds, two_supplies, ""), [vec![], web]);
        let web = named(
            "sites",
            &[(
                "web",
                "on one supply, as its entry's `power_supplies: 1` says",
            )],
        );
        assert_eq!(fed(two_feeds, two_supplies, one_supply), [vec![], web]);
        // One feed written: two supplies on it draw from that one feed, and
        // both are named, at the site's `power_feeds`.
        let both = named(
            "sites.power_feeds",
            &[
                (
                    "storage",
                    "on one feed, as its site's `power_feeds: 1` says",
                ),
                ("web", "on one feed, as its site's `power_feeds: 1` says"),
            ],
        );
        assert_eq!(
            fed(one_feed, two_supplies, two_supplies),
            [both.clone(), both]
        );
        // Neither written for the web server: each fact assumed is said.
        let both = named(
            "sites",
            &[
                ("storage", assumed_feed),
                ("web", &format!("{assumed_supply}, and {assumed_feed}")),
            ],
        );
        assert_eq!(fed("", two_supplies, ""), [both.clone(), both]);
        // Two supplies on two feeds: nothing is said.
        assert_eq!(fed(two_feeds, two_supplies, two_supplies), [vec![], vec![]]);
    }

    /// Verifies: REQ-RISK-2. Technique: partition. Oracle: specification (D8: a virtual
    /// machine's network is its host's; Q-613). A virtual machine others depend on is told its
    /// host's switch, and where that is mended -- never a bond of its own, which it has none of.
    #[test]
    fn a_virtual_machine_s_switch_is_its_host_s_and_mended_there() {
        let room = server_room("        power_feeds: 2\n");
        let guest = serving("", "target: vm\n");
        let machines = hall(300, ("", &room), &[("web1", Some("server-room"), &guest)]);
        let through: Vec<Vec<String>> = machines[0]
            .single_points
            .iter()
            .map(|point| {
                assert_eq!(point.cause, Cause::Switch);
                point.dependents[0].through.clone()
            })
            .collect();
        assert_eq!(
            through,
            [vec![
                "lan through its host's switch, which nothing of this machine's ends: mend it on \
                 the host, or acknowledge it here"
                    .to_owned()
            ]]
        );
    }

    /// Verifies: REQ-RISK-2. Technique: partition. Oracle: specification.
    /// How a network reaches its switches: a socket that is no bond (derived, D8), a bond that
    /// states none (assumed, D5), a bond of `switches: 1`, a socket the settings bind -- not
    /// known until it is bound at installation, so neither claimed nor held (the coordinator's
    /// ruling of 2026-12-27) -- and a bond across two switches, which alone is no single
    /// switch: Q-613 and the classes' fact rule (rules.md: derived where it can be, else
    /// assumed conservatively).
    #[test]
    fn each_machine_s_one_switch_is_said_with_why_and_a_bond_across_two_is_not() {
        let room = server_room("        power_feeds: 2\n");
        let socket = serving(SOCKET, "");
        let unwritten = serving(BONDED, &trunk(""));
        let one = serving(BONDED, &trunk("    switches: 1\n"));
        let settings = serving("", "");
        let two = serving(BONDED, &trunk("    switches: 2\n"));
        let machines = hall(
            300,
            ("", &room),
            &[
                ("a", Some("server-room"), &socket),
                ("b", Some("server-room"), &unwritten),
                ("c", Some("server-room"), &one),
                ("d", Some("server-room"), &settings),
                ("e", Some("server-room"), &two),
            ],
        );
        let switch = &machines[0].single_points;
        assert_eq!(switch.len(), 1, "a second feed stated: no feed's finding");
        let through: Vec<(String, Vec<String>)> = switch[0]
            .dependents
            .iter()
            .map(|dependent| (dependent.machine.clone(), dependent.through.clone()))
            .collect();
        assert_eq!(
            through,
            [
                (
                    "a".to_owned(),
                    vec!["lan on the socket pci-0000:03:00.0, which reaches one switch".to_owned()]
                ),
                (
                    "b".to_owned(),
                    vec![
                        "lan on the bond trunk, which states no second switch (`switches` is \
                         not written: one is assumed)"
                            .to_owned()
                    ]
                ),
                (
                    "c".to_owned(),
                    vec![
                        "lan on the bond trunk, whose sockets reach one switch (`switches: 1`)"
                            .to_owned()
                    ]
                ),
            ]
        );
        assert_eq!(machines[3].single_points, []);
        assert_eq!(machines[4].single_points, []);
        // Three bonded across two switches each, beside two stated feeds:
        // nothing single, and nothing said.
        let clustered = hall(
            300,
            ("", &room),
            &[
                ("e1", Some("server-room"), &two),
                ("e2", Some("server-room"), &two),
                ("e3", Some("server-room"), &two),
            ],
        );
        assert_eq!(found(&clustered), []);
    }

    /// Verifies: REQ-RISK-1, REQ-RISK-2. Technique: partition. Oracle: specification.
    /// Places -- two rooms and the site outside them, each of one feed -- each a root cause of
    /// its own (Q-617), each finding naming its own machines alone.
    #[test]
    fn each_place_is_its_own_root_cause_and_names_its_own_machines() {
        let rooms = format!("{}      - name: annex\n", server_room(""));
        let server = serving(SOCKET, "");
        let machines = hall(
            300,
            ("", &rooms),
            &[
                ("web1", Some("server-room"), &server),
                ("web2", Some("annex"), &server),
                ("web3", None, &server),
                ("web4", Some("annex"), &server),
            ],
        );
        let places: Vec<(String, &'static str, String, Vec<String>)> = found(&machines)
            .into_iter()
            .filter(|(_, id, ..)| *id == "single-power-feed")
            .map(|(machine, id, place, _, named)| (machine, id, place, named))
            .collect();
        let power = "single-power-feed";
        assert_eq!(
            places,
            [
                (
                    "web1".to_owned(),
                    power,
                    "room berlin/server-room".to_owned(),
                    vec!["web1".to_owned()]
                ),
                (
                    "web2".to_owned(),
                    power,
                    "room berlin/annex".to_owned(),
                    vec!["web2".to_owned(), "web4".to_owned()]
                ),
                (
                    "web3".to_owned(),
                    power,
                    "site berlin".to_owned(),
                    vec!["web3".to_owned()]
                ),
                (
                    "web4".to_owned(),
                    power,
                    "room berlin/annex".to_owned(),
                    vec!["web2".to_owned(), "web4".to_owned()]
                ),
            ]
        );
        // The site's own fact answers for its machines that name no room,
        // and for none in a room.
        let fed = hall(
            300,
            ("    power_feeds: 2\n", &rooms),
            &[
                ("web1", Some("server-room"), &server),
                ("web3", None, &server),
            ],
        );
        assert_eq!(
            found(&fed)
                .into_iter()
                .filter(|(_, id, ..)| *id == "single-power-feed")
                .map(|(machine, _, place, ..)| (machine, place))
                .collect::<Vec<_>>(),
            [("web1".to_owned(), "room berlin/server-room".to_owned())]
        );
        let site = fed[1]
            .single_points
            .iter()
            .map(|point| (point.cause, point.domain.to_string(), point.written))
            .collect::<Vec<_>>();
        assert_eq!(site, [(Cause::Switch, "site berlin".to_owned(), "sites")]);
        let unfed = hall(
            300,
            ("    power_feeds: 1\n", ""),
            &[("web3", None, &server)],
        );
        assert_eq!(
            unfed[0].single_points[0].written, "sites.power_feeds",
            "{:?}",
            unfed[0].single_points
        );
        assert!(unfed[0].single_points[0].said().starts_with(
            "the machines of site berlin that name no room that others depend on draw from \
                 one power feed: web3 (it hosts services): on one feed, as its site's \
                 `power_feeds: 1` says --"
        ));
        assert!(
            unfed[0].single_points[1]
                .said()
                .starts_with("the machines of site berlin that name no room that others depend on")
        );
    }

    /// Verifies: REQ-RISK-3. Technique: boundary. Oracle: specification.
    /// The project's scale at the large tier, 249 and 250 people, for a machine exposed low --
    /// medium's own impact is medium against a medium-sized tier and high against a large one
    /// -- and a household, which a single feed is never said to: Q-617 ("a home server
    /// providing a few services to five machines ... gets no warning") and the risk matrix
    /// after NIST SP 800-30 Rev. 1, Table I-2.
    #[test]
    fn a_single_point_is_a_finding_from_high_severity_and_a_household_hears_none() {
        let server = serving(SOCKET, "");
        let room = server_room("");
        let raised = |people| {
            found(&hall(
                people,
                ("", &room),
                &[("web1", Some("server-room"), &server)],
            ))
            .into_iter()
            .map(|(_, id, _, severity, _)| (id, severity))
            .collect::<Vec<_>>()
        };
        assert_eq!(raised(3), []);
        assert_eq!(raised(249), []);
        assert_eq!(
            raised(250),
            [
                ("single-power-feed", Severity::High),
                ("single-switch", Severity::High)
            ]
        );
    }

    /// Verifies: REQ-RISK-3. Technique: partition. Oracle: specification.
    /// A medium-sized project's machines by exposure: one the internet reaches at a service and
    /// that serves a network -- exposed high -- raises it a step, to high; one exposed low does
    /// not: Q-617 (the machines a single point takes down raise its severity) and decision 0154
    /// as amended 2026-12-23 (a finding only where the scale makes it severe).
    #[test]
    fn a_medium_sized_project_hears_of_a_single_feed_where_an_exposed_machine_depends_on_it() {
        let project = "name: hall\ndomain: hall.example\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\n    people: 60\nnetworks:\n  - name: uplink\n    \
                       internet: exposed\n  - name: home\n    range: 192.168.1.0/24\n    vlan: \
                       10\nmachines:\n  - name: gw\n    instances: one\n";
        let gateway = "networks:\n  - network: uplink\n  - network: home\n    role: provider\n\
                       dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
                       passphrase\nservices:\n  - name: web\n    command: [/usr/sbin/nginx]\n    \
                       speaks: [https]\n    reachable_from: [uplink]\n";
        let machines = crate::recommended::assembled(
            crate::project::FILE,
            project,
            &[("gw", "gw.atomos.yaml", gateway)],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(crate::risk::assess(&machines[0]).level, Severity::High);
        // The uplink is a way out, which the internet is behind: the site's
        // uplink, no switch of this analysis's; home's socket the settings
        // bind at installation, whose switches nobody knows before: no
        // switch is claimed.
        assert_eq!(
            found(&machines)
                .into_iter()
                .map(|(_, id, place, severity, _)| (id, place, severity))
                .collect::<Vec<_>>(),
            [(
                "single-power-feed",
                "site berlin".to_owned(),
                Severity::High
            )]
        );
        assert_eq!(
            super::through_one_switch(&machines[0]),
            Vec::<String>::new()
        );
        let low = hall(60, ("", ""), &[("web1", None, &serving(SOCKET, ""))]);
        assert_eq!(found(&low), []);
    }

    /// Verifies: REQ-RISK-2. Technique: partition. Oracle: specification.
    /// The networks a machine is on: the ones a switch carries count -- an office's behind its
    /// provider's router among them; a `WireGuard` network it ends and the uplink the internet
    /// reaches into do not -- Q-613 (a single switch) and roadmap M5.24 (a site's uplinks are
    /// its own single points).
    #[test]
    fn only_the_networks_a_switch_carries_are_counted() {
        let blocks = "domain: hall.example\nnetworks:\n  - name: wan\n    internet: exposed\n  \
                      - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
                      - name: phone\n          address: 10.99.0.2\n          key: \
                      AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
        let tunnel = "networks:\n  - network: wan\n    socket: pci-0000:03:00.0\n    tagged: \
                      false\n  - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                      149.112.112.112]\nvault:\n  unlock: passphrase\n";
        let config = crate::recommended::on(blocks, tunnel)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(super::through_one_switch(&config), Vec::<String>::new());
        // An office's network behind its provider's router, the internet
        // behind it and not reaching in, is one a switch carries.
        let behind = crate::recommended::on(
            "networks:\n  - name: office\n    internet: outbound\n",
            "networks:\n  - network: office\n    socket: pci-0000:03:00.0\n    tagged: false\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            super::through_one_switch(&behind),
            ["office on the socket pci-0000:03:00.0, which reaches one switch"]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-RISK-1, REQ-RISK-3. Technique: property. Oracle: invariant.
        /// Random placements in a large project -- up to three rooms, each of one feed, two or
        /// unwritten, and up to six machines, each in a room or at the site, serving or not --
        /// listed in a turned order: the root-cause rule (Q-617), the power findings exactly
        /// the places of fewer than two feeds where a machine others depend on stands, each
        /// naming exactly those machines, whatever order the project lists them in.
        #[test]
        fn the_power_findings_are_the_singly_fed_places_with_a_machine_others_depend_on(
            feeds in proptest::collection::vec(0..3_u8, 1..4),
            placed in proptest::collection::vec(
                (proptest::option::of(0..3_usize), proptest::bool::ANY),
                1..7,
            ),
            turn in 0..7_usize,
        ) {
            let rooms: String = feeds
                .iter()
                .enumerate()
                .map(|(index, feeds)| match feeds {
                    0 => format!("      - name: room{index}\n"),
                    feeds => format!("      - name: room{index}\n        power_feeds: {feeds}\n"),
                })
                .collect();
            let server = serving(SOCKET, "");
            let mut machines: Vec<(String, Option<String>, &str)> = placed
                .iter()
                .enumerate()
                .map(|(index, (room, serves))| {
                    (
                        format!("m{index}"),
                        room.filter(|room| *room < feeds.len()).map(|room| format!("room{room}")),
                        if *serves { server.as_str() } else { DESK },
                    )
                })
                .collect();
            // Listed in another order: what is found is the same.
            let turn = turn % machines.len();
            machines.rotate_left(turn);
            let listed: Vec<(&str, Option<&str>, &str)> = machines
                .iter()
                .map(|(name, room, text)| (name.as_str(), room.as_deref(), *text))
                .collect();
            let assembled = hall(300, ("", &rooms), &listed);
            let mut expected = std::collections::BTreeMap::<String, Vec<String>>::new();
            for (name, room, text) in &machines {
                if *text == DESK {
                    continue;
                }
                let (place, fed) = match room {
                    Some(room) => {
                        let index: usize = room[4..].parse().unwrap_or_default();
                        (format!("room berlin/{room}"), feeds[index] == 2)
                    }
                    None => ("site berlin".to_owned(), false),
                };
                if !fed {
                    expected.entry(place).or_default().push(name.clone());
                }
            }
            for named in expected.values_mut() {
                named.sort();
            }
            let mut said = std::collections::BTreeMap::<String, Vec<String>>::new();
            for (_, id, place, _, named) in found(&assembled) {
                if id == "single-power-feed" {
                    let before = said.insert(place, named.clone());
                    proptest::prop_assert!(before.is_none_or(|before| before == named));
                }
            }
            proptest::prop_assert_eq!(said, expected);
        }
    }

    /// Verifies: REQ-RISK-1. Technique: metamorphic. Oracle: relation.
    /// The facts a digest binds: a machine that comes to depend on the feed is another digest;
    /// the feed written as one rather than assumed is not -- evening item 3.4 (a) (an
    /// acknowledgement lapses where its facts change).
    #[test]
    fn a_machine_that_comes_to_depend_on_the_feed_changes_its_digest_and_its_fact_written_does_not()
    {
        let server = serving(SOCKET, "");
        let digest = |more: &str, machines: &[(&str, Option<&str>, &str)]| {
            let room = server_room(more);
            let assembled = hall(300, ("", &room), machines);
            findings(&assembled[0])
                .into_iter()
                .find(|warning| warning.id() == "single-power-feed")
                .and_then(|warning| warning.digest())
        };
        let one = [("web1", Some("server-room"), server.as_str())];
        let two = [
            ("web1", Some("server-room"), server.as_str()),
            ("web2", Some("server-room"), server.as_str()),
        ];
        let assumed = digest("", &one);
        assert!(assumed.is_some());
        assert_eq!(digest("        power_feeds: 1\n", &one), assumed);
        assert_ne!(digest("", &two), assumed);
    }

    /// Verifies: REQ-RISK-4. Technique: partition. Oracle: specification.
    /// What is single, by construction: the analysis's causes are a power feed and a switch,
    /// each its entry, and a mirror of one disk model is none -- a server of a mirrored pool in
    /// a room of two feeds, bonded across two switches, in a large project, has no single point
    /// at all (Q-391, Q-613).
    #[test]
    fn a_power_feed_and_a_switch_are_the_only_single_points_and_a_mirror_is_none() {
        assert_eq!(
            [Cause::PowerFeed, Cause::Switch].map(|cause| cause.entry().id),
            ["single-power-feed", "single-switch"]
        );
        let room = server_room("        power_feeds: 2\n");
        let mirrored = serving(
            BONDED,
            &format!(
                "{}vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 2\n    \
                 encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
                trunk("    switches: 2\n")
            ),
        );
        let machines = hall(
            300,
            ("", &room),
            &[("files", Some("server-room"), &mirrored)],
        );
        assert_eq!(machines[0].single_points, []);
        let reliability: Vec<&str> = findings(&machines[0])
            .into_iter()
            .filter(|warning| warning.entry.category == atomos_catalogue::Category::Reliability)
            .map(|warning| warning.id())
            .collect();
        // What it keeps nothing backs up, and its service no test of the
        // project's asks: the reliability findings left, and none of a disk.
        assert_eq!(
            reliability,
            ["data-without-backup", "application-without-tests"]
        );
    }

    /// Verifies: REQ-RISK-1, REQ-RISK-2. Technique: partition. Oracle: specification.
    /// The two causes' wording at fixed facts, as the pages `single-power-feed.md` and
    /// `single-switch.md` say it.
    #[test]
    fn a_single_point_says_its_place_its_machines_and_its_remedy() {
        let point = |cause, domain| SinglePoint {
            cause,
            domain,
            at: crate::error::Location { line: 4, column: 7 },
            written: "sites.rooms.power_feeds",
            dependents: vec![Dependent {
                machine: "gw".to_owned(),
                depended_on: vec!["it serves lan".to_owned()],
                through: vec![if cause == Cause::Switch {
                    "lan on the socket pci-0000:03:00.0, which reaches one switch".to_owned()
                } else {
                    "on one feed, as its room's `power_feeds: 1` says".to_owned()
                }],
            }],
            severity: Severity::Critical,
        };
        let room = Domain::Room {
            site: "berlin".to_owned(),
            room: "rack".to_owned(),
        };
        assert_eq!(
            point(Cause::PowerFeed, room.clone()).said(),
            "the machines of room berlin/rack that others depend on draw from one power feed: gw \
             (it serves lan): on one feed, as its room's `power_feeds: 1` says -- a feed lost \
             takes down every machine it supplies, together. A second, independent feed, each \
             machine drawing from both through a supply of its own, ends it: stated as \
             `power_feeds: 2` on the room, and `power_supplies: 2` on each machine's entry"
        );
        assert_eq!(
            point(Cause::Switch, room.clone()).said(),
            "the machines of room berlin/rack that others depend on reach their networks through \
             one switch each: gw (it serves lan): lan on the socket pci-0000:03:00.0, which \
             reaches one switch -- a switch lost takes each it carries down. A bond whose sockets \
             reach two independent switches, stated as `switches: 2` on the bond, ends it for \
             its machine; where the configuration has no such bond, the machine's line says what \
             does"
        );
        let warning = point(Cause::Switch, room).warning();
        assert_eq!(
            (
                warning.id(),
                warning.subject.as_deref(),
                warning.severity,
                warning.facts.as_deref()
            ),
            (
                "single-switch",
                Some("room berlin/rack"),
                Some(Severity::Critical),
                Some("room berlin/rack; depended on by gw")
            )
        );
    }

    /// Verifies: REQ-RISK-1, REQ-RISK-2. Technique: state-transition. Oracle: specification.
    /// The place's two findings raised, then acknowledged once in the project's file by the
    /// item their stop says to copy -- answered on every machine they name -- then lapsed
    /// when another machine comes to depend on the place (decision 0154: held until
    /// acknowledged with a reason; evening item 3.4 (a): an acknowledgement answers its facts
    /// alone).
    #[test]
    fn the_project_s_file_acknowledges_a_place_s_findings_once_for_all_its_machines() {
        let room = server_room("");
        let server = serving(SOCKET, "");
        let two = [
            ("web1", Some("server-room"), server.as_str()),
            ("web2", Some("server-room"), server.as_str()),
        ];
        let stopped = |machines: &[Config]| {
            machines
                .iter()
                .map(|config| {
                    match crate::warnings::acknowledged(
                        crate::project::FILE,
                        &config.clone().into(),
                    ) {
                        Ok(()) => Vec::new(),
                        Err(crate::error::Error::Unacknowledged(held)) => held
                            .findings
                            .iter()
                            .map(|stop| (stop.warning.id(), stop.lapsed.is_some()))
                            .collect(),
                        Err(other) => panic!("{}", atomos_error::said(&other)),
                    }
                })
                .collect::<Vec<_>>()
        };
        let raised = hall(300, ("", &room), &two);
        let held = vec![("single-power-feed", false), ("single-switch", false)];
        assert_eq!(stopped(&raised), [held.clone(), held]);
        let mut acknowledge = String::from("acknowledge:\n");
        for point in &raised[0].single_points {
            // As its stop says it: raised at the project's line, the project named.
            for line in crate::warnings::of_its_project(&raised[0], point.warning())
                .acknowledgement_item("one cabinet, whose loss the office waits out")
                .lines()
            {
                acknowledge.push_str("  ");
                acknowledge.push_str(line);
                acknowledge.push('\n');
            }
        }
        let answered = hall_with(300, ("", &room), &acknowledge, &two);
        assert_eq!(stopped(&answered), [Vec::new(), Vec::new()]);
        let three = [
            two[0],
            two[1],
            ("web3", Some("server-room"), server.as_str()),
        ];
        let lapsed = vec![("single-power-feed", true), ("single-switch", true)];
        assert_eq!(
            stopped(&hall_with(300, ("", &room), &acknowledge, &three)),
            [lapsed.clone(), lapsed.clone(), lapsed]
        );
    }

    /// Verifies: REQ-RISK-1, REQ-RISK-2. Technique: partition (no reason, an empty one, a
    /// word, a sentence). Oracle: specification (decision 0154: a held finding is answered
    /// with a written reason, a sentence).
    #[test]
    fn a_place_s_finding_acknowledged_without_a_reason_is_refused() {
        for id in ["single-power-feed", "single-switch"] {
            let read = |because: &str| {
                crate::project::read(
                    crate::project::FILE,
                    &format!(
                        "name: hall\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    \
                         people: 300\nnetworks:\n  - name: lan\n    range: 10.0.0.0/24\n    \
                         internet: none\nmachines:\n  - name: web1\n    instances: \
                         one\nacknowledge:\n  - warning: {id}\n    subject: site berlin\n{because}"
                    ),
                )
                .map(|_| ())
                .map_err(|error| atomos_error::said(&error))
            };
            for unsaid in ["", "    because: \"\"\n", "    because: cabinet\n"] {
                let why = read(unsaid).expect_err(unsaid);
                assert!(why.contains("because"), "{id}: {why}");
            }
            assert_eq!(
                read("    because: the cabinet's loss is waited out by the office\n"),
                Ok(())
            );
        }
    }

    /// Verifies: REQ-RISK-2. Technique: state-transition. Oracle: specification.
    /// A bond's fact unwritten, one, two, and two taken out again -- the breaker of the
    /// switch's finding: Q-613 (a single switch a warning) and D5 (unwritten, one assumed).
    #[test]
    fn a_bond_s_second_switch_stated_ends_the_finding_and_taken_out_brings_it_back() {
        let room = server_room("        power_feeds: 2\n");
        let switched = |switches: &str| {
            let server = serving(BONDED, &trunk(switches));
            found(&hall(
                300,
                ("", &room),
                &[("web1", Some("server-room"), &server)],
            ))
            .into_iter()
            .map(|(_, id, place, ..)| (id, place))
            .collect::<Vec<_>>()
        };
        let single = vec![("single-switch", "room berlin/server-room".to_owned())];
        assert_eq!(switched(""), single);
        assert_eq!(switched("    switches: 1\n"), single);
        assert_eq!(switched("    switches: 2\n"), []);
        assert_eq!(switched(""), single);
    }

    /// The machine a managed project runs its plane on (Q-511, Q-621): one
    /// of its own, which serves nothing, so that the pair stays two alike.
    const OPS: &str = "networks:\n  - network: lan\n    role: consumer\n";

    /// Verifies: REQ-RISK-1, REQ-RISK-2. Technique: partition. Oracle: specification.
    /// A router pair, entered once and read as its two members at one place: a feed or a
    /// switch lost there takes both down, and both are named (decision 0128, Q-617) -- its
    /// file binds `lan` to a socket, so that its switch is known.
    #[test]
    fn a_router_pair_s_two_members_are_both_named_at_their_one_place() {
        let project = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\n    people: 300\nnetworks:\n  - name: uplink\n    \
                       internet: exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
                       10\nmachines:\n  - name: gw\n    instances: pair\n  - name: ops\n    \
                       instances: one\nplane: ops\n";
        let pair = "networks:\n  - network: lan\n    role: provider\n    socket: \
                    pci-0000:03:00.0\n    tagged: true\n  - network: uplink\n    \
                    role: consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                    unlock: passphrase\n";
        let machines = crate::recommended::assembled(
            crate::project::FILE,
            project,
            &[
                ("gw-a", "gw.atomos.yaml", pair),
                ("gw-b", "gw.atomos.yaml", pair),
                ("ops", "ops.atomos.yaml", OPS),
            ],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let both = vec!["gw-a".to_owned(), "gw-b".to_owned()];
        let site = "site berlin".to_owned();
        assert_eq!(
            found(&machines)
                .into_iter()
                .map(|(machine, id, place, _, named)| (machine, id, place, named))
                .collect::<Vec<_>>(),
            [
                (
                    "gw-a".to_owned(),
                    "single-power-feed",
                    site.clone(),
                    both.clone()
                ),
                (
                    "gw-a".to_owned(),
                    "single-switch",
                    site.clone(),
                    both.clone()
                ),
                (
                    "gw-b".to_owned(),
                    "single-power-feed",
                    site.clone(),
                    both.clone()
                ),
                ("gw-b".to_owned(), "single-switch", site, both),
            ]
        );
    }
}
