// SPDX-License-Identifier: Apache-2.0

//! The sites' agreement group: one etcd group per project with a
//! management plane, one voting member per site, never part of a k3s
//! ([decision 0081](../../../../docs/decisions/0081-the-site-switch-by-majority.md)
//! as amended 2026-12-31; D-20261229-2152-7, D-20261230-1927-15,
//! D-20261231-0500-3) -- where each site's member and its learner run,
//! said once, as the project is assembled.
//!
//! **One placement rule.** A site's member is on its router -- of a
//! router pair, the first member, whose partner stands by --; in a site
//! without one, on the machine that holds the project's plane where that
//! is there, else on the site's cluster's server the plane's order ranks
//! first, else on the first of the site's machines by that order
//! (`placement::plane_order`: off the perimeter, without a desktop
//! session, with a redundant pool, never sleeping; the project's order
//! among equals). A site's learner is the pair's partner where the member
//! is on a pair, else the first other of the site's routers and servers by
//! the same order: a site with one of them has none. A class's machines, a
//! machine with a desktop session and one without a pool, which has nowhere
//! to keep a seat's state ([`crate::state::SITES_MEMBER`]), are neither. An
//! atomos guest, whose endorsement key is new at every start, is never the
//! member -- the next machine that is none is --, and may be the learner
//! (acts-r22).
//!
//! **One vote per site, by construction** (D-20261224-1414): a site has
//! one [`Seats`], whose member is one machine, and a learner is no voter
//! ([`SitesGroup::voters`]). A project without a plane has no group: no
//! member, no learner (the coordinator's ruling of 2026-12-30 21:50).

use super::{Entry, ImageFile, Instances, Project};
use crate::error::Error;
use crate::schema::{Config, at};

/// The unit the member, or the learner, runs as: etcd, behind its start.
pub const MEMBER_UNIT: &str = "atomos-sites-member.service";

/// The anchor's unit: the member's state held to its TPM counter before
/// etcd starts (`atomos_node::sites::anchor`).
pub const ANCHOR_UNIT: &str = "atomos-sites-anchor.service";

/// The start's unit: how etcd starts decided, at every start of etcd's
/// unit, and laid for it (`atomos_node::sites::start`).
pub const START_UNIT: &str = "atomos-sites-start.service";

/// The promotion's unit: on a member's seat, the machine's own member
/// promoted from the learner it joined as, once etcd is ready
/// (`atomos_node::sites::loss::promote`).
pub const PROMOTE_UNIT: &str = "atomos-sites-promote.service";

/// The account the member and its anchor run as: its state outlives each
/// run, so a user of the moment would leave it to whoever is given its uid
/// next (§12b).
pub const MEMBER_ACCOUNT: &str = "atomos-sites-member";

/// Where the member keeps its state: a dataset of the machine's own pool,
/// mounted here -- etcd's data below it ([`MEMBER_ETCD`]) and its anchor's
/// record beside them, so that a copy of the one is a copy of the other.
pub const MEMBER_DATA: &str = "/var/lib/atomos-sites-member";

/// Below [`MEMBER_DATA`], etcd's data directory.
pub const MEMBER_ETCD: &str = "/var/lib/atomos-sites-member/etcd";

/// A seat of the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Seat {
    /// Its site's one voter.
    Member,
    /// A member that receives the log and never votes: its site's member
    /// only by a voter-set change, or the founding anew (D-20261231-0500-3).
    Learner,
}

impl Seat {
    /// Its word, as a claim and the start say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Learner => "learner",
        }
    }
}

/// A site's seats: its member's machine and its learner's, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seats {
    /// The site.
    pub site: String,
    /// The machine of its member.
    pub member: String,
    /// The machine of its learner, where the site has a second router or
    /// server.
    pub learner: Option<String>,
}

/// A site whose seat of the group would be lost, and why: none of its
/// machines that could hold a seat has a pool, or a machine seated -- its
/// member's or its learner's -- is reached at no static address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voteless {
    /// The site.
    pub site: String,
    /// Why, naming the machines.
    pub why: String,
}

/// The seats of every site of a project, and the sites whose seat would be
/// lost.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seating {
    /// Each site's seats.
    pub seats: Vec<Seats>,
    /// The sites whose seat would be lost.
    pub voteless: Vec<Voteless>,
}

/// One seat of the group, as every machine of it is told: the machine, its
/// site, and the addresses the other members reach it at.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Seated {
    /// The machine's name.
    pub machine: String,
    /// Its site.
    pub site: String,
    /// Its seat.
    pub seat: Seat,
    /// Its fixed addresses, one for each of its networks the internet does
    /// not reach it on: each a path the other sites reach it by.
    pub addresses: Vec<std::net::IpAddr>,
}

/// What a machine of the group is told of it: its own seat and every seat
/// of the project, by static addresses from the signed version (the cold
/// start's item 4: never by names the group's own sites serve).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SitesGroup {
    /// This machine's name.
    pub machine: String,
    /// Its seat.
    pub seat: Seat,
    /// Every seat of the project, the sites in their order, each site's
    /// member before its learner.
    pub seats: Vec<Seated>,
    /// Whether the machine's image lays its seat -- etcd, its units, its
    /// state's dataset, its TPM indices and the firewall's opening for it:
    /// [`LAID`], as the project is assembled.
    pub laid: bool,
}

/// **The one switch** of the sites' agreement group: whether a seat is
/// laid in the image at all. Off until the sites' authorities issue the
/// members' peer and client certificates and the lists of the withdrawn
/// ones (48-sitescertificates turns it on here, in this one place), as an
/// image carries nothing that cannot start (the coordinator's ruling of
/// 2026-12-31): etcd refuses to start without them. The seats are worked
/// out and told the machine as they will be ([`Config::sites_group`]); with
/// the switch off, the build lays nothing of them -- no program, no unit,
/// no dataset, no TPM index, no port opened.
///
/// [`Config::sites_group`]: crate::schema::Config::sites_group
pub const LAID: bool = false;

impl crate::schema::Config {
    /// The machine's seat where its image lays it: none where it holds
    /// none, or while the one switch is off ([`LAID`]).
    #[must_use]
    pub fn laid_seat(&self) -> Option<&SitesGroup> {
        self.sites_group.as_ref().filter(|group| group.laid)
    }
}

impl SitesGroup {
    /// The voters: each site's member, one a site.
    pub fn voters(&self) -> impl Iterator<Item = &Seated> {
        self.seats
            .iter()
            .filter(|seated| seated.seat == Seat::Member)
    }

    /// This machine's own seat.
    #[must_use]
    pub fn own(&self) -> Option<&Seated> {
        self.seats
            .iter()
            .find(|seated| seated.machine == self.machine)
    }
}

/// Where a machine of a site stands on its router, if it is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Router {
    /// It serves no network.
    No,
    /// A single router.
    Single,
    /// The first member of a router pair.
    PairFirst,
    /// The second member of a router pair, which stands by.
    PairSecond,
}

/// What the placement reads of one machine of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// Its name.
    pub(crate) name: String,
    /// Whether, and how, it is a router.
    pub(crate) router: Router,
    /// Whether the project's plane runs on it.
    pub(crate) plane: bool,
    /// Whether it is a server of its site's cluster.
    pub(crate) clustered: bool,
    /// Its place in the plane's order: lower is better.
    pub(crate) order: (bool, bool, bool, bool),
    /// Whether it is an atomos guest -- one whose endorsement key is new at
    /// every start, admitted by the configuration's entry ([decision
    /// 0291](../../../../docs/decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md)):
    /// it may learn, and never votes (the coordinator's word of
    /// 2026-12-31 16:3x).
    pub(crate) guest: bool,
}

/// The seats of a site whose machines that may hold one are `candidates`,
/// in the project's order: none where it has none, or where only atomos
/// guests stand for its member -- a guest is never named the member, and
/// may be the learner.
pub(crate) fn seated_at(site: &str, candidates: &[Candidate]) -> Option<Seats> {
    let voting = || candidates.iter().filter(|candidate| !candidate.guest);
    // A pair whose first member is a guest: its partner is the router that
    // may vote.
    let guest_first = candidates
        .iter()
        .any(|candidate| candidate.router == Router::PairFirst && candidate.guest);
    let member = voting()
        .find(|candidate| match candidate.router {
            Router::Single | Router::PairFirst => true,
            Router::PairSecond => guest_first,
            Router::No => false,
        })
        .or_else(|| voting().find(|candidate| candidate.plane))
        .or_else(|| first_by_order(voting().filter(|candidate| candidate.clustered)))
        .or_else(|| {
            first_by_order(voting().filter(|candidate| candidate.router != Router::PairSecond))
        })?;
    let partner = |router| {
        candidates
            .iter()
            .find(|candidate| candidate.router == router)
    };
    let others = || {
        first_by_order(
            candidates
                .iter()
                .filter(|candidate| candidate.name != member.name),
        )
    };
    let learner = match member.router {
        Router::PairFirst => partner(Router::PairSecond),
        // A standby that votes -- its first member a guest, or none there:
        // its partner learns where it has one.
        Router::PairSecond => partner(Router::PairFirst).or_else(others),
        Router::Single | Router::No => others(),
    };
    Some(Seats {
        site: site.to_owned(),
        member: member.name.clone(),
        learner: learner.map(|learner| learner.name.clone()),
    })
}

/// The first of `among` by the plane's order, the project's order among
/// equals.
fn first_by_order<'a>(among: impl Iterator<Item = &'a Candidate>) -> Option<&'a Candidate> {
    among
        .enumerate()
        .min_by_key(|(listed, candidate)| (candidate.order, *listed))
        .map(|(_, candidate)| candidate)
}

/// The seats of every site of `project`, whose machines read are `files`:
/// none where the project runs no plane -- and each site whose machines
/// that could hold a seat hold no pool among them, whose seat is lost.
pub(crate) fn seats(project: &Project, files: &[(&Entry, &str, &ImageFile)]) -> Seating {
    let Some(plane) = project.plane.as_ref().filter(|_| !project.lone) else {
        return Seating::default();
    };
    let mut voteless = Vec::new();
    let seats = project
        .sites
        .iter()
        .filter_map(|site| {
            let clustered = |name: &str| {
                site.cluster.as_ref().is_some_and(|cluster| {
                    cluster
                        .value
                        .machines
                        .iter()
                        .any(|machine| machine.value == name)
                })
            };
            let mut unpooled = Vec::new();
            let candidates: Vec<Candidate> = files
                .iter()
                .filter(|(entry, path, _)| {
                    project
                        .site_of(path, entry)
                        .ok()
                        .flatten()
                        .is_some_and(|at| at.name.value == site.name.value)
                })
                // One of many instances or a desktop holds no seat.
                .filter(|(entry, _, file)| {
                    entry.instances.value != Instances::Many && file.desktop.is_none()
                })
                // A seat's state is a place on its machine's own pool
                // (`crate::state::SITES_MEMBER`): a machine without one
                // holds none.
                .filter(|(entry, _, file)| {
                    let pooled = !file.pools.is_empty();
                    if !pooled {
                        unpooled.push(entry.name.value.to_string());
                    }
                    pooled
                })
                .map(|(entry, _, file)| {
                    let name = entry.name.value.to_string();
                    let provides = file.networks.iter().any(super::Attachment::provides);
                    Candidate {
                        router: match (&entry.pair, provides) {
                            (_, false) => Router::No,
                            (None, true) => Router::Single,
                            (Some(membership), true) if membership.member.stands_by() => {
                                Router::PairSecond
                            }
                            (Some(_), true) => Router::PairFirst,
                        },
                        plane: plane.value == name,
                        clustered: clustered(&name),
                        order: super::placement::plane_order(
                            project,
                            (entry.name.value.as_reference(), file),
                            Some(&plane.value),
                        ),
                        name,
                        // No configuration places an atomos guest yet: its
                        // admission by a guest name on a node is M11.18's,
                        // which sets this as it builds it.
                        guest: false,
                    }
                })
                .collect();
            let seats = seated_at(&site.name.value, &candidates);
            if seats.is_none() && !unpooled.is_empty() {
                voteless.push(Voteless {
                    site: site.name.value.clone(),
                    why: format!(
                        "none of its machines that could hold a seat ({}) has a pool to keep the \
                         seat's state in",
                        unpooled.join(", ")
                    ),
                });
            }
            seats
        })
        .collect();
    Seating { seats, voteless }
}

/// The addresses `machine` is reached at by the other members: its fixed
/// address on each of its networks the internet does not reach it on --
/// among them the one each of its links between the sites has as its end
/// (Q-274), which a member at the link's other end reaches it at.
fn addresses(machine: &Config) -> Vec<std::net::IpAddr> {
    let exposed = machine
        .exposed_network()
        .map(|network| network.name.value.clone());
    machine
        .networks
        .iter()
        .filter(|network| Some(&network.name.value) != exposed.as_ref())
        .filter_map(|network| network.address.value.fixed())
        .map(|fixed| std::net::IpAddr::V4(fixed.host()))
        .collect()
}

/// Each machine of `machines` that holds a seat of `seating` told the
/// group: its own seat, and every seat with its addresses, its image laying
/// it as the one switch says ([`LAID`]). A machine reached at no static address --
/// every network of its by an address handed out -- holds no seat: the
/// others name their peers by static addresses from the signed version
/// alone (the cold start's item 4), and could not name it.
///
/// # Errors
///
/// Once seats are laid, a refusal at each site of `project` whose seat
/// would be lost -- none of its machines that could hold a seat with a
/// pool, or a machine seated, its member's or its learner's, reached at no
/// static address: it would never vote, or never take its member's seat,
/// and nothing would say so.
pub(super) fn seated(
    project: (&Project, &str),
    seating: &Seating,
    machines: &mut [(&Entry, String, Config)],
) -> Result<(), Error> {
    seated_as(project, seating, machines, LAID)
}

/// As [`seated`], the seats `laid` as it says.
///
/// # Errors
///
/// As [`seated`].
fn seated_as(
    (project, path): (&Project, &str),
    seating: &Seating,
    machines: &mut [(&Entry, String, Config)],
    laid: bool,
) -> Result<(), Error> {
    let addresses_of = |machines: &[(&Entry, String, Config)], name: &str| {
        machines
            .iter()
            .find(|(entry, ..)| entry.name.value == name)
            .map_or_else(Vec::new, |(.., config)| addresses(config))
    };
    let mut voteless = seating.voteless.clone();
    let every: Vec<Seated> = seating
        .seats
        .iter()
        .flat_map(|seats| {
            let member = Seated {
                machine: seats.member.clone(),
                site: seats.site.clone(),
                seat: Seat::Member,
                addresses: addresses_of(machines, &seats.member),
            };
            let learner = seats.learner.as_ref().map(|learner| Seated {
                machine: learner.clone(),
                site: seats.site.clone(),
                seat: Seat::Learner,
                addresses: addresses_of(machines, learner),
            });
            std::iter::once(member).chain(learner)
        })
        .filter(|seated| {
            if seated.addresses.is_empty() {
                voteless.push(Voteless {
                    site: seated.site.clone(),
                    why: format!(
                        "{}, its {}, is reached at no static address the other sites could name \
                         it by",
                        seated.machine,
                        seated.seat.word()
                    ),
                });
            }
            !seated.addresses.is_empty()
        })
        .collect();
    for (entry, _, config) in machines.iter_mut() {
        let name = entry.name.value.to_string();
        config.sites_group = every
            .iter()
            .find(|seated| seated.machine == name)
            .map(|own| SitesGroup {
                machine: name.clone(),
                seat: own.seat,
                seats: every.clone(),
                laid,
            });
    }
    if !laid {
        return Ok(());
    }
    let refusals = project
        .sites
        .iter()
        .flat_map(|site| {
            voteless
                .iter()
                .filter(move |lost| lost.site == site.name.value)
                .map(move |lost| (site, lost))
        })
        .map(|(site, lost)| {
            super::refused(
                path,
                at(&site.name),
                "sites",
                (
                    "a seat of the sites' agreement group that would be lost",
                    "a machine of the site with a pool and a static address for each seat",
                ),
                format!("the site {}: {}", lost.site, lost.why),
                "give the machine a pool to keep the seat's state in, and a fixed address on a \
                 network the other sites reach it by: the group keeps a seat's state on its \
                 machine's own pool, and names its members by static addresses from the signed \
                 version alone",
            )
        })
        .collect();
    Error::every(refusals).map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::{Candidate, Router, Seat, Seated, Seats, SitesGroup, seated_as, seated_at};

    /// The order's key of a machine off the perimeter and of one on it.
    const INSIDE: (bool, bool, bool, bool) = (false, false, false, false);
    const PERIMETER: (bool, bool, bool, bool) = (true, false, false, false);

    fn machine(name: &str, router: Router) -> Candidate {
        Candidate {
            name: name.to_owned(),
            router,
            plane: false,
            clustered: false,
            order: if router == Router::No {
                INSIDE
            } else {
                PERIMETER
            },
            guest: false,
        }
    }

    fn seats(member: &str, learner: Option<&str>) -> Seats {
        Seats {
            site: "berlin".to_owned(),
            member: member.to_owned(),
            learner: learner.map(str::to_owned),
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table -- (router
    /// pair; one router and servers; servers and no router, the plane on
    /// one, on the site's cluster, or neither; one machine; none; an atomos
    /// guest first by the order, or the only machine). Oracle: the
    /// placement rule of decision 0081 as amended 2026-12-31 (the brief's
    /// item 2 and acts-r18's Do 1-2); acts-r22 -- an atomos guest may learn
    /// and never votes.
    #[test]
    fn each_site_seats_one_member_and_at_most_one_learner_by_the_one_rule() {
        // A router pair: the first member votes, its partner learns.
        let pair = [
            machine("srv1", Router::No),
            machine("gw-a", Router::PairFirst),
            machine("gw-b", Router::PairSecond),
        ];
        assert_eq!(
            seated_at("berlin", &pair),
            Some(seats("gw-a", Some("gw-b")))
        );
        // One router and servers: the router votes, and the learner is a
        // server, which the order puts before the perimeter.
        let router = [
            machine("gw", Router::Single),
            machine("srv1", Router::No),
            machine("srv2", Router::No),
        ];
        assert_eq!(
            seated_at("berlin", &router),
            Some(seats("gw", Some("srv1")))
        );
        // Servers and no router of atomos's: the plane's machine votes,
        // wherever the order puts it, and the first other learns.
        let mut servers = [
            machine("srv1", Router::No),
            machine("srv2", Router::No),
            machine("srv3", Router::No),
        ];
        servers[1].plane = true;
        assert_eq!(
            seated_at("berlin", &servers),
            Some(seats("srv2", Some("srv1")))
        );
        // The plane on the site's cluster: its server first by the order.
        let mut cluster = [
            machine("srv1", Router::No),
            machine("srv2", Router::No),
            machine("srv3", Router::No),
        ];
        cluster[1].clustered = true;
        cluster[2].clustered = true;
        cluster[1].order = (false, false, true, false);
        assert_eq!(
            seated_at("berlin", &cluster),
            Some(seats("srv3", Some("srv1")))
        );
        // Neither: the first by the order, the project's order among
        // equals.
        let mut plain = [machine("srv1", Router::No), machine("srv2", Router::No)];
        plain[0].order = (false, false, true, false);
        assert_eq!(
            seated_at("berlin", &plain),
            Some(seats("srv2", Some("srv1")))
        );
        // One machine: a member, no learner.
        assert_eq!(
            seated_at("berlin", &[machine("gw", Router::Single)]),
            Some(seats("gw", None))
        );
        // A site with no router or server: no seat.
        assert_eq!(seated_at("berlin", &[]), None);
        // An atomos guest first by the order: the member is the next
        // machine that is none, and the guest learns -- breaker: the guest
        // placed as the member.
        let mut guests = [
            machine("vm1", Router::Single),
            machine("srv1", Router::No),
            machine("srv2", Router::No),
        ];
        guests[0].guest = true;
        guests[0].order = (false, false, false, false);
        assert_eq!(
            seated_at("berlin", &guests),
            Some(seats("srv1", Some("vm1")))
        );
        // A pair whose first member is a guest: its partner votes, and the
        // guest, the partner's partner, learns.
        let mut pair = [
            machine("srv1", Router::No),
            machine("gw-a", Router::PairFirst),
            machine("gw-b", Router::PairSecond),
        ];
        pair[1].guest = true;
        pair[1].order = (false, false, false, false);
        assert_eq!(
            seated_at("berlin", &pair),
            Some(seats("gw-b", Some("gw-a")))
        );
        // Only guests stand for the member: none named.
        let mut alone = [machine("vm1", Router::No), machine("vm2", Router::No)];
        alone[0].guest = true;
        alone[1].guest = true;
        assert_eq!(seated_at("berlin", &alone), None);
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table, the breakers'
    /// side -- a second router, a second router pair, a lone standby.
    /// Oracle: one vote per site (D-20261224-1414) -- one member, and a
    /// learner that is never the member.
    #[test]
    fn a_site_never_seats_a_second_member_and_a_learner_is_no_voter() {
        // Two routers of the site: the first listed votes, the second
        // learns: never two members.
        let two = [
            machine("gw1", Router::Single),
            machine("gw2", Router::Single),
        ];
        assert_eq!(seated_at("berlin", &two), Some(seats("gw1", Some("gw2"))));
        // A standby alone never votes before the order's others.
        let standby = [
            machine("gw-b", Router::PairSecond),
            machine("srv1", Router::No),
        ];
        assert_eq!(
            seated_at("berlin", &standby),
            Some(seats("srv1", Some("gw-b")))
        );
        // A standby alone that holds the plane votes, and the first other
        // learns.
        let mut planed = standby.clone();
        planed[0].plane = true;
        assert_eq!(
            seated_at("berlin", &planed),
            Some(seats("gw-b", Some("srv1")))
        );
        // The group's voters are its members alone.
        let at = |machine: &str, site: &str, seat| Seated {
            machine: machine.to_owned(),
            site: site.to_owned(),
            seat,
            addresses: vec![std::net::IpAddr::from([10, 0, 0, 1])],
        };
        let group = SitesGroup {
            machine: "srv1".to_owned(),
            seat: Seat::Learner,
            seats: vec![
                at("gw-a", "berlin", Seat::Member),
                at("gw-b", "berlin", Seat::Learner),
                at("gw-h", "hamburg", Seat::Member),
                at("srv1", "hamburg", Seat::Learner),
            ],
            laid: true,
        };
        let voters: Vec<&str> = group
            .voters()
            .map(|seated| seated.machine.as_str())
            .collect();
        assert_eq!(voters, ["gw-a", "gw-h"]);
        assert_eq!(group.own(), Some(&group.seats[3]));
        assert_eq!(
            [Seat::Member.word(), Seat::Learner.word()],
            ["member", "learner"]
        );
    }

    /// The project's servers as assembled -- Berlin's, and Hamburg's where
    /// `two` -- each with a pool, the plane on Berlin's where `plane`: each
    /// machine's seat, by name. A project without a plane is an image
    /// project: no machine provides a network, serves, or keeps backups, and
    /// no link joins its sites ([`super::plane::triggers`]) -- a router
    /// would make it a managed one, which has a plane.
    fn seated_where(two: bool, plane: bool) -> Vec<(String, Option<Seat>)> {
        let mut sites = String::from("  - name: berlin\n    timezone: Europe/Berlin\n");
        let mut networks =
            String::from("  - name: lan-ber\n    range: 192.168.10.0/24\n    internet: none\n");
        let mut machines =
            String::from("  - name: srv-berlin\n    site: berlin\n    instances: one\n");
        if two {
            sites.push_str("  - name: hamburg\n    timezone: Europe/Berlin\n");
            networks
                .push_str("  - name: lan-ham\n    range: 192.168.20.0/24\n    internet: none\n");
            machines.push_str("  - name: srv-hamburg\n    site: hamburg\n    instances: one\n");
        }
        let source = format!(
            "name: office\ndomain: office.example.com\nsites:\n{sites}networks:\n{networks}\
             machines:\n{machines}{}",
            if plane { "plane: srv-berlin\n" } else { "" }
        );
        // A seat's machine is reached at a static address.
        let server = |lan: &str, address: &str| {
            format!(
                "networks:\n  - network: {lan}\n    role: consumer\n    address: \
                 {address}\npools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: \
                 srv\n        path: /srv\n"
            )
        };
        let berlin = server("lan-ber", "192.168.10.5");
        let hamburg = server("lan-ham", "192.168.20.5");
        let files: Vec<&str> = if two {
            vec![&berlin, &hamburg]
        } else {
            vec![&berlin]
        };
        crate::recommended::every(&source, &files)
            .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)))
            .into_iter()
            .map(|config| {
                let seat = config.sites_group.as_ref().map(|group| group.seat);
                (config.name.value.to_string(), seat)
            })
            .collect()
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table -- (a project
    /// with a plane, without one) x (one site, two sites), every machine
    /// with a pool. Oracle: the coordinator's ruling of 2026-12-30 21:50
    /// (simpler-r40 item 7, acts-r14): a member exactly where the project
    /// has a plane, a group of one at a site alone; breaker: a machine of a
    /// project without a plane seated, which its pool alone would let
    /// through.
    #[test]
    fn a_machine_holds_a_seat_exactly_where_its_project_has_a_plane() {
        let named = |pairs: &[(&str, Option<Seat>)]| -> Vec<(String, Option<Seat>)> {
            pairs
                .iter()
                .map(|(name, seat)| ((*name).to_owned(), *seat))
                .collect()
        };
        assert_eq!(
            seated_where(false, true),
            named(&[("srv-berlin", Some(Seat::Member))]),
            "a group of one"
        );
        assert_eq!(
            seated_where(true, true),
            named(&[
                ("srv-berlin", Some(Seat::Member)),
                ("srv-hamburg", Some(Seat::Member)),
            ])
        );
        assert_eq!(seated_where(false, false), named(&[("srv-berlin", None)]));
        assert_eq!(
            seated_where(true, false),
            named(&[("srv-berlin", None), ("srv-hamburg", None)])
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario -- a router pair with
    /// a pool, as assembled. Oracle: the placement rule (acts-r18 Do 1-2):
    /// the pair's first member votes, its partner, which stands by, learns.
    #[test]
    fn a_router_pair_seats_its_first_member_and_its_partner_learns() {
        let project = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: \
                       exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    \
                       dhcp: 192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    \
                       instances: pair\n  - name: desk\n    instances: one\nplane: desk\n";
        let pair = "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    \
                    role: consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                    unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    datasets:\n      \
                    - name: srv\n        path: /srv\n";
        // The plane written on a single machine, `desk`, which holds no
        // pool: a router that alone serves the networks makes no plane
        // (D-20261229-2348-3).
        let desk = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n";
        let seated: Vec<(String, Option<Seat>)> =
            crate::recommended::every(project, &[pair, pair, desk])
                .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)))
                .into_iter()
                .map(|config| {
                    let seat = config.sites_group.as_ref().map(|group| group.seat);
                    (config.name.value.to_string(), seat)
                })
                .collect();
        assert_eq!(
            seated,
            [
                ("gw-a".to_owned(), Some(Seat::Member)),
                ("gw-b".to_owned(), Some(Seat::Learner)),
                ("desk".to_owned(), None),
            ]
        );
    }

    /// A plane project of one site, `here`: `alpha` its router, which
    /// holds no pool, and `beta` the plane's machine behind it, as `beta`
    /// says.
    const LOST: &str = "name: plant\ndomain: plant.example.com\nsites:\n  - name: here\n    timezone: \
                        UTC\nnetworks:\n  - \
                        name: wan\n    internet: exposed\n  - name: lan\n    range: \
                        192.168.10.0/24\n    vlan: 10\n    dhcp: \
                        192.168.10.100-192.168.10.200\nmachines:\n  - \
                        name: alpha\n    instances: one\n  - name: beta\n    instances: one\nplane: \
                        beta\n";

    /// `alpha`'s file: a router of the LAN, with no pool.
    const ROUTER: &str = "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    \
                          role: consumer\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, \
                          149.112.112.112]\nvault:\n  unlock: passphrase\n";

    /// What [`LOST`]'s assembly says once seats are laid, `beta` as its file
    /// says, every choice it leaves out written as recommended: none where
    /// it is taken.
    fn lost(beta: &str) -> Option<String> {
        #[expect(
            clippy::needless_pass_by_value,
            reason = "the refusal handed over by `unwrap_or_else`, which passes it by value"
        )]
        fn said<T>(error: crate::error::Error) -> T {
            panic!("{}", atomos_error::said(&error))
        }
        let mut project = crate::project::read(crate::project::FILE, LOST).unwrap_or_else(said);
        let read = |project: &mut crate::project::Project| {
            let mut files: Vec<(usize, String, crate::project::ImageFile)> =
                [(0, "alpha", ROUTER), (1, "beta", beta)]
                    .into_iter()
                    .map(|(index, name, text)| {
                        let path = format!("{name}.atomos.yaml");
                        let file = crate::project::image(&path, text).unwrap_or_else(said);
                        (index, path, file)
                    })
                    .collect();
            crate::recommended::fill(project, crate::project::FILE, &mut files)
                .unwrap_or_else(said);
            files
        };
        let files = read(&mut project);
        let again = read(&mut project);
        let seating = super::seats(
            &project,
            &files
                .iter()
                .map(|(index, path, file)| (&project.machines[*index], path.as_str(), file))
                .collect::<Vec<_>>(),
        );
        let mut machines = crate::project::assemble_every(
            &project,
            crate::project::FILE,
            again
                .into_iter()
                .map(|(index, path, file)| (&project.machines[index], path, file))
                .collect(),
        )
        .unwrap_or_else(|error| {
            panic!(
                "assembled with the switch off: {}",
                atomos_error::said(&error)
            )
        });
        seated_as(
            (&project, crate::project::FILE),
            &seating,
            &mut machines,
            true,
        )
        .err()
        .map(|error| atomos_error::said(&error))
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table -- the site's
    /// machine that would hold its seat reached at a static address and
    /// with a pool, at an address handed out, and with no pool; the switch
    /// off and on. Oracle: the coordinator's ruling 1 on the review's
    /// decision 6 -- `validate` refuses, naming the site, once seats are
    /// laid.
    #[test]
    fn a_site_whose_seat_would_be_lost_is_refused_by_name_once_seats_are_laid() {
        let pooled = "networks:\n  - network: lan\npools:\n  - name: data\n    disks: 1\n    \
                      datasets:\n      - name: srv\n        path: /srv\n";
        // A static address and a pool: taken.
        assert_eq!(lost(pooled), None);
        // An address handed out: its seat would be lost.
        let handed = pooled.replace("network: lan\n", "network: lan\n    address: dhcp\n");
        let said = lost(&handed).expect("refused");
        assert!(
            said.contains(
                "the site here: beta, its member, is reached at no static address the other \
                 sites could name it by"
            ),
            "{said}"
        );
        assert!(said.contains("a seat of the sites' agreement group that would be lost"));
        // No pool on either: the site holds no seat at all.
        let said = lost("networks:\n  - network: lan\n").expect("refused");
        assert!(
            said.contains(
                "the site here: none of its machines that could hold a seat (alpha, beta) has a \
                 pool to keep the seat's state in"
            ),
            "{said}"
        );
    }
}
