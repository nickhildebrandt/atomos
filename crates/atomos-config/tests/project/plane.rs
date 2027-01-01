// SPDX-License-Identifier: Apache-2.0

//! The project's kind and its plane's place (roadmap M9.56): each test
//! traced to the decision it holds -- Q-511 (the plane, indivisible, one
//! per managed project, written), Q-621 (the boundary's list, a cluster
//! among it), D-20261229-2348-3 (a network served is no reason: a router
//! alone, or with the machines it serves, has no plane), D-20261231-0202
//! (nor a `WireGuard` access whose peers the project writes, on the owner's
//! Q-360), D-20261229-2152-16 (administrators are no reason: a second is
//! refused without a plane, never a trigger for one), Q-622 with
//! D-20261223-0828 (a desktop session first, then the perimeter, by facts)
//! and the coordinator's ruling of 2026-12-29 on Q-622 (the plane on one
//! named member of a router pair, never moved by itself: D-20261226-1644,
//! D-20261227-2253) -- its technique named.

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::project::placement::{self, Placement};
use atomos_config::project::plane::{self, Builds, Kind, Management, Trigger, Unmanaged};
use atomos_config::project::{self, Entry, ImageFile, Project};
use proptest::prelude::*;

use crate::common::administrators::admitting_two;
use crate::common::wireguard::VPN;

/// What a project's files can say that the boundary reads, each written
/// alone: Q-621's list of reasons, and the two facts D-20261229-2348-3 and
/// D-20261231-0202 took off it -- the oracle of the partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fact {
    /// `alpha` serves `lan`: no reason (D-20261229-2348-3).
    Network,
    /// `alpha` offers the service `web`.
    Service,
    /// `alpha` serves `vpn`, a `WireGuard` access, its end the network's
    /// provider, whose one peer, a phone, the project writes: no reason
    /// (D-20261231-0202).
    Tunnel,
    /// The site link `tun` joins `alpha` and `beta`.
    Link,
    /// A pool of `beta` holds its site's backups.
    Backups,
    /// The site `here` runs a cluster of `beta` alone.
    Cluster,
}

impl Fact {
    /// Each, in the order the derivation names them: the machines' in the
    /// project's order -- what each serves, then its services, then its
    /// pools -- and the project file's after, each site's cluster before
    /// the site links.
    const ALL: [Self; 6] = [
        Self::Network,
        Self::Tunnel,
        Self::Service,
        Self::Backups,
        Self::Cluster,
        Self::Link,
    ];

    /// The reason the derivation is to name for it, where it is one.
    fn trigger(self) -> Option<Trigger> {
        match self {
            Self::Network | Self::Tunnel => None,
            Self::Service => Some(Trigger::Service {
                machine: "alpha".to_owned(),
                service: "web".to_owned(),
            }),
            Self::Link => Some(Trigger::Link {
                link: "tun".to_owned(),
            }),
            Self::Backups => Some(Trigger::Backups {
                machine: "beta".to_owned(),
            }),
            Self::Cluster => Some(Trigger::Cluster {
                site: "here".to_owned(),
            }),
        }
    }

    /// Where in [`Self::ALL`] the facts are that are reasons.
    fn reasons() -> Vec<usize> {
        (0..Self::ALL.len())
            .filter(|at| Self::ALL[*at].trigger().is_some())
            .collect()
    }

    /// What `written` makes the project without a plane: managed by each
    /// reason among them, in order, or an image project where none is.
    fn kind_of(written: &[Self]) -> Kind {
        let triggers: Vec<Trigger> = written.iter().filter_map(|fact| fact.trigger()).collect();
        if triggers.is_empty() {
            Kind::Image
        } else {
            Kind::Managed(triggers)
        }
    }
}

/// The project file of three machines -- `alpha` and `beta`, single, and
/// the class `desks` -- with what `written` adds to it, and `plane` where
/// it writes one.
fn project_text(written: &[Fact], plane: Option<&str>) -> String {
    let mut text =
        "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n".to_owned();
    if written.contains(&Fact::Cluster) {
        text.push_str("    cluster:\n      machines: [beta]\n");
    }
    text.push_str(
        "networks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    range: \
         192.168.10.0/24\n",
    );
    if written.contains(&Fact::Tunnel) {
        text.push_str(VPN);
    }
    text.push_str(
        "machines:\n  - name: alpha\n    instances: one\n  - name: beta\n    instances: one\n  \
         - name: desks\n    instances: many\n",
    );
    if written.contains(&Fact::Link) {
        text.push_str("links:\n  - name: tun\n    between: [alpha, beta]\n    networks: [lan]\n");
    }
    if let Some(machine) = plane {
        writeln!(text, "plane: {machine}").expect("a string takes every write");
    }
    text
}

/// `alpha`'s, `beta`'s and `desks`' files with what `written` adds.
fn files_text(written: &[Fact]) -> [String; 3] {
    let mut alpha = "networks:\n  - network: wan\n".to_owned();
    if written.contains(&Fact::Network) {
        alpha.push_str("  - network: lan\n    role: provider\n");
    }
    if written.contains(&Fact::Tunnel) {
        alpha.push_str(ENDED);
    }
    if written.contains(&Fact::Service) {
        alpha.push_str(SERVICE);
    }
    let mut beta = "networks:\n  - network: lan\n".to_owned();
    if written.contains(&Fact::Backups) {
        beta.push_str(BACKUPS);
    }
    [alpha, beta, "desktop:\n  users: [ada]\n".to_owned()]
}

/// A service of a machine's own, `web`.
const SERVICE: &str =
    "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n";

/// A pool that holds its site's backups.
const BACKUPS: &str = "pools:\n  - name: data\n    disks: 2\n    holds: [backups]\n    datasets:\n      \
                       - name: srv\n        path: /srv\n";

/// The project and its machines' files, read as `atomos validate` reads
/// them, before anything is assembled.
struct Read {
    project: Project,
    files: Vec<(String, ImageFile)>,
}

impl Read {
    fn of(project_source: &str, files: &[String; 3]) -> Self {
        let [alpha, beta, desks] = files;
        Self::named(
            project_source,
            &[("alpha", alpha), ("beta", beta), ("desks", desks)],
        )
    }

    /// The project `project_source`, each of whose machines is read from
    /// its file's text in `files`, by the file's name without
    /// `.atomos.yaml` -- a router pair's two members from the one file --
    /// and an empty file where `files` names none.
    fn named(project_source: &str, files: &[(&str, &String)]) -> Self {
        let project = project::read(project::FILE, project_source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files = project
            .machines
            .iter()
            .map(|entry| {
                let path = entry.file();
                let text = files
                    .iter()
                    .find(|(name, _)| path.strip_suffix(".atomos.yaml") == Some(*name))
                    .map_or("", |(_, text)| text.as_str());
                let file = project::image(&path, text)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                (path, file)
            })
            .collect();
        Self { project, files }
    }

    fn written(written: &[Fact], plane: Option<&str>) -> Self {
        Self::of(&project_text(written, plane), &files_text(written))
    }

    fn files(&self) -> Vec<(&Entry, &str, &ImageFile)> {
        self.project
            .machines
            .iter()
            .zip(&self.files)
            .map(|(entry, (path, file))| (entry, path.as_str(), file))
            .collect()
    }

    fn kind(&self) -> Kind {
        plane::kind(&self.project, &self.files())
    }

    fn triggers(&self) -> Vec<Trigger> {
        plane::triggers(&self.project, &self.files())
    }
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn each_reason_alone_makes_a_project_managed_and_none_leaves_an_image_project() {
    // Partition over Q-621's list as D-20261229-2348-3 and D-20261231-0202
    // left it: each class alone -- a cluster's among them, "a cluster always
    // has a plane" --, a network served and a WireGuard access whose peers
    // the project writes, which are none of them, and the empty class.
    // Oracle: the decisions' lists.
    assert_eq!(Read::written(&[], None).kind(), Kind::Image);
    for written in Fact::ALL {
        assert_eq!(
            Read::written(&[written], None).kind(),
            Fact::kind_of(&[written]),
            "{written:?}"
        );
    }
    assert_eq!(Read::written(&[Fact::Network], None).kind(), Kind::Image);
    assert_eq!(Read::written(&[Fact::Tunnel], None).kind(), Kind::Image);
    assert_eq!(
        Read::written(&[Fact::Cluster], None).kind(),
        Kind::Managed(vec![Trigger::Cluster {
            site: "here".to_owned()
        }])
    );
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_plane_written_makes_a_project_managed_with_no_other_reason() {
    // Q-511: no plane of an image project can be written -- the move is
    // up-only, and writing the plane is it.
    assert_eq!(
        Read::written(&[], Some("beta")).kind(),
        Kind::Managed(Vec::new())
    );
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn administrators_however_many_never_make_a_project_managed() {
    // D-20261229-2152-16: a project without a plane has one administrator,
    // and a second is refused where every machine is assembled
    // (`administration::beyond_the_one`), never made a reason for a plane:
    // the kind reads no count. Partition: none, one admitted owner, two
    // admitted owners, and two of whom one asked and is not admitted.
    let none = project_text(&[], None);
    let one = crate::common::administrators::admitted(&none);
    let two = format!("{none}{}", admitting_two());
    let (first, rest) = two
        .split_once("  - name: second")
        .expect("the second entry");
    let second = rest
        .split_once("    admitted:")
        .map(|(entry, _)| entry)
        .expect("its admission");
    let asked = format!(
        "{first}  - name: second{}",
        second.replace("    rights:\n      - right: full\n", "")
    );
    for (source, admitted) in [(none, 0), (one, 1), (two, 2), (asked, 1)] {
        let read = Read::of(&source, &files_text(&[]));
        assert_eq!(
            read.project
                .administrators
                .iter()
                .filter(|entry| entry.admitted.is_some())
                .count(),
            admitted
        );
        assert_eq!(read.kind(), Kind::Image, "{admitted} admitted");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-10. Technique: property. Oracle: specification.
    #[test]
    fn a_project_is_managed_exactly_when_a_reason_is_written(
        chosen in proptest::collection::vec(any::<bool>(), Fact::ALL.len()),
    ) {
        // Property over every combination: the kind is the disjunction of
        // the reasons, a network served none of them, and each reason
        // written is named once, in order.
        let written: Vec<Fact> = Fact::ALL
            .iter()
            .zip(&chosen)
            .filter_map(|(written, chosen)| chosen.then_some(*written))
            .collect();
        prop_assert_eq!(Read::written(&written, None).kind(), Fact::kind_of(&written));
    }

    /// Verifies: REQ-PLANE-10. Technique: metamorphic. Oracle: specification.
    #[test]
    fn adding_a_reason_manages_an_image_project_and_taking_the_last_away_unmanages_it(
        chosen in proptest::collection::vec(any::<bool>(), Fact::ALL.len()),
        added in proptest::sample::select(Fact::reasons()),
        order in Just((0..Fact::ALL.len()).collect::<Vec<usize>>()).prop_shuffle(),
    ) {
        // Metamorphic: whatever a project writes, a reason added to it
        // makes it managed; taken away one at a time, in any order, what
        // it writes leaves it managed while a reason is left, by exactly
        // those left, and an image project once none is -- a network
        // served and a WireGuard access of written peers left or not.
        // `added` is never either, which are no reasons
        // (D-20261229-2348-3, D-20261231-0202).
        prop_assert!(Fact::ALL[added].trigger().is_some());
        let mut left: Vec<usize> = (0..Fact::ALL.len())
            .filter(|at| chosen[*at] || *at == added)
            .collect();
        let of = |left: &[usize]| -> Vec<Fact> {
            left.iter().map(|at| Fact::ALL[*at]).collect()
        };
        prop_assert!(matches!(Read::written(&of(&left), None).kind(), Kind::Managed(_)));
        let taking: Vec<usize> = order.into_iter().filter(|at| left.contains(at)).collect();
        for taken in taking {
            left.retain(|at| *at != taken);
            prop_assert_eq!(Read::written(&of(&left), None).kind(), Fact::kind_of(&of(&left)));
        }
    }

    /// Verifies: REQ-PLANE-10. Technique: metamorphic. Oracle: specification.
    #[test]
    fn adding_a_client_machine_never_adds_a_trigger(
        chosen in proptest::collection::vec(any::<bool>(), Fact::ALL.len()),
        clients in proptest::collection::vec(any::<bool>(), 1..4),
    ) {
        // Metamorphic (D-20261229-2348-3): machines the project's networks
        // serve -- each a single machine or a class, on `lan` -- added to
        // whatever the project writes leave its triggers as they were, so
        // a home of a router and its laptops is what its router is.
        let written: Vec<Fact> = Fact::ALL
            .iter()
            .zip(&chosen)
            .filter_map(|(written, chosen)| chosen.then_some(*written))
            .collect();
        let before = Read::written(&written, None);
        let mut source = project_text(&written, None);
        let mut machines = String::new();
        for (at, single) in clients.iter().enumerate() {
            let instances = if *single { "one" } else { "many" };
            writeln!(machines, "  - name: client{at}\n    instances: {instances}")
                .expect("a string takes every write");
        }
        source = source.replacen(
            "    instances: many\n",
            &format!("    instances: many\n{machines}"),
            1,
        );
        let [alpha, beta, desks] = files_text(&written);
        let client = "networks:\n  - network: lan\n".to_owned();
        let mut files = vec![("alpha", &alpha), ("beta", &beta), ("desks", &desks)];
        let names: Vec<String> = (0..clients.len()).map(|at| format!("client{at}")).collect();
        files.extend(names.iter().map(|name| (name.as_str(), &client)));
        let after = Read::named(&source, &files);
        prop_assert_eq!(after.project.machines.len(), 3 + clients.len());
        prop_assert_eq!(after.triggers(), before.triggers());
        prop_assert_eq!(after.kind(), Fact::kind_of(&written));
    }
}

/// What a test writes into a home of [`home_text`]: lines under its site,
/// into its networks, into its machines and after them.
#[derive(Clone, Copy, Default)]
struct Added<'a> {
    site: &'a str,
    networks: &'a str,
    machines: &'a str,
    after: &'a str,
}

/// A home's project file: its router `gw` -- a single machine, or a
/// router pair where `pair` -- serving `lan` behind `wan`, which the
/// internet reaches; a single machine on `lan` for each of `laptops`; and
/// what `added` writes.
fn home_text(pair: bool, laptops: &[&str], added: Added<'_>) -> String {
    let instances = if pair { "pair" } else { "one" };
    let mut text = format!(
        "name: home\nsites:\n  - name: here\n    timezone: UTC\n    people: 2\n{}networks:\n  - \
         name: wan\n    internet: exposed\n  - name: lan\n    range: 192.168.1.0/24\n{}\
         machines:\n  - name: gw\n    instances: {instances}\n",
        added.site, added.networks
    );
    for laptop in laptops {
        writeln!(text, "  - name: {laptop}\n    instances: one")
            .expect("a string takes every write");
    }
    text.push_str(added.machines);
    text.push_str(added.after);
    text
}

/// The router's file: `lan` served behind `wan`, with what `served` adds
/// to its networks and `rest` after them.
fn router_text(served: &str, rest: &str) -> String {
    format!("networks:\n  - network: wan\n  - network: lan\n    role: provider\n{served}{rest}")
}

/// A laptop's file: on `lan`, with a desktop session.
const LAPTOP: &str = "networks:\n  - network: lan\ndesktop:\n  users: [ada]\n";

/// The home of [`home_text`], its router's file [`router_text`]'s and every
/// other machine's [`LAPTOP`].
fn router_home(pair: bool, laptops: &[&str], added: Added<'_>, router: (&str, &str)) -> Read {
    let router = router_text(router.0, router.1);
    let laptop = LAPTOP.to_owned();
    let mut files = vec![("gw", &router)];
    files.extend(laptops.iter().map(|name| (*name, &laptop)));
    Read::named(&home_text(pair, laptops, added), &files)
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_router_alone_with_its_laptops_or_paired_needs_no_plane() {
    // D-20261229-2348-3, on the owner's words of 2026-12-29 21:52: a
    // router alone is a project without a plane, and so are the coldstart
    // study's walks V2 and V3, a router and the laptops it serves -- and a
    // router pair, which is one machine to the project. Partition: alone,
    // with two laptops, paired, paired with a laptop.
    for (pair, laptops) in [
        (false, &[][..]),
        (false, &["laptop-a", "laptop-b"][..]),
        (true, &[][..]),
        (true, &["laptop-a"][..]),
    ] {
        let read = router_home(pair, laptops, Added::default(), ("", ""));
        assert!(
            read.files
                .iter()
                .any(|(_, file)| file.networks.iter().any(project::Attachment::provides))
        );
        assert_eq!(read.triggers(), [], "pair {pair}, {laptops:?}");
        assert_eq!(read.kind(), Kind::Image, "pair {pair}, {laptops:?}");
        assert_eq!(
            plane::managed(&read.project, &read.files()),
            vec![Management::Image(Unmanaged::Untriggered); read.files.len()]
        );
    }
}

/// What a machine's file adds to its networks to end [`VPN`]: it provides
/// the network.
const ENDED: &str = "  - network: vpn\n    role: provider\n";

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_router_ending_a_wireguard_access_of_written_peers_needs_no_plane() {
    // D-20261231-0202, on the owner's Q-360 (static WireGuard connections
    // are infrastructure, runtime profiles the way in from outside): the
    // home's router ending `vpn`, whose one peer the project writes, is no
    // reason, alone, with its laptops and paired -- its pair's one file
    // read as one machine's before the files are assembled, where an access
    // on a pair is refused (`pair.rs`). The breaker of the reading:
    // `triggers` reading a reason from a network's written peers names it
    // here, and this is red.
    let tunnel = Added {
        networks: VPN,
        ..Added::default()
    };
    for (pair, laptops) in [
        (false, &[][..]),
        (false, &["laptop-a", "laptop-b"][..]),
        (true, &[][..]),
    ] {
        let read = router_home(pair, laptops, tunnel, (ENDED, ""));
        assert!(
            read.project
                .network("vpn")
                .is_some_and(|vpn| vpn.wireguard.is_some())
        );
        assert_eq!(read.triggers(), [], "pair {pair}, {laptops:?}");
        assert_eq!(read.kind(), Kind::Image, "pair {pair}, {laptops:?}");
    }
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_router_with_a_service_a_link_a_backup_pool_or_a_cluster_needs_its_plane() {
    // The breakers of the router's partition: each reason left standing,
    // written on the same home's router alone, is its one trigger -- named
    // by the machine it is on, or by its site -- and the networks it serves
    // add none beside it. Its cluster, the router its one server, is Q-621's
    // last reason: "a cluster always has a plane".
    let gw = || "gw".to_owned();
    let link = Added {
        machines: "  - name: far\n    instances: one\n",
        after: "links:\n  - name: tun\n    between: [gw, far]\n    networks: [lan]\n",
        ..Added::default()
    };
    let cluster = Added {
        site: "    cluster:\n      machines: [gw]\n",
        ..Added::default()
    };
    for (added, router, trigger) in [
        (
            Added::default(),
            ("", SERVICE),
            Trigger::Service {
                machine: gw(),
                service: "web".to_owned(),
            },
        ),
        (
            link,
            ("", ""),
            Trigger::Link {
                link: "tun".to_owned(),
            },
        ),
        (
            Added::default(),
            ("", BACKUPS),
            Trigger::Backups { machine: gw() },
        ),
        (
            cluster,
            ("", ""),
            Trigger::Cluster {
                site: "here".to_owned(),
            },
        ),
    ] {
        for laptops in [&[][..], &["laptop-a", "laptop-b"][..]] {
            let read = router_home(false, laptops, added, router);
            assert_eq!(
                read.triggers(),
                std::slice::from_ref(&trigger),
                "{laptops:?}"
            );
            assert_eq!(read.kind(), Kind::Managed(vec![trigger.clone()]));
        }
    }
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn each_site_s_cluster_is_one_reason_named_by_its_site_in_the_order_of_sites() {
    // Q-621 per site (decision 0148: one cluster per site at most, never
    // across sites, Q-361): two sites, each its own cluster of one, are two
    // reasons in the order the project writes its sites, after what its
    // machines provide; a site without one is none.
    let source = "name: plant\nsites:\n  - name: north\n    timezone: UTC\n    people: 3\n    \
                  cluster:\n      machines: [beta]\n  - name: middle\n    timezone: UTC\n    \
                  people: 1\n  - name: south\n    timezone: UTC\n    people: 3\n    cluster:\n      \
                  machines: [alpha]\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n\
                  machines:\n  - name: alpha\n    site: south\n    instances: one\n  - name: \
                  beta\n    site: north\n    instances: one\n";
    let alpha = format!("networks:\n  - network: lan\n{SERVICE}");
    let beta = "networks:\n  - network: lan\n".to_owned();
    let read = Read::named(source, &[("alpha", &alpha), ("beta", &beta)]);
    assert_eq!(
        read.triggers(),
        [
            Trigger::Service {
                machine: "alpha".to_owned(),
                service: "web".to_owned(),
            },
            Trigger::Cluster {
                site: "north".to_owned(),
            },
            Trigger::Cluster {
                site: "south".to_owned(),
            },
        ]
    );
}

/// Verifies: REQ-PLANE-17. Technique: partition. Oracle: specification.
#[test]
fn each_reason_is_said_as_the_refusal_of_a_missing_plane_names_it() {
    // The refusal names every reason in these words: one for each kind of
    // reason, a cluster by its site.
    let said: Vec<String> = [
        Trigger::Service {
            machine: "gw".to_owned(),
            service: "web".to_owned(),
        },
        Trigger::Link {
            link: "tun".to_owned(),
        },
        Trigger::Backups {
            machine: "gw".to_owned(),
        },
        Trigger::Cluster {
            site: "here".to_owned(),
        },
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "gw offers the service web",
            "the site link tun joins two machines",
            "gw holds its site's backups",
            "the site here runs a Kubernetes cluster",
        ]
    );
}

/// A project of [`project_text`]'s with `accesses` more `WireGuard`
/// accesses: each a network of its own, `vpn<n>`, ended by `alpha` or
/// `beta`, and as many peers as its count, each written with its address
/// and its key -- the files of [`files_text`] with each machine's accesses
/// among its networks.
fn with_accesses(written: &[Fact], accesses: &[(bool, u8)]) -> Read {
    let mut networks = String::new();
    let mut ended = [String::new(), String::new()];
    for (at, (by_alpha, peers)) in accesses.iter().enumerate() {
        writeln!(
            networks,
            "  - name: vpn{at}\n    range: 10.{at}.0.0/24\n    vpn:\n      peers:"
        )
        .expect("a string takes every write");
        for peer in 0..*peers {
            let host = u16::from(peer) + 2;
            // A public key of each device's own, as the project writes one
            // (D-20261229-2152-19): 32 bytes in base64, its first two bytes'
            // letters the access's and the device's.
            let access = char::from(b'A' + u8::try_from(at).expect("four accesses at most"));
            let device = char::from(b'A' + peer);
            writeln!(
                networks,
                "        - name: device{peer}\n          address: 10.{at}.0.{host}\n          \
                 key: {access}{device}ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
            )
            .expect("a string takes every write");
        }
        writeln!(
            ended[usize::from(!*by_alpha)],
            "  - network: vpn{at}\n    role: provider"
        )
        .expect("a string takes every write");
    }
    let source =
        project_text(written, None).replacen("machines:\n", &format!("{networks}machines:\n"), 1);
    let [alpha, beta, desks] = files_text(written);
    let [to_alpha, to_beta] = &ended;
    let among =
        |file: &str, lines: &str| file.replacen("networks:\n", &format!("networks:\n{lines}"), 1);
    Read::of(
        &source,
        &[among(&alpha, to_alpha), among(&beta, to_beta), desks],
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-10. Technique: metamorphic. Oracle: specification.
    #[test]
    fn wireguard_accesses_of_written_peers_never_add_a_trigger(
        chosen in proptest::collection::vec(any::<bool>(), Fact::ALL.len()),
        accesses in proptest::collection::vec((any::<bool>(), 1..4_u8), 1..4),
    ) {
        // Metamorphic (D-20261231-0202): WireGuard accesses -- any number,
        // each ended by either single machine, its peers any number, every
        // one written in the project -- added to whatever the project writes
        // leave its triggers as they were: an image project stays one, a
        // managed one is managed by the same reasons.
        let written: Vec<Fact> = Fact::ALL
            .iter()
            .zip(&chosen)
            .filter_map(|(written, chosen)| chosen.then_some(*written))
            .collect();
        let before = Read::written(&written, None);
        let after = with_accesses(&written, &accesses);
        prop_assert_eq!(
            after.project.networks.iter().filter(|network| network.wireguard.is_some()).count(),
            accesses.len() + usize::from(written.contains(&Fact::Tunnel))
        );
        prop_assert_eq!(after.triggers(), before.triggers());
        prop_assert_eq!(after.kind(), Fact::kind_of(&written));
    }
}

/// A project of single machines, each by its name with its file, and a
/// class `desks` -- what the placement model chooses among.
fn placing(machines: &[(&str, &str)]) -> Read {
    placing_on(machines, None)
}

/// [`placing`], its plane on `plane` where it writes one.
fn placing_on(machines: &[(&str, &str)], plane: Option<&str>) -> Read {
    let mut text = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n\
                    networks:\n  - name: wan\n    internet: exposed\n  - name: up\n    internet: \
                    outbound\n  - name: lan\n    range: 192.168.10.0/24\nmachines:\n"
        .to_owned();
    for (name, _) in machines {
        writeln!(text, "  - name: {name}\n    instances: one").expect("a string takes every write");
    }
    text.push_str("  - name: desks\n    instances: many\n");
    if let Some(machine) = plane {
        writeln!(text, "plane: {machine}").expect("a string takes every write");
    }
    let project = project::read(project::FILE, &text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut files: Vec<(String, ImageFile)> = machines
        .iter()
        .map(|(name, source)| {
            let path = format!("{name}.atomos.yaml");
            let file = project::image(&path, source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (path, file)
        })
        .collect();
    files.push((
        "desks.atomos.yaml".to_owned(),
        project::image("desks.atomos.yaml", "").expect("empty"),
    ));
    Read { project, files }
}

const ROUTER: &str = "networks:\n  - network: wan\n  - network: lan\n    role: provider\n";
const EXPOSED: &str = "networks:\n  - network: wan\n";
const BEHIND: &str = "networks:\n  - network: lan\n";
const MIRRORED: &str = "networks:\n  - network: lan\npools:\n  - name: data\n    disks: 2\n    \
                        datasets:\n      - name: srv\n        path: /srv\n";
const SLEEPS: &str = "networks:\n  - network: lan\nsleep: allowed\n";
const NEVER: &str = "networks:\n  - network: lan\nsleep: never\n";
const DESK: &str = "networks:\n  - network: lan\ndesktop:\n  users: [ada]\n";

fn best(machines: &[(&str, &str)]) -> Option<String> {
    let read = placing(machines);
    placement::best(&read.project, &read.files(), Placement::Plane, None)
}

/// Verifies: REQ-PLANE-12. Technique: partition. Oracle: specification.
#[test]
fn among_machines_with_no_desktop_session_the_plane_goes_off_the_perimeter() {
    // Partition of the model's second fact (the perimeter known by facts,
    // never by kinds of machine: D-20261223-0828): between machines with
    // no desktop session, serving a network and being reached from the
    // internet each put a machine behind one that is neither, whatever
    // else the first has.
    assert_eq!(
        best(&[("gw", ROUTER), ("nas", SLEEPS)]).as_deref(),
        Some("nas")
    );
    assert_eq!(
        best(&[("edge", EXPOSED), ("inside", BEHIND)]).as_deref(),
        Some("inside")
    );
    // A way out the internet does not reach into is no perimeter.
    let outbound = "networks:\n  - network: up\n";
    assert_eq!(
        best(&[("out", outbound), ("inside", MIRRORED)]).as_deref(),
        Some("inside")
    );
    assert_eq!(
        best(&[("out", outbound), ("inside", BEHIND)]).as_deref(),
        Some("out"),
        "equal facts: the first listed"
    );
    // Where every machine is on the perimeter, the plane goes there all the
    // same (Q-622: a router may host it).
    assert_eq!(best(&[("gw", ROUTER)]).as_deref(), Some("gw"));
}

/// Verifies: REQ-PLANE-12. Technique: decision-table. Oracle: specification.
#[test]
fn a_desktop_session_then_an_unmirrored_pool_then_sleep_count_against_a_machine() {
    // The model's order, each fact the decider between two machines equal
    // in the ones before it (Q-622: not on a desktop; redundant pool; never
    // sleeps), and the project's order among equals.
    assert_eq!(
        best(&[("desk", DESK), ("plain", SLEEPS)]).as_deref(),
        Some("plain")
    );
    // A desktop session counts first, the perimeter after it (Q-622: "only
    // a desktop should not carry them"): a router, or a machine the
    // internet reaches, before the laptop behind it -- the old order, the
    // perimeter first, put the plane on the laptop.
    assert_eq!(
        best(&[("desk", DESK), ("gw", ROUTER)]).as_deref(),
        Some("gw")
    );
    assert_eq!(
        best(&[("desk", DESK), ("edge", EXPOSED)]).as_deref(),
        Some("edge")
    );
    // Among machines that all carry a desktop session, the perimeter
    // decides again.
    let exposed_desk = "networks:\n  - network: wan\ndesktop:\n  users: [ada]\n";
    assert_eq!(
        best(&[("out", exposed_desk), ("desk", DESK)]).as_deref(),
        Some("desk")
    );
    assert_eq!(
        best(&[("plain", BEHIND), ("mirrored", MIRRORED)]).as_deref(),
        Some("mirrored")
    );
    assert_eq!(
        best(&[("sleepy", SLEEPS), ("awake", NEVER)]).as_deref(),
        Some("awake")
    );
    assert_eq!(
        best(&[("one", NEVER), ("two", NEVER)]).as_deref(),
        Some("one")
    );
    // A class runs no plane: with no single machine, nothing is placed.
    assert_eq!(best(&[]), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-12. Technique: metamorphic. Oracle: specification.
    #[test]
    fn renaming_the_machines_moves_the_choice_with_its_facts(
        facts in proptest::collection::vec(0..6_usize, 1..5),
    ) {
        // Metamorphic: the model reads facts, never names -- the same files
        // under other names choose the machine at the same place.
        let sources = [ROUTER, EXPOSED, BEHIND, MIRRORED, SLEEPS, DESK];
        let named = |prefix: &str| -> Vec<(String, &str)> {
            facts
                .iter()
                .enumerate()
                .map(|(index, fact)| (format!("{prefix}{index}"), sources[*fact]))
                .collect()
        };
        let place = |prefix: &str| {
            let machines = named(prefix);
            let borrowed: Vec<(&str, &str)> =
                machines.iter().map(|(name, source)| (name.as_str(), *source)).collect();
            best(&borrowed).and_then(|name| name.strip_prefix(prefix).map(str::to_owned))
        };
        prop_assert_eq!(place("m"), place("x"));
    }
}

/// Verifies: REQ-PLANE-10. Technique: state-transition. Oracle: specification.
#[test]
fn every_machine_is_told_what_it_is_to_the_plane() {
    // State: Q-511's states, and only them -- the plane's machine, its
    // consumers, or an image project's machines; no plane of an image
    // project is representable.
    let managed = Read::written(&[Fact::Network], Some("beta"));
    assert_eq!(
        plane::managed(&managed.project, &managed.files()),
        [
            Management::Consumer {
                plane: "beta".to_owned()
            },
            Management::Plane {
                perimeter: None,
                builds: Some(Builds::ByAnAdministrator),
            },
            Management::Consumer {
                plane: "beta".to_owned()
            },
        ]
    );
    let image = Read::written(&[], None);
    assert_eq!(
        plane::managed(&image.project, &image.files()),
        vec![Management::Image(Unmanaged::Untriggered); 3]
    );
}

/// Verifies: REQ-PLANE-13. Technique: partition. Oracle: specification.
#[test]
fn a_plane_on_the_perimeter_where_another_machine_is_not_says_which() {
    // The perimeter by facts: `alpha` is reached from the internet and
    // serves `lan`; `beta` is neither -- the plane on `alpha` is told so,
    // on `beta` nothing is.
    let read = Read::written(&[Fact::Network], Some("alpha"));
    let said = plane::managed(&read.project, &read.files());
    let Management::Plane {
        perimeter: Some(perimeter),
        ..
    } = &said[0]
    else {
        panic!("{said:?}");
    };
    assert_eq!(perimeter.instead, "beta");
    assert_eq!(
        perimeter.why,
        ["the internet reaches it on wan", "it serves lan"]
    );
    // Where no machine stands off the perimeter, the plane's machine is as
    // good as any.
    let alone = placing_on(&[("gw", ROUTER)], Some("gw"));
    assert_eq!(
        plane::managed(&alone.project, &alone.files())[0],
        Management::Plane {
            perimeter: None,
            builds: Some(Builds::ByAnAdministrator),
        }
    );
    // Nor where every machine off it has a desktop session (Q-622 first):
    // a router and the laptop it serves, and a machine the internet reaches
    // that has a desktop session itself, beside another behind it.
    for (machines, plane) in [
        (&[("gw", ROUTER), ("desk", DESK)][..], "gw"),
        (
            &[
                (
                    "out",
                    "networks:\n  - network: wan\ndesktop:\n  users: [ada]\n",
                ),
                ("desk", DESK),
            ][..],
            "out",
        ),
    ] {
        let read = placing_on(machines, Some(plane));
        assert_eq!(
            plane::managed(&read.project, &read.files())[0],
            Management::Plane {
                perimeter: None,
                builds: Some(Builds::ByAnAdministrator),
            },
            "{machines:?}"
        );
    }
    // A machine with no desktop session behind the router, beside the
    // laptop, is the one named.
    let read = placing_on(
        &[("gw", ROUTER), ("desk", DESK), ("nas", BEHIND)],
        Some("gw"),
    );
    let Management::Plane {
        perimeter: Some(perimeter),
        ..
    } = &plane::managed(&read.project, &read.files())[0]
    else {
        panic!("not said");
    };
    assert_eq!(perimeter.instead, "nas");
}

/// The refusal of `source` as a project file, as a person reads it.
fn read_refused(source: &str) -> String {
    match project::read(project::FILE, source) {
        Err(error) => atomos_error::said(&error),
        Ok(_) => panic!("{source}: accepted"),
    }
}

/// Verifies: REQ-PLANE-11. Technique: partition. Oracle: specification.
#[test]
fn the_plane_names_a_single_machine_or_one_member_of_a_pair() {
    // Partition of what `plane` may name: a single machine and either
    // member of a router pair by its own name are read; an unknown name --
    // a third member among them --, a class and the pair by its own name
    // are refused at the line, the pair's refusal naming both members.
    let paired = |plane: &str| {
        project_text(&[], Some(plane)).replace(
            "  - name: desks\n    instances: many\n",
            "  - name: pair\n    instances: pair\n",
        )
    };
    assert!(project::read(project::FILE, &project_text(&[], Some("alpha"))).is_ok());
    for member in ["pair-a", "pair-b"] {
        let read = project::read(project::FILE, &paired(member))
            .unwrap_or_else(|error| panic!("{member}: {}", atomos_error::said(&error)));
        assert_eq!(
            read.plane.as_ref().map(|plane| plane.value.as_str()),
            Some(member)
        );
    }
    for unknown in [
        read_refused(&project_text(&[], Some("gamma"))),
        read_refused(&paired("pair-c")),
    ] {
        assert!(
            unknown.contains("plane: a machine the project does not have"),
            "{unknown}"
        );
    }
    let class = read_refused(&project_text(&[], Some("desks")));
    assert!(
        class.contains("a class as the plane's machine")
            && class.contains(
                "expected: a single machine, `instances: one`, or one member of a router pair"
            ),
        "{class}"
    );
    let pair = read_refused(&paired("pair"));
    assert!(
        pair.contains("a router pair as the plane's machine")
            && pair.contains("expected: one member of the pair, pair-a or pair-b")
            && pair.contains("the plane runs on one member of the pair: name it, pair-a or pair-b"),
        "{pair}"
    );
}

/// Verifies: REQ-PLANE-11. Technique: partition. Oracle: specification.
#[test]
fn nothing_of_the_plane_is_switched_off_listed_or_written_twice() {
    // Q-511, indivisible: `plane` is one field naming one machine, so a
    // component's switch, the plane's data or a list of machines where its
    // name goes is no name, and a second plane is a key written twice --
    // each refused by the reader at its line.
    let base = project_text(&[], None);
    for beneath in [
        "plane:\n  grafana: false\n",
        "plane:\n  data: /srv/plane\n",
        "plane:\n  machine: alpha\n",
    ] {
        let said = read_refused(&format!("{base}{beneath}"));
        assert!(
            said.contains("expected a single value here, and found `key: value` lines"),
            "{beneath}: {said}"
        );
    }
    let twice = read_refused(&format!("{base}plane: alpha\nplane: beta\n"));
    assert!(
        twice.contains("a key is written twice in one table"),
        "{twice}"
    );
    let list = read_refused(&format!("{base}plane: [alpha, beta]\n"));
    assert!(
        list.contains("expected a single value here, and found a list"),
        "{list}"
    );
}

/// Every machine of `written`'s project assembled from `files`, its choices
/// not filled: what `atomos validate` says.
fn assembled_files(project_source: &str, files: &[String; 3]) -> Result<Vec<String>, Error> {
    let read = Read::of(project_source, files);
    let files = read
        .project
        .machines
        .iter()
        .zip(read.files)
        .map(|(entry, (path, file))| (entry, path, file))
        .collect();
    project::assemble_every(&read.project, project::FILE, files)
        .map(|assembled| assembled.into_iter().map(|(_, path, _)| path).collect())
}

/// Verifies: REQ-PLANE-17. Technique: partition. Oracle: specification.
#[test]
fn a_managed_project_without_its_plane_is_refused_naming_why_and_where() {
    // Q-621: "validate enforces it" -- the refusal names every reason and
    // the machine the model chooses, with the line to copy.
    let written = [Fact::Service, Fact::Backups];
    let refusal =
        assembled_files(&project_text(&written, None), &files_text(&written)).expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(said.contains("`plane` is not written"), "{said}");
    assert!(
        said.contains("alpha offers the service web; beta holds its site's backups"),
        "{said}"
    );
    assert!(said.contains("  | plane: beta  # where"), "{said}");
    assert!(said.contains("beta suits it best"), "{said}");
}

/// Verifies: REQ-PLANE-17. Technique: boundary-value. Oracle: specification.
#[test]
fn a_managed_project_of_classes_alone_has_no_machine_for_its_plane() {
    // Boundary: no single machine at all -- refused, the remedy a single
    // machine; nothing is recommended where nothing can run it.
    let source = project_text(&[], None).replace(
        "  - name: alpha\n    instances: one\n  - name: beta\n    instances: one\n",
        "",
    );
    let project = project::read(project::FILE, &source).expect("reads");
    // The class offers a service of its own: the one reason it is managed.
    let desks = project::image(
        "desks.atomos.yaml",
        "desktop:\n  users: [ada]\nservices:\n  - name: web\n    package: nginx\n    command: \
         [/usr/sbin/nginx]\n",
    )
    .expect("read");
    let refusal = project::assemble_every(
        &project,
        project::FILE,
        vec![(&project.machines[0], "desks.atomos.yaml".to_owned(), desks)],
    )
    .expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(
        said.contains("a managed project with no single machine to run its plane"),
        "{said}"
    );
}

/// Verifies: REQ-PLANE-19. Technique: partition. Oracle: specification.
#[test]
fn the_plane_s_machine_never_sleeps_and_says_so_where_it_is_written() {
    // The plane provides to the project: its machine never sleeps, which
    // follows -- `sleep` written there is refused as said already.
    let source = project_text(&[], Some("beta"));
    let [alpha, beta, desks] = files_text(&[]);
    let refusal = assembled_files(&source, &[alpha, format!("{beta}sleep: allowed\n"), desks])
        .expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(
        said.contains("it runs the project's Management Plane"),
        "{said}"
    );
    // A plane only recommended leaves a written `sleep` standing: the
    // refusal is the plane's, recommending the machine all the same and
    // saying that its `sleep` goes with it.
    let source = project_text(&[Fact::Service], None);
    let [alpha, beta, desks] = files_text(&[Fact::Service]);
    let Err(Error::Unwritten(unwritten)) =
        assembled_files(&source, &[alpha, format!("{beta}sleep: allowed\n"), desks])
    else {
        panic!("refused otherwise");
    };
    let fields: Vec<(&str, Option<&str>)> = unwritten
        .missing
        .iter()
        .filter(|missing| {
            missing.field == "plane"
                || (missing.field == "sleep" && missing.path == "beta.atomos.yaml")
        })
        .map(|missing| (missing.field.as_str(), missing.recommended.as_deref()))
        .collect();
    assert_eq!(fields, [("plane", Some("beta"))]);
    let plane = unwritten
        .missing
        .iter()
        .find(|missing| missing.field == "plane")
        .expect("the plane's");
    assert!(
        plane
            .why
            .contains("it writes `sleep: allowed`, which goes once the plane is written there"),
        "{}",
        plane.why
    );
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_machine_of_no_project_is_never_managed_whatever_it_provides() {
    // A machine's file with no project beside it has no file to write a
    // plane in, and a plane is chosen in writing (Q-511): it is an image
    // project's machine whether it provides a service, a network or
    // nothing, asked no plane and sleeping where it writes so.
    let chosen = "target: installation\nkeyboard: us\nlocale: C.UTF-8\n";
    let alone = |text: &str| {
        project::alone("web.atomos.yaml", "web", text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let serving = alone(&format!(
        "{chosen}services:\n  - name: web\n    package: nginx\n    command: \
         [/usr/sbin/nginx]\n"
    ));
    assert_eq!(serving.management, Management::Image(Unmanaged::Alone));
    assert_eq!(
        alone(&format!("{chosen}sleep: allowed\n")).management,
        Management::Image(Unmanaged::Alone)
    );
    // atomos's own reading of such a file, every choice it leaves out
    // written as recommended, writes no plane either.
    let recommended = atomos_config::recommended::alone(
        "web.atomos.yaml",
        "web",
        "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(recommended.management, Management::Image(Unmanaged::Alone));
    // The same file in a project a person wrote is managed, and its plane
    // asked for.
    let file = project::image(
        "web.atomos.yaml",
        "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n",
    )
    .expect("read");
    let lone = project::lone("web").expect("read");
    assert_eq!(
        plane::kind(&lone, &[(&lone.machines[0], "web.atomos.yaml", &file)]),
        Kind::Image
    );
    let written = project::read(project::FILE, &project::alone_s("web")).expect("read");
    assert!(matches!(
        plane::kind(
            &written,
            &[(&written.machines[0], "web.atomos.yaml", &file)]
        ),
        Kind::Managed(_)
    ));
}

// The plane on a router pair's member (the coordinator's ruling of
// 2026-12-29 on Q-622, decisions-r7 item 7): one member named, its partner
// a consumer built from the same file, never the plane by itself.

/// A laptop's file on `lan`, by DHCP, with a desktop session of its
/// person's.
const LAPTOP_ON_LAN: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\nusers:\n  \
                      - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
                      [ada]\n";

/// [`super::pair::PAIRED`] -- the pair `gw` and the server `files` -- with
/// `plane` written where it is given.
fn paired_office(plane: Option<&str>) -> String {
    let mut text = super::pair::PAIRED.to_owned();
    if let Some(machine) = plane {
        writeln!(text, "plane: {machine}").expect("a string takes every write");
    }
    text
}

/// A site whose only machines that serve others are the pair `gw`: its
/// server `files` taken out, a laptop `desk` in its place, and `plane`
/// written where it is given.
fn pair_only_site(plane: Option<&str>) -> String {
    paired_office(plane).replace(
        "  - name: files\n    instances: one\n",
        "  - name: desk\n    instances: one\n",
    )
}

/// The pair office's machines assembled, every choice it leaves out written
/// as recommended: `gw-a`, `gw-b` and `files`.
fn paired_configs(plane: &str) -> Vec<atomos_config::schema::Config> {
    paired_configs_with(plane, super::pair::FILES)
}

/// [`super::pair::FILES`] with a pool: a single machine that can build.
const POOLED_FILES: &str = "networks:\n  - network: lan\n    role: consumer\npools:\n  - name: \
                            tank\n    disks: 2\n    datasets:\n      - name: srv\n        path: \
                            /srv\n";

/// [`paired_configs`], `files`'s file `files`.
fn paired_configs_with(plane: &str, files: &str) -> Vec<atomos_config::schema::Config> {
    super::office_of(
        &paired_office(Some(plane)),
        &[
            ("gw-a", super::pair::PAIR),
            ("gw-b", super::pair::PAIR),
            ("files", files),
        ],
    )
    .unwrap_or_else(|error| panic!("{plane}: {}", atomos_error::said(&error)))
}

/// The line `validate` asks for the plane of the project `source`, each of
/// its machines' files by its name in `files`, before any choice is
/// filled: the machine it recommends, and why.
fn plane_asked(source: &str, files: &[(&str, &str)]) -> (String, String) {
    let project = project::read(project::FILE, source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read: Vec<(&Entry, String, ImageFile)> = project
        .machines
        .iter()
        .map(|entry| {
            let name = entry.name.value.to_string();
            let text = files
                .iter()
                .find_map(|(named, text)| (*named == name).then_some(*text))
                .unwrap_or_default();
            let path = entry.file();
            let file = project::image(&path, text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (entry, path, file)
        })
        .collect();
    let Err(Error::Unwritten(unwritten)) = project::assemble_every(&project, project::FILE, read)
    else {
        panic!("not asked");
    };
    let plane = unwritten
        .missing
        .iter()
        .find(|missing| missing.field == "plane")
        .expect("the plane asked");
    (
        plane.recommended.clone().expect("a machine recommended"),
        plane.why.clone(),
    )
}

/// Verifies: REQ-PLANE-12, REQ-PLANE-17. Technique: partition. Oracle: specification.
#[test]
fn at_a_site_whose_only_servers_are_a_pair_its_first_member_is_recommended() {
    // Partition over what else the site has: a server off the perimeter
    // with no desktop session is recommended before the pair; with only a
    // laptop beside it, the pair's member `a` -- listed before `b`, its
    // equal -- before the laptop (Q-622: "only a desktop should not carry
    // them"), the reason naming the desktop session first. The pair offers
    // a service, which makes the project a managed one: the networks it
    // serves are none (D-20261229-2348-3).
    let pair = &format!("{}{SERVICE}", super::pair::PAIR);
    let (machine, _) = plane_asked(
        &paired_office(None),
        &[
            ("gw-a", pair),
            ("gw-b", pair),
            ("files", super::pair::FILES),
        ],
    );
    assert_eq!(machine, "files");
    let (machine, why) = plane_asked(
        &pair_only_site(None),
        &[("gw-a", pair), ("gw-b", pair), ("desk", LAPTOP_ON_LAN)],
    );
    assert_eq!(machine, "gw-a");
    assert!(
        why.contains(
            "gw-a suits it best: nobody works at it in a desktop session; no machine of the \
             project with no desktop session that could carry it stands off the perimeter, and \
             on it it serves lan, it serves voice"
        ),
        "{why}"
    );
}

/// Verifies: REQ-PLANE-23, REQ-PLANE-13, REQ-PLANE-14. Technique: partition. Oracle: specification.
#[test]
fn the_member_named_runs_the_plane_and_its_partner_consumes_it() {
    // Partition over the member named, a and b, and a single machine: the
    // one named is the plane's machine, held to its floor, and every other
    // -- the partner among them -- a consumer naming it, held to none of it.
    // The plane on a member on the perimeter, where `files` stands off it
    // with no desktop session, is told so, naming `files`.
    for (plane, at) in [("gw-a", 0), ("gw-b", 1), ("files", 2)] {
        let configs = paired_configs(plane);
        for (index, config) in configs.iter().enumerate() {
            let floor = atomos_config::requirements::floor(config);
            if index == at {
                let Management::Plane { perimeter, builds } = &config.management else {
                    panic!("{plane}: {:?}", config.management);
                };
                // No single machine has a pool: `files` has none.
                assert_eq!(*builds, Some(Builds::ByAnAdministrator), "{plane}");
                assert_eq!(
                    perimeter
                        .as_ref()
                        .map(|perimeter| perimeter.instead.as_str()),
                    (plane != "files").then_some("files"),
                    "{plane}"
                );
                assert_eq!(
                    (floor.memory, floor.nvme),
                    (
                        atomos_config::requirements::PLANE_MEMORY,
                        atomos_config::requirements::PLANE_NVME
                    ),
                    "{plane}"
                );
            } else {
                assert_eq!(
                    config.management,
                    Management::Consumer {
                        plane: plane.to_owned()
                    },
                    "{plane}: {}",
                    config.name.value
                );
                assert_eq!(floor.nvme, 0, "{plane}: {}", config.name.value);
                assert!(
                    floor.memory < atomos_config::requirements::PLANE_MEMORY,
                    "{plane}: {}",
                    config.name.value
                );
            }
        }
    }
}

/// The derived decision about `about` of `config`, as `validate` says it.
fn derived_about(config: &atomos_config::schema::Config, about: &str) -> Option<(String, String)> {
    atomos_config::decisions::derive(config)
        .into_iter()
        .find(|decision| decision.about == about)
        .map(|decision| (decision.decided, decision.because))
}

/// Verifies: REQ-PLANE-32, REQ-PLANE-33. Technique: partition. Oracle: specification.
#[test]
fn each_member_says_which_of_them_runs_the_plane_and_where_the_images_are_built() {
    // Partition over what a machine is to the plane on `gw-a`: its member,
    // its partner, and a machine of no pair; over where the images are
    // built: `files` without a pool and with one; and over the plane on
    // `files`, where a member is a consumer like any other.
    let configs = paired_configs("gw-a");
    let (member_says, member_reason) = derived_about(&configs[0], "plane").expect("said on gw-a");
    assert!(
        member_says.contains(
            "runs here, whole, on this member of the pair alone; gw-b, built from the same \
             file, consumes it and runs none of it"
        ),
        "{member_says}"
    );
    assert!(
        member_reason.contains("gw-b serves the pair's networks on by VRRP")
            && member_reason.contains("the plane is down until it is back")
            && member_reason.contains("nothing moves the plane by itself after a failure")
            && member_reason.contains("roadmap M9.58"),
        "{member_reason}"
    );
    let (builds, why) = derived_about(&configs[0], "builds").expect("said on gw-a");
    assert_eq!(
        builds,
        "the project's images are never built on this member: no single machine of the project \
         has a pool to build on, so an administrator builds the project's signed version with \
         the plane's own atomos version and hands it to the plane, which checks the signature \
         and rolls it out in its own order"
    );
    assert!(
        why.contains("gw-b's too")
            && why.contains("D-20261229-1147-11")
            && why.contains("the administrator's computer builds every project"),
        "{why}"
    );
    let pooled = paired_configs_with("gw-a", POOLED_FILES);
    assert_eq!(
        derived_about(&pooled[0], "builds").map(|(builds, _)| builds),
        Some(
            "the project's images are never built on this member: on the pool of a single \
             machine that holds `builds`, which the files are asked for once the plane's \
             scheduler is built (roadmap M9.24)"
                .to_owned()
        )
    );
    let (partner_says, partner_reason) = derived_about(&configs[1], "plane").expect("said on gw-b");
    assert!(
        partner_says.contains("runs on gw-a, this pair's other member, and never here"),
        "{partner_says}"
    );
    assert!(
        partner_reason.contains("where gw-a is lost, this member serves the pair's networks on")
            && partner_reason.contains("the plane is down until gw-a is back"),
        "{partner_reason}"
    );
    assert_eq!(derived_about(&configs[1], "builds"), None);
    assert_eq!(
        derived_about(&configs[2], "plane").map(|(decided, _)| decided),
        Some("the project's Management Plane runs on gw-a".to_owned())
    );
    // The plane on `files`: each member a consumer as any machine is, and
    // the plane's machine one of no pair, which says where the images are
    // built only where no single machine has a pool.
    assert_eq!(
        derived_about(&paired_configs_with("files", POOLED_FILES)[2], "builds"),
        None
    );
    let configs = paired_configs("files");
    for member in &configs[..2] {
        assert_eq!(
            derived_about(member, "plane").map(|(decided, _)| decided),
            Some("the project's Management Plane runs on files".to_owned())
        );
    }
    assert_eq!(
        derived_about(&configs[2], "plane").map(|(decided, _)| decided),
        Some("the project's Management Plane runs here, whole".to_owned())
    );
    assert_eq!(
        derived_about(&configs[2], "builds").map(|(builds, _)| builds),
        Some(
            "the project's images are not built in its management: no single machine of the \
             project has a pool to build on, so an administrator builds the project's signed \
             version with the plane's own atomos version and hands it to the plane, which \
             checks the signature and rolls it out in its own order"
                .to_owned()
        )
    );
}

/// Verifies: REQ-PLANE-23, REQ-PLANE-32. Technique: partition. Oracle: specification.
#[test]
fn the_plane_moves_between_the_members_only_where_its_line_is_written_anew() {
    // Partition over the line written: the plane on `gw-a`, on `gw-b`, and
    // on `gw-a` again. The plane's machine follows the line a person writes
    // (the plane's signed move, roadmap M9.58, carries it), each member
    // saying what follows its partner's loss. A member's loss is no input
    // of the configuration: the transition itself -- a member powered off,
    // the partner serving on, the plane not started there -- is the QEMU
    // claim 47-planepairclaim's.
    let state = |plane: &str| -> Vec<(Management, String)> {
        paired_configs(plane)
            .iter()
            .take(2)
            .map(|config| {
                (
                    config.management.clone(),
                    derived_about(config, "plane").expect("said").0,
                )
            })
            .collect()
    };
    let on_a = state("gw-a");
    let on_b = state("gw-b");
    assert!(matches!(on_a[0].0, Management::Plane { .. }));
    assert_eq!(
        on_a[1].0,
        Management::Consumer {
            plane: "gw-a".to_owned()
        }
    );
    assert_eq!(
        on_b[0].0,
        Management::Consumer {
            plane: "gw-b".to_owned()
        }
    );
    assert!(matches!(on_b[1].0, Management::Plane { .. }));
    assert!(
        on_b[0].1.contains("runs on gw-b, this pair's other member"),
        "{}",
        on_b[0].1
    );
    assert!(
        on_b[1]
            .1
            .contains("gw-a, built from the same file, consumes it"),
        "{}",
        on_b[1].1
    );
    // Back: the very state of before, the same files read again.
    assert_eq!(state("gw-a"), on_a);
}

/// The single machines' files the property draws from, each a fact the
/// model reads.
const SINGLES: [&str; 4] = [BEHIND, DESK, EXPOSED, MIRRORED];

/// The pair's file in the property: [`ROUTER`], on the perimeter, with a
/// pool, which a pair's member may never hold builds on.
const POOLED_PAIR: &str = "networks:\n  - network: wan\n  - network: lan\n    role: provider\n\
                           pools:\n  - name: tank\n    disks: 2\n";

/// A project of the pair `gw` -- on the perimeter, serving `lan`, with a
/// pool -- and of single machines `m<index>` of `facts`, `plane` naming one
/// of them.
fn paired_on(facts: &[usize], plane: &str) -> Read {
    let mut text = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n\
                    networks:\n  - name: wan\n    internet: exposed\n  - name: up\n    internet: \
                    outbound\n  - name: lan\n    range: 192.168.10.0/24\nmachines:\n  - name: gw\n    \
                    instances: pair\n"
        .to_owned();
    for index in 0..facts.len() {
        writeln!(text, "  - name: m{index}\n    instances: one")
            .expect("a string takes every write");
    }
    writeln!(text, "plane: {plane}").expect("a string takes every write");
    let project = project::read(project::FILE, &text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut files: Vec<(String, ImageFile)> = ["gw-a", "gw-b"]
        .iter()
        .map(|_| {
            (
                "gw.atomos.yaml".to_owned(),
                project::image("gw.atomos.yaml", POOLED_PAIR).expect("the pair's file"),
            )
        })
        .collect();
    for (index, fact) in facts.iter().enumerate() {
        let path = format!("m{index}.atomos.yaml");
        let file = project::image(&path, SINGLES[*fact])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        files.push((path, file));
    }
    Read { project, files }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-23, REQ-PLANE-12. Technique: property. Oracle: specification.
    #[test]
    fn in_every_project_one_machine_runs_the_plane_and_a_member_s_partner_none_of_it(
        facts in proptest::collection::vec(0..SINGLES.len(), 0..4),
        chosen in 0..6_usize,
    ) {
        // Whatever the single machines beside the pair, and whichever
        // member or single machine `plane` names: exactly one machine is the
        // plane's, the one named; every other, the named member's partner
        // among them, is a consumer naming it; and the model places the
        // plane on a single machine or a member, builds never on a member,
        // whose pool is its partner's too -- none where no single machine
        // has a pool.
        let names: Vec<String> = ["gw-a".to_owned(), "gw-b".to_owned()]
            .into_iter()
            .chain((0..facts.len()).map(|index| format!("m{index}")))
            .collect();
        let named = &names[chosen % names.len()];
        let read = paired_on(&facts, named);
        let told = plane::managed(&read.project, &read.files());
        prop_assert_eq!(told.len(), names.len());
        for (name, management) in names.iter().zip(&told) {
            if name == named {
                prop_assert!(matches!(management, Management::Plane { .. }), "{name}");
            } else {
                prop_assert_eq!(
                    management,
                    &Management::Consumer { plane: named.clone() }
                );
            }
        }
        let placed = placement::best(&read.project, &read.files(), Placement::Plane, None);
        // The model's order, its oracle by the facts drawn: a mirrored
        // pool off the perimeter first, then a machine merely off it, then
        // the pair's member `a` -- before a machine the internet reaches
        // and before a desktop session.
        let first = |wanted: &str| {
            facts
                .iter()
                .position(|fact| SINGLES[*fact] == wanted)
                .map(|index| format!("m{index}"))
        };
        let expected = first(MIRRORED)
            .or_else(|| first(BEHIND))
            .unwrap_or_else(|| "gw-a".to_owned());
        prop_assert_eq!(placed, Some(expected));
        let builds = placement::best(&read.project, &read.files(), Placement::Builds, None);
        let pooled = facts.iter().any(|fact| SINGLES[*fact] == MIRRORED);
        prop_assert_eq!(builds.is_some(), pooled);
        prop_assert!(builds.is_none_or(|builds| builds.starts_with('m')));
    }
}

/// Verifies: REQ-PLANE-12, REQ-PLANE-17. Technique: partition. Oracle: specification.
#[test]
fn where_every_machine_has_a_desktop_session_the_reason_says_so() {
    // Partition over the perimeter where every single machine carries a
    // desktop session: one off it is recommended, and said to be; where
    // none is, the first, said to stand on it with nothing better.
    let serving = "desktop:\n  users: [ada]\nservices:\n  - name: web\n    package: nginx\n    \
                   command: [/usr/sbin/nginx]\n";
    let desks = "desktop:\n  users: [ada]\n";
    for (alpha, beta, said) in [
        (
            "networks:\n  - network: lan\n",
            "networks:\n  - network: wan\n",
            "alpha suits it best: every machine of the project that could carry it has a desktop \
             session; the internet reaches nothing of it and it serves no network",
        ),
        (
            "networks:\n  - network: wan\n",
            "networks:\n  - network: wan\n",
            "alpha suits it best: every machine of the project that could carry it has a desktop \
             session; no machine of the project that could carry it stands off the perimeter, and \
             on it the internet reaches it on wan",
        ),
    ] {
        let (machine, why) = plane_asked(
            &project_text(&[], None),
            &[
                ("alpha", &format!("{alpha}{serving}")),
                ("beta", &format!("{beta}{desks}")),
                ("desks", desks),
            ],
        );
        assert_eq!(machine, "alpha");
        assert!(why.contains(said), "{why}");
    }
}

/// Verifies: REQ-PLANE-13, REQ-PLANE-23. Technique: partition. Oracle: specification.
#[test]
fn at_a_site_whose_only_servers_are_a_pair_the_plane_on_a_member_raises_nothing() {
    // Brief item 5: where no machine with no desktop session stands off the
    // perimeter -- the pair and a laptop -- the plane on either member is
    // where the model puts it, and `plane-on-the-perimeter` is not held;
    // the laptop and the partner consume it.
    for (plane, partner) in [("gw-a", "gw-b"), ("gw-b", "gw-a")] {
        let configs = super::office_of(
            &pair_only_site(Some(plane)),
            &[
                ("gw-a", super::pair::PAIR),
                ("gw-b", super::pair::PAIR),
                ("desk", LAPTOP_ON_LAN),
            ],
        )
        .unwrap_or_else(|error| panic!("{plane}: {}", atomos_error::said(&error)));
        let told: Vec<(&str, &Management)> = configs
            .iter()
            .map(|config| (config.name.value.as_reference(), &config.management))
            .collect();
        let consumer = Management::Consumer {
            plane: plane.to_owned(),
        };
        let here = Management::Plane {
            perimeter: None,
            builds: Some(Builds::ByAnAdministrator),
        };
        let expected: Vec<(&str, &Management)> = ["gw-a", "gw-b", "desk"]
            .into_iter()
            .map(|name| (name, if name == plane { &here } else { &consumer }))
            .collect();
        assert_eq!(told, expected, "{plane}, {partner} its partner");
    }
}
