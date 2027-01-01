// SPDX-License-Identifier: Apache-2.0

//! Where an administrator's `atomos publish` reaches a machine's receiver
//! (decision 0098, the review of 2026-12-16, amended by 0100):
//! `updates.reachable_from`, a choice written where it applies, whose
//! recommendation is the networks the project runs that the machine is on,
//! but one the internet reaches into, one whose DHCP pool hands addresses
//! to any device -- a network for guests, until `for: guests` names one
//! (roadmap M5.125) -- and one whose clients are kept apart where the
//! machine has no address of its own; never a network somebody else runs.
//! And the openings that follow, held to the list written: an exposed and
//! an outbound network of somebody else's never opened unless named.

use atomos_config::error::Error;
use atomos_config::openings::{Of, openings, received_on};
use atomos_config::project;
use atomos_config::project::plane::{Management, Unmanaged};
use atomos_config::schema::Config;
use atomos_config::schema::update::RECEIVE_PORT;

use crate::common::wireguard::VPN;

/// An office, its administrator added by [`office_project`]: its router
/// provides the staff's network, its machines at addresses of their own,
/// and the guests', whose pool hands an address to any device, and goes
/// out by the provider's uplink, which the internet reaches into; a desk is on both of the router's and on the shop floor's --
/// somebody else's, the internet behind it nowhere -- and a laptop on a
/// home network behind somebody else's router alone.
const OFFICE: &str = "\
name: office
domain: office.example.com
sites:
  - name: here
    timezone: UTC
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
    dhcp: 192.168.20.100-192.168.20.200
  - name: shopfloor
    range: 10.0.0.0/24
    internet: none
  - name: home
    range: 192.168.1.0/24
    internet: outbound
machines:
  - name: gw
    instances: one
  - name: desk
    instances: one
  - name: laptop
    instances: one
";

/// The router's file.
const GW: &str = "\
networks:
  - network: uplink
  - network: lan
    role: provider
  - network: guests
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
firewall:
  routes:
    - from: lan
      to: uplink
";

/// The desk's file, on the router's two networks and the shop floor's.
const DESK: &str = "networks:\n  - network: lan\n  - network: guests\n  - network: shopfloor\n    address: 10.0.0.5\n";

/// The desk's file with its address on the staff's network from a PPPoE
/// session: no address of its own there that the project knows.
const PPPOE_DESK: &str = "networks:\n  - network: lan\n    pppoe:\n      username: desk\n      \
                          password: vault:desk\n  - network: guests\n  - network: shopfloor\n    \
                          address: 10.0.0.5\n";

/// The laptop's file, at home alone.
const LAPTOP: &str = "networks:\n  - network: home\n";

/// The office's project file, with an administrator admitted
/// ([`crate::common::administrators::admitted`]).
fn office_project() -> String {
    crate::common::administrators::admitted(OFFICE)
}

/// The machines of `project`, each read from its text in `files` in the
/// project's order: the entry, its path and the file read.
fn files_of<'a>(
    project: &'a project::Project,
    files: [&str; 3],
) -> Result<Vec<(&'a project::Entry, String, project::ImageFile)>, Error> {
    project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, text)| Ok((entry, entry.file(), project::image(&entry.file(), text)?)))
        .collect()
}

/// The office's machines, as each file is written, the desk's as `desk`
/// writes it: as [`files_of`] reads them.
fn office_files<'a>(
    project: &'a project::Project,
    desk: &str,
) -> Result<Vec<(&'a project::Entry, String, project::ImageFile)>, Error> {
    files_of(project, [GW, desk, LAPTOP])
}

/// What `atomos validate` recommends each of the office's machines'
/// `updates.reachable_from` be, by machine, in the project's order: the
/// line to copy, and the value recommended, where one is -- the desk's
/// file as `desk` writes it.
fn recommended(desk: &str) -> Vec<(String, String, Option<String>)> {
    reachable_from_asked(&office_project(), [GW, desk, LAPTOP])
        .into_iter()
        .map(|missing| (missing.path, missing.text, missing.recommended))
        .collect()
}

/// What `atomos validate` asks of each machine of the project `source` for
/// its `updates.reachable_from`, in the project's order, its machines'
/// files `files`: the whole proposal, its reason among it.
fn reachable_from_asked(source: &str, files: [&str; 3]) -> Vec<atomos_config::choices::Missing> {
    let project = project::read(project::FILE, source).expect("the project");
    let files = files_of(&project, files).expect("the files");
    let Err(Error::Unwritten(unwritten)) =
        atomos_config::choices::settle(&project, project::FILE, &files)
    else {
        panic!("no choice of `updates` asked for");
    };
    unwritten
        .missing
        .into_iter()
        .filter(|missing| missing.field == "updates.reachable_from")
        .collect()
}

/// The office's three machines, each written as recommended, and with a
/// vault opened at boot, which gives the receiver its key -- the router's
/// its file's, which its certificates need, the others' as a machine's
/// file says it.
fn office_machines() -> Result<[Config; 3], Error> {
    let machines = atomos_config::recommended::assembled(
        project::FILE,
        &office_project(),
        &[
            ("gw", "gw.atomos.yaml", GW),
            ("desk", "desk.atomos.yaml", DESK),
            ("laptop", "laptop.atomos.yaml", LAPTOP),
        ],
    )?
    .into_iter()
    .map(|mut config| {
        if config.vault.is_none() {
            config.vault = project::image("vault.atomos.yaml", "vault:\n  unlock: passphrase\n")
                .expect("it reads")
                .vault;
        }
        config
    })
    .collect::<Vec<_>>();
    Ok(machines
        .try_into()
        .unwrap_or_else(|_| panic!("three machines")))
}

/// The office's desk, its file saying `updates`, as the machine's file
/// says it, and held to the rest of it -- without its vault where no
/// receiver needs it.
fn desk_saying(updates: &str) -> Result<Config, Error> {
    let [_, mut desk, _] = office_machines()?;
    desk.updates = project::image("desk.atomos.yaml", updates)?.updates;
    if desk.pushed().is_none() {
        desk.vault = None;
    }
    desk.validate("desk.atomos.yaml")?;
    Ok(desk)
}

/// The networks the receiver of `config` is opened on.
fn opened(config: &Config) -> Vec<String> {
    openings(config)
        .into_iter()
        .filter(|opening| *opening.of() == Of::Receiver)
        .inspect(|opening| assert_eq!(opening.port(), RECEIVE_PORT))
        .map(|opening| opening.network().to_owned())
        .collect()
}

#[test]
fn recommended_the_networks_the_project_runs_but_the_guests_and_the_uplink() {
    assert_eq!(
        recommended(DESK),
        [
            // The router: its staff's network, not the guests', whose pool
            // hands an address to any device, nor the uplink the internet
            // reaches into.
            (
                "gw.atomos.yaml".to_owned(),
                "updates: { reachable_from: [lan] }  # the networks a pushed version may arrive \
                 on; [] for versions by stick alone"
                    .to_owned(),
                Some("[lan]".to_owned())
            ),
            // The desk: the staff's network, which another machine of the
            // project provides -- not the guests', nor the shop floor's,
            // which somebody else runs.
            (
                "desk.atomos.yaml".to_owned(),
                "updates: { reachable_from: [lan] }  # the networks a pushed version may arrive \
                 on; [] for versions by stick alone"
                    .to_owned(),
                Some("[lan]".to_owned())
            ),
            // On a network of somebody else's alone, the internet behind
            // it: nothing recommended, and the line to copy says none.
            (
                "laptop.atomos.yaml".to_owned(),
                "updates: { reachable_from: [] }  # the networks a pushed version may arrive \
                 on; [] for versions by stick alone"
                    .to_owned(),
                None
            ),
        ]
    );
}

/// The office with [`VPN`], which its router ends -- written after its
/// other networks -- and the router's file, each as written.
fn tunnelled_office() -> (String, String) {
    let source = office_project().replacen("machines:\n", &format!("{VPN}machines:\n"), 1);
    let gw = GW.replacen(
        "  - network: guests\n    role: provider\n",
        "  - network: guests\n    role: provider\n  - network: vpn\n    role: provider\n",
        1,
    );
    assert!(source.contains(VPN) && gw != GW);
    (source, gw)
}

/// The reason a machine that ends `vpn` alone of its networks is told, after
/// decision 0098's: the access first, and why.
const THROUGH_VPN_FIRST: &str = "; vpn first, the WireGuard access it ends, through which its \
                                 administrators reach it from anywhere, the receiver opened on \
                                 no network the internet reaches into (D-20261231-0202)";

/// Verifies: REQ-UPDATE-140. Technique: partition. Oracle: specification.
#[test]
fn the_wireguard_access_a_machine_ends_is_recommended_first() {
    // D-20261231-0202, under decision 0100's rule of a recommended value:
    // the router that ends `vpn`, written after its staff's network, is
    // recommended it first -- its administrators reach the receiver through
    // it from anywhere, the receiver opened on no network the internet
    // reaches into --, and the reason says so; the desk, which ends none, is
    // recommended what it was, and told nothing of an access.
    let (source, gw) = tunnelled_office();
    let asked = reachable_from_asked(&source, [&gw, DESK, LAPTOP]);
    assert_eq!(
        asked
            .iter()
            .map(|missing| (missing.path.as_str(), missing.recommended.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("gw.atomos.yaml", Some("[vpn, lan]")),
            ("desk.atomos.yaml", Some("[lan]")),
            ("laptop.atomos.yaml", None),
        ]
    );
    assert_eq!(
        asked[0].text,
        "updates: { reachable_from: [vpn, lan] }  # the networks a pushed version may arrive on; \
         [] for versions by stick alone"
    );
    assert!(
        asked[0].why.ends_with(THROUGH_VPN_FIRST),
        "{}",
        asked[0].why
    );
    assert!(
        asked[1].why.ends_with("(decision 0098, Q-492)"),
        "{}",
        asked[1].why
    );
    // Oracle: the value recommended, written, holds -- the receiver is
    // opened on the tunnel and the staff's network, and the project asks no
    // plane for the access.
    let file = format!("{gw}updates:\n  reachable_from: [vpn, lan]\n");
    let machines = atomos_config::recommended::assembled(
        project::FILE,
        &source,
        &[
            ("gw", "gw.atomos.yaml", &file),
            ("desk", "desk.atomos.yaml", DESK),
            ("laptop", "laptop.atomos.yaml", LAPTOP),
        ],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut receiving = opened(&machines[0]);
    receiving.sort();
    assert_eq!(receiving, ["lan", "vpn"]);
    assert!(machines.iter().all(|config| matches!(
        config.management,
        atomos_config::project::plane::Management::Image(_)
    )));
}

/// Verifies: REQ-UPDATE-140. Technique: partition. Oracle: specification.
#[test]
fn an_access_alone_is_recommended_alone_and_several_are_named_together() {
    // The reason's partition by what the router ends and what else is
    // recommended: the access alone -- its staff's network a pool of its
    // own -- is recommended alone and named so, "first" saying nothing
    // where nothing follows; two accesses are named together, before the
    // rest, in their file's order.
    let (source, gw) = tunnelled_office();
    let pooled = source.replacen(
        "    vlan: 10\n",
        "    vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n",
        1,
    );
    assert_ne!(pooled, source);
    let alone = reachable_from_asked(&pooled, [&gw, DESK, LAPTOP]);
    assert_eq!(alone[0].recommended.as_deref(), Some("[vpn]"));
    assert!(
        alone[0].why.ends_with(
            "; vpn, the WireGuard access it ends, through which its administrators reach it \
             from anywhere, the receiver opened on no network the internet reaches into \
             (D-20261231-0202)"
        ),
        "{}",
        alone[0].why
    );
    let second = VPN
        .replace("name: vpn", "name: far")
        .replace("10.99.0.", "10.98.0.")
        .replace(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=",
        );
    let two = source.replacen("machines:\n", &format!("{second}machines:\n"), 1);
    let both = gw.replacen(
        "networks:\n",
        "networks:\n  - network: far\n    role: provider\n",
        1,
    );
    let ending = reachable_from_asked(&two, [&both, DESK, LAPTOP]);
    assert_eq!(ending[0].recommended.as_deref(), Some("[far, vpn, lan]"));
    assert!(
        ending[0].why.ends_with(
            "; far, vpn first, the WireGuard accesses it ends, through which its administrators \
             reach it from anywhere, the receiver opened on no network the internet reaches into \
             (D-20261231-0202)"
        ),
        "{}",
        ending[0].why
    );
}

/// Verifies: REQ-UPDATE-140. Technique: boundary. Oracle: specification.
#[test]
fn an_access_on_a_network_whose_pool_serves_any_device_is_left_out_as_a_guests_network_is() {
    // The boundary the guests' rule draws (decision 0098, the coordinator's
    // decision of 2026-12-22): an access whose peers join a network with a
    // wire and a DHCP pool of its own is that network, whose pool hands an
    // address to any device: the receiver opened there would be opened to
    // its guests, so it is left out as any such network is, and the reason
    // names no access. The same network without its pool is recommended
    // first.
    let source = office_project().replacen(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    dhcp: \
         192.168.20.100-192.168.20.200\n",
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    dhcp: \
         192.168.20.100-192.168.20.200\n    vpn:\n      peers:\n        - name: phone\n          \
         address: 192.168.20.2\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        1,
    );
    assert_ne!(source, office_project());
    let left_out = reachable_from_asked(&source, [GW, DESK, LAPTOP]);
    assert_eq!(left_out[0].recommended.as_deref(), Some("[lan]"));
    assert!(
        left_out[0].why.ends_with("(decision 0098, Q-492)"),
        "{}",
        left_out[0].why
    );
    let unpooled = source.replacen("    dhcp: 192.168.20.100-192.168.20.200\n", "", 1);
    let first = reachable_from_asked(&unpooled, [GW, DESK, LAPTOP]);
    assert_eq!(first[0].recommended.as_deref(), Some("[guests, lan]"));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-UPDATE-140. Technique: property. Oracle: specification.
    #[test]
    fn the_accesses_a_machine_ends_lead_its_recommendation_and_the_rest_keep_their_order(
        order in proptest::strategy::Strategy::prop_shuffle(
            proptest::strategy::Just(vec![0_usize, 1, 2, 3, 4]),
        ),
    ) {
        // Property over every order the router's file writes its networks
        // in -- the uplink, its staff's network, the guests', the shop
        // floor's, which it provides here, and the access: the access leads
        // the recommendation wherever it is written, and the networks after
        // it keep the file's order.
        let (source, _) = tunnelled_office();
        let lines = [
            "  - network: uplink\n",
            "  - network: lan\n    role: provider\n",
            "  - network: guests\n    role: provider\n",
            "  - network: shopfloor\n    role: provider\n",
            "  - network: vpn\n    role: provider\n",
        ];
        let written: String = order.iter().map(|at| lines[*at]).collect();
        let gw = GW.replacen(
            "  - network: uplink\n  - network: lan\n    role: provider\n  - network: guests\n    \
             role: provider\n",
            &written,
            1,
        );
        proptest::prop_assert_ne!(gw.as_str(), GW);
        let inside: Vec<&str> = order
            .iter()
            .filter_map(|at| [None, Some("lan"), None, Some("shopfloor"), None][*at])
            .collect();
        let said = reachable_from_asked(&source, [&gw, DESK, LAPTOP]);
        proptest::prop_assert_eq!(
            said[0].recommended.clone(),
            Some(format!("[vpn, {}]", inside.join(", ")))
        );
        proptest::prop_assert!(said[0].why.ends_with(THROUGH_VPN_FIRST), "{}", said[0].why);
    }
}

#[test]
fn a_network_kept_apart_the_machine_has_no_address_on_is_never_recommended() {
    // Boundary of the derivation (Q-492, the coordinator's decision of
    // 2026-12-22): the desk takes its address on the staff's network from a
    // PPPoE session -- the one way to no address of its own on a network
    // with no pool, as `address: dhcp` asks a pool, which leaves the network
    // out by itself -- so the network's provider cannot let a client through
    // to it there: the staff's network is left out, and with the guests'
    // left out for their pool, nothing is recommended.
    let desk = PPPOE_DESK;
    let [_, (path, _, value), _] = <[_; 3]>::try_from(recommended(desk)).expect("three machines");
    assert_eq!((path.as_str(), value), ("desk.atomos.yaml", None));
    // Oracle: the staff's network written for it is refused at the desk's
    // network line, the receiver's opening unreachable there.
    let file = format!("{desk}vault:\n  unlock: passphrase\nupdates:\n  reachable_from: [lan]\n");
    let Err(Error::Invalid(refusal)) = atomos_config::recommended::assembled(
        project::FILE,
        &office_project(),
        &[
            ("gw", "gw.atomos.yaml", GW),
            ("desk", "desk.atomos.yaml", &file),
            ("laptop", "laptop.atomos.yaml", LAPTOP),
        ],
    ) else {
        panic!("the staff's network accepted for a desk with no address on it");
    };
    assert_eq!(
        (refusal.path.as_str(), refusal.field.as_str()),
        ("desk.atomos.yaml", "networks.network")
    );
    assert!(
        refusal
            .problem
            .contains(&format!("opens tcp/{RECEIVE_PORT} to \"lan\"")),
        "{}",
        refusal.problem
    );
}

#[test]
fn a_network_whose_clients_reach_each_other_is_recommended_whatever_the_address() {
    // The other partition of `isolation`: where the staff's network says
    // `none`, a client reaches the desk on the wire, past the router, at
    // whatever address its session gave it -- the staff's network is
    // recommended again.
    let desk = PPPOE_DESK;
    let together =
        office_project().replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    let project = project::read(project::FILE, &together).expect("the project");
    let files = office_files(&project, desk).expect("the files");
    let Err(Error::Unwritten(unwritten)) =
        atomos_config::choices::settle(&project, project::FILE, &files)
    else {
        panic!("no choice of `updates` asked for");
    };
    let asked = unwritten
        .missing
        .iter()
        .find(|missing| {
            missing.field == "updates.reachable_from" && missing.path == "desk.atomos.yaml"
        })
        .expect("the desk asked for its networks");
    assert_eq!(asked.recommended.as_deref(), Some("[lan]"));
}

#[test]
fn written_as_recommended_the_receiver_answers_there_alone() {
    let [gw, desk, laptop] = office_machines().expect("the office");
    assert_eq!(gw.pushed_from(), ["lan"]);
    assert_eq!(opened(&gw), ["lan"]);
    assert_eq!(desk.pushed_from(), ["lan"]);
    assert_eq!(opened(&desk), ["lan"]);
    // And the receiver listens on that network's interface alone (roadmap
    // M9.61): neither on the guests' nor on the uplink's, nor on the shop
    // floor's.
    assert_eq!(received_on(&gw), ["lan"]);
    assert_eq!(received_on(&desk), ["lan"]);
    // Versions by stick alone, said.
    assert_eq!(laptop.pushed_from(), Vec::<&str>::new());
    assert_eq!(opened(&laptop), Vec::<String>::new());
    assert_eq!(received_on(&laptop), Vec::<String>::new());
    assert!(laptop.by_stick_alone() && laptop.pushed().is_none());
    assert!(!laptop.receives_pushes());
    let warned = atomos_config::caveats::derive(&laptop);
    let stick = warned
        .iter()
        .find(|warning| warning.id() == "updates-by-stick-alone")
        .unwrap_or_else(|| panic!("{warned:?}"));
    assert!(
        format!("{stick:?}").contains("(updates.reachable_from: [], line "),
        "{stick:?}"
    );
}

#[test]
fn the_receiver_listens_where_its_file_names_whatever_the_project_s_kind() {
    // Roadmap M9.61, partition over the project's kinds (Q-511, Q-621):
    // the interfaces the receiver listens on are the named networks', the
    // same on an image project's machine, a managed project's consumer
    // and the plane's machine -- the kind decides what a machine carries,
    // never where its receiver is reached.
    for management in [
        Management::Image(Unmanaged::Alone),
        Management::Consumer {
            plane: "desk".to_owned(),
        },
        Management::Plane {
            perimeter: None,
            builds: None,
        },
    ] {
        let [mut gw, ..] = office_machines().expect("the office");
        gw.management = management.clone();
        assert_eq!(received_on(&gw), ["lan"], "{management:?}");
    }
}

#[test]
fn an_exposed_or_outbound_network_is_never_opened_unless_it_is_named() {
    // Neither the uplink nor home is opened by the derivation: the guests
    // and the shop floor neither.
    let [gw, desk, laptop] = office_machines().expect("the office");
    for (config, never) in [
        (&gw, &["uplink", "guests"][..]),
        (&desk, &["guests", "shopfloor"]),
        (&laptop, &["home"]),
    ] {
        let opened = opened(config);
        for network in never {
            assert!(
                !opened.iter().any(|from| from == network),
                "{network}: {opened:?}"
            );
        }
    }
    // Named, the shop floor is opened -- the operator's word.
    let desk = desk_saying("updates:\n  reachable_from: [shopfloor, lan]\n").expect("named");
    assert_eq!(desk.pushed_from(), ["shopfloor", "lan"]);
    assert_eq!(opened(&desk), ["lan", "shopfloor"]);
    // Its receiver listens there too, in the order written.
    assert_eq!(received_on(&desk), ["shopfloor", "lan"]);
}

#[test]
fn written_empty_nothing_reaches_the_receiver_and_nothing_is_opened() {
    let desk = desk_saying("updates:\n  reachable_from: []\n").expect("versions by stick alone");
    assert_eq!(desk.pushed_from(), Vec::<&str>::new());
    assert!(desk.by_stick_alone() && !desk.receives_pushes());
    assert_eq!(opened(&desk), Vec::<String>::new());
    assert_eq!(received_on(&desk), Vec::<String>::new());
}

#[test]
fn updates_written_without_its_one_field_is_refused_as_it_is_read() {
    // D1: the block's one field is what writing it says; a block without
    // it would say nothing, and is refused as the file is read.
    let Err(error) = project::image("desk.atomos.yaml", "updates: {}\n") else {
        panic!("an empty `updates` taken");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("missing field `reachable_from`"), "{said}");
}

#[test]
fn without_a_vault_opened_at_boot_nothing_is_opened() {
    let [mut gw, ..] = office_machines().expect("the office");
    gw.vault = None;
    assert_eq!(gw.pushed_from(), ["lan"]);
    assert!(gw.pushed().is_some() && !gw.receives_pushes());
    assert_eq!(opened(&gw), Vec::<String>::new());
    // No receiver runs, so it listens on no interface.
    assert_eq!(received_on(&gw), Vec::<String>::new());
}

/// Verifies: M21.33 (research pppoe-experience section 4.2). Technique:
/// partition -- the router versions are pushed to, the same without a
/// vault opened at boot, and the laptop updated by its stick alone.
/// Oracle: decision 0098's receiver unit (`schema::update::RECEIVER`): a
/// renewal waits for a push the receiver relays only where the receiver
/// runs ([`Config::receives_pushes`]).
#[test]
fn a_renewal_waits_for_the_receiver_only_where_versions_are_pushed() {
    use atomos_config::schema::update::RECEIVER;
    use atomos_network_plan::{Veto, Work};
    let [mut gw, _, laptop] = office_machines().expect("the office");
    assert!(gw.receives_pushes());
    assert_eq!(
        gw.vetoes(),
        [Veto {
            work: Work::Update,
            unit: RECEIVER.to_owned(),
        }]
    );
    assert!(!laptop.receives_pushes());
    assert_eq!(laptop.vetoes(), [] as [Veto; 0]);
    gw.vault = None;
    assert_eq!(gw.vetoes(), [] as [Veto; 0]);
}

#[test]
fn a_network_named_for_the_receiver_is_one_the_machine_is_on() {
    let refused = match desk_saying("updates:\n  reachable_from: [home]\n") {
        Err(Error::Contradiction(refused)) => refused,
        other => panic!("{other:?}"),
    };
    assert_eq!(refused.primary.field, "updates.reachable_from");
    assert!(refused.problem.contains("\"home\""), "{}", refused.problem);
    assert!(
        refused.remedy.contains("lan, guests, shopfloor"),
        "{}",
        refused.remedy
    );
}

#[test]
fn a_network_the_project_does_not_declare_is_never_recommended() {
    // The desk on the staff's network and on one nobody declared, which
    // assembling refuses later: the recommendation is the staff's alone.
    let source = office_project();
    let project = project::read(project::FILE, &source).expect("the project");
    let desk = "networks:\n  - network: lan\n  - network: attic\n";
    let files: Vec<_> = project
        .machines
        .iter()
        .zip([GW, desk, LAPTOP])
        .map(|(entry, text)| {
            let file = project::image(&entry.file(), text).expect("the file reads");
            (entry, entry.file(), file)
        })
        .collect();
    let Err(Error::Unwritten(unwritten)) =
        atomos_config::choices::settle(&project, project::FILE, &files)
    else {
        panic!("no choice asked for");
    };
    let asked = unwritten
        .missing
        .into_iter()
        .find(|missing| {
            missing.path == "desk.atomos.yaml" && missing.field == "updates.reachable_from"
        })
        .expect("the desk's updates asked for");
    assert_eq!(asked.recommended.as_deref(), Some("[lan]"));
}

#[test]
fn a_choice_written_is_said_among_no_decisions() {
    let [gw, _, laptop] = office_machines().expect("the office");
    for config in [&gw, &laptop] {
        assert!(
            !atomos_config::decisions::derive(config)
                .iter()
                .any(|decision| decision.about == "pushed from")
        );
    }
}

#[test]
fn a_project_without_an_administrator_who_pushes_is_asked_for_no_networks() {
    let project = project::read(project::FILE, OFFICE).expect("the project");
    let files = office_files(&project, DESK).expect("the files");
    let asked = match atomos_config::choices::settle(&project, project::FILE, &files) {
        Ok(_) => Vec::new(),
        Err(Error::Unwritten(unwritten)) => unwritten.missing,
        Err(other) => panic!("{}", atomos_error::said(&other)),
    };
    assert!(
        !asked
            .iter()
            .any(|missing| missing.field == "updates.reachable_from"),
        "{asked:?}"
    );
}
