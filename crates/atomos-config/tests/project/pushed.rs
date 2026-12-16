// SPDX-License-Identifier: Apache-2.0

//! Where an administrator's `atomos publish` reaches a machine's receiver
//! (decision 0098, the review of 2026-12-16): `updates.reachable_from`, or,
//! left out, the networks the project runs that the machine is on, but one
//! the internet reaches into or one whose clients are kept apart -- never a
//! network somebody else runs. And the openings that follow, held to the
//! same list: an exposed and an outbound network of somebody else's never
//! opened.

use atomos_config::error::Error;
use atomos_config::openings::{Of, openings};
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::update::{Published, RECEIVE_PORT};

/// An office: its router provides the staff's network and the guests',
/// whose clients it keeps apart, and goes out by the provider's uplink,
/// which the internet reaches into; a desk is on both of the router's and
/// on the shop floor's -- somebody else's, the internet behind it nowhere --
/// and a laptop on a home network behind somebody else's router alone.
const OFFICE: &str = "\
name: office
domain: office.example.com
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
    isolation: clients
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

/// The laptop's file, at home alone.
const LAPTOP: &str = "networks:\n  - network: home\n";

/// The office's three machines, each as the project's administrators make
/// it one a version is pushed to, and with a vault opened at boot, which
/// gives the receiver its key -- the router's its file's, which its
/// certificates need, the others' as a machine's file says it, which reads
/// alone, as nothing in a project without administrators refers to it.
fn office_machines() -> Result<[Config; 3], Error> {
    let project = project::read(project::FILE, OFFICE)?;
    let read = project
        .machines
        .iter()
        .zip([GW, DESK, LAPTOP])
        .map(|(entry, text)| Ok((entry, entry.file(), project::machine(&entry.file(), text)?)))
        .collect::<Result<Vec<_>, Error>>()?;
    let machines: Vec<Config> = project::assemble_every(&project, project::FILE, read)?
        .into_iter()
        .map(|(_, _, mut config)| {
            if config.vault.is_none() {
                config.vault =
                    project::machine("vault.atomos.yaml", "vault:\n  unlock: passphrase\n")
                        .expect("it reads")
                        .vault;
            }
            config.published = Some(Published {
                project: "office".to_owned(),
                at: atomos_config::error::Location { line: 1, column: 1 },
                administrators: Vec::new(),
                recovery: None,
                brake: atomos_brake::limits::Limits::default(),
            });
            config
        })
        .collect();
    Ok(machines
        .try_into()
        .unwrap_or_else(|_| panic!("three machines")))
}

/// The office's desk, its file saying `updates`, as the machine's file
/// says it, and held to the rest of it -- without its vault where no
/// receiver needs it.
fn desk_saying(updates: &str) -> Result<Config, Error> {
    let [_, mut desk, _] = office_machines()?;
    desk.updates = project::machine("desk.atomos.yaml", updates)?.updates;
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
        .filter(|opening| opening.of == Of::Receiver)
        .inspect(|opening| assert_eq!(opening.port, RECEIVE_PORT))
        .map(|opening| opening.from)
        .collect()
}

#[test]
fn left_out_the_receiver_answers_on_the_networks_the_project_runs_but_the_guests() {
    let [gw, desk, laptop] = office_machines().expect("the office");
    // The router: its staff's network, not the guests' it keeps apart, nor
    // the uplink the internet reaches into.
    assert_eq!(gw.pushed_from(), ["lan"]);
    assert_eq!(opened(&gw), ["lan"]);
    // The desk: the staff's network, which it goes out by -- the internet
    // behind it, through the project's own router -- not the guests', nor
    // the shop floor's, which somebody else runs.
    assert_eq!(desk.pushed_from(), ["lan"]);
    assert_eq!(opened(&desk), ["lan"]);
    // On a network of somebody else's alone, the internet behind it: none,
    // and versions by stick alone, said.
    assert_eq!(laptop.pushed_from(), Vec::<&str>::new());
    assert_eq!(opened(&laptop), Vec::<String>::new());
    assert!(laptop.by_stick_alone() && laptop.pushed().is_none());
    assert!(!laptop.receives_pushes());
    let warned = atomos_config::caveats::derive(&laptop);
    let stick = warned
        .iter()
        .find(|warning| warning.id() == "updates-by-stick-alone")
        .unwrap_or_else(|| panic!("{warned:?}"));
    assert!(
        format!("{stick:?}").contains("no network reaches this machine's receiver"),
        "{stick:?}"
    );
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
}

#[test]
fn written_empty_nothing_reaches_the_receiver_and_nothing_is_opened() {
    let desk = desk_saying("updates:\n  reachable_from: []\n").expect("versions by stick alone");
    assert_eq!(desk.pushed_from(), Vec::<&str>::new());
    assert!(desk.by_stick_alone() && !desk.receives_pushes());
    assert_eq!(opened(&desk), Vec::<String>::new());
}

#[test]
fn updates_written_without_its_one_field_is_refused_as_it_is_read() {
    // D1: the block's one field is what writing it says; a block without
    // it would say nothing, and is refused as the file is read.
    let Err(error) = project::machine("desk.atomos.yaml", "updates: {}\n") else {
        panic!("an empty `updates` taken");
    };
    let said = atomos_journal::said(&error);
    assert!(said.contains("missing field `reachable_from`"), "{said}");
}

#[test]
fn without_a_vault_opened_at_boot_nothing_is_opened() {
    let [mut gw, ..] = office_machines().expect("the office");
    gw.vault = None;
    assert_eq!(gw.pushed_from(), ["lan"]);
    assert!(gw.pushed().is_some() && !gw.receives_pushes());
    assert_eq!(opened(&gw), Vec::<String>::new());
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
    // A machine on no network is told it is on none, and what it may say.
    let [_, mut desk, _] = office_machines().expect("the office");
    desk.networks.clear();
    desk.updates = project::machine("desk.atomos.yaml", "updates:\n  reachable_from: [lan]\n")
        .expect("it reads")
        .updates;
    let refused = match desk.validate("desk.atomos.yaml") {
        Err(Error::Contradiction(refused)) => refused,
        other => panic!("{other:?}"),
    };
    assert_eq!(refused.primary.field, "updates.reachable_from");
    assert!(
        refused.remedy.starts_with("the machine is on no network: "),
        "{}",
        refused.remedy
    );
}

#[test]
fn what_is_derived_is_said_among_the_decisions_and_what_is_written_is_not() {
    let said = |config: &Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .filter(|decision| decision.about == "pushed from")
            .map(|decision| decision.decided)
            .collect::<Vec<_>>()
    };
    let [gw, _, laptop] = office_machines().expect("the office");
    assert_eq!(
        said(&gw),
        ["the receiver of pushed versions answers on lan"]
    );
    assert_eq!(
        said(&laptop),
        ["no network reaches the receiver of pushed versions: versions by stick alone"]
    );
    let desk = desk_saying("updates:\n  reachable_from: [lan]\n").expect("named");
    assert_eq!(said(&desk), Vec::<String>::new());
    // A machine of a project without administrators is pushed nothing.
    let mut unpublished = gw;
    unpublished.published = None;
    assert_eq!(said(&unpublished), Vec::<String>::new());
}
