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
use atomos_config::openings::{Of, openings};
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::update::RECEIVE_PORT;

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

/// The office's machines, as each file is written: the entry, its path and
/// the file read.
fn office_files<'a>(
    project: &'a project::Project,
    desk: &str,
) -> Result<Vec<(&'a project::Entry, String, project::MachineFile)>, Error> {
    project
        .machines
        .iter()
        .zip([GW, desk, LAPTOP])
        .map(|(entry, text)| Ok((entry, entry.file(), project::machine(&entry.file(), text)?)))
        .collect()
}

/// What `atomos validate` recommends each of the office's machines'
/// `updates.reachable_from` be, by machine, in the project's order: the
/// line to copy, and the value recommended, where one is -- the desk's
/// file as `desk` writes it.
fn recommended(desk: &str) -> Vec<(String, String, Option<String>)> {
    let source = office_project();
    let project = project::read(project::FILE, &source).expect("the project");
    let files = office_files(&project, desk).expect("the files");
    let Err(Error::Unwritten(unwritten)) =
        atomos_config::choices::settle(&project, project::FILE, &files)
    else {
        panic!("no choice of `updates` asked for");
    };
    unwritten
        .missing
        .into_iter()
        .filter(|missing| missing.field == "updates.reachable_from")
        .map(|missing| (missing.path, missing.text, missing.recommended))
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
            config.vault = project::machine("vault.atomos.yaml", "vault:\n  unlock: passphrase\n")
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
    // Versions by stick alone, said.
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
        format!("{stick:?}").contains("(updates.reachable_from: [], line "),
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
            let file = project::machine(&entry.file(), text).expect("the file reads");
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

/// What `atomos validate` says of the office, its project's file `source`
/// and its machines' `machines`: the fields asked for, with their lines
/// and commands, or the refusal of one written where it does not apply.
fn settled(
    source: &str,
    machines: [&str; 3],
) -> Result<Vec<atomos_config::choices::Missing>, Box<atomos_config::error::Invalid>> {
    let project = project::read(project::FILE, source).expect("the project");
    let files: Vec<_> = project
        .machines
        .iter()
        .zip(machines)
        .map(|(entry, text)| {
            (
                entry,
                entry.file(),
                project::machine(&entry.file(), text).expect("it reads"),
            )
        })
        .collect();
    match atomos_config::choices::settle(&project, project::FILE, &files) {
        Ok(_) => Ok(Vec::new()),
        Err(Error::Unwritten(unwritten)) => Ok(unwritten.missing),
        Err(Error::Invalid(invalid)) => Err(invalid),
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

#[test]
fn how_long_a_version_may_wait_is_asked_where_an_administrator_signs_and_refused_elsewhere() {
    // Requirement: M9.63, decision 0100 -- `updates.restart_within` and
    // `updates.restart_within_exploited` are written where the project
    // admits an administrator who signs versions, each asked where the
    // other is written, and refused in a project nobody signs a version
    // of. Technique: equivalence partitioning over what the block writes
    // and who signs. Oracle: the field asked, its line and its command;
    // the refusal's field and problem.
    let block =
        |lines: &str| OFFICE.replace("machines:\n", &format!("updates:\n{lines}machines:\n"));
    let asked = |lines: &str| -> Vec<(String, String, String)> {
        settled(
            &crate::common::administrators::admitted(&block(lines)),
            [GW, DESK, LAPTOP],
        )
        .unwrap_or_else(|refused| panic!("refused: {refused:?}"))
        .into_iter()
        .filter(|missing| missing.field.starts_with("updates.restart"))
        .map(|missing| (missing.field, missing.text, missing.command))
        .collect()
    };
    assert_eq!(
        asked("  restart_within_exploited: 2d\n"),
        [(
            "updates.restart_within".to_owned(),
            "  restart_within: 7d  # the latest a published version must be running".to_owned(),
            "atomos project set updates.restart_within=7d".to_owned()
        )]
    );
    assert_eq!(
        asked("  restart_within: 7d\n"),
        [(
            "updates.restart_within_exploited".to_owned(),
            "  restart_within_exploited: 2d  # when it fixes a finding exploited in the wild"
                .to_owned(),
            "atomos project set updates.restart_within_exploited=2d".to_owned()
        )]
    );
    assert_eq!(
        asked("  restart_within: 7d\n  restart_within_exploited: 2d\n"),
        Vec::new()
    );
    let unsigned = settled(
        &block("  restart_within: 7d\n  restart_within_exploited: 2d\n"),
        [GW, DESK, LAPTOP],
    )
    .expect_err("refused");
    assert_eq!(
        (unsigned.field.as_str(), unsigned.problem.as_str()),
        ("updates", "deadlines of versions nobody signs")
    );
}

#[test]
fn a_machine_s_maintenance_is_refused_on_a_desktop_and_where_no_version_is_pushed() {
    // Requirement: M9.63 -- `maintenance` is a choice of a machine versions
    // are pushed to that has no desktop, whose person's session decides
    // instead; written anywhere else it is refused, saying why. Technique:
    // equivalence partitioning over why it does not apply. Oracle: the
    // refusal's field and remedy.
    let source = office_project();
    let pushed = format!("{DESK}updates: {{ reachable_from: [lan] }}\n");
    let desktop = format!(
        "{pushed}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\nmaintenance: any\n"
    );
    let at_a_desk = settled(&source, [GW, &desktop, LAPTOP]).expect_err("refused");
    assert_eq!(at_a_desk.field, "maintenance");
    assert!(at_a_desk.remedy.contains("has a desktop"), "{at_a_desk:?}");
    let by_stick = format!("{DESK}updates: {{ reachable_from: [] }}\nmaintenance: any\n");
    let unpushed = settled(&source, [GW, &by_stick, LAPTOP]).expect_err("refused");
    assert_eq!(unpushed.field, "maintenance");
    assert!(
        unpushed.remedy.contains("no version is pushed"),
        "{unpushed:?}"
    );
}
