// SPDX-License-Identifier: Apache-2.0

//! The state model ([decision 0094]) asked of the units every module writes,
//! in process, before any image is built.
//!
//! The image's audit refuses a unit whose `StateDirectory=` the model does not
//! know (`atomos_engine::audit::every_state_is_classified`), and it asks that
//! of a finished image -- so a module's unit no image of the tests' builds
//! was first refused in stage 3: every kiosk image, at `bfa79853`. Here the
//! same rule, the audit's own function, is asked of the trees two
//! configurations build, in which every module of the registry plans a step
//! -- the kiosk on the one, the desktop session, which shares no screen with
//! a kiosk, on the other; a module added without the configurations growing
//! to it fails this test, so that no module's units go unasked. Debian's own
//! units come into a tree only with their packages, in a real build, where
//! the audit asks them.
//!
//! [decision 0094]: ../../../docs/decisions/0094-one-state-model.md

mod common;

use atomos_modulekit::rootfs::{Content, Rootfs};

/// The project of the machine that runs everything: a site, a network it
/// hands addresses out on, its printers' network, an uplink, a `WireGuard` network, a receiver its
/// journal is shipped to, and a second machine whose pool holds the
/// backups.
const PROJECT: &str = "\
name: studio
domain: studio.example.com
telemetry:
  to: https://telemetry.studio.example.com:4318
sites:
  - name: hamburg
    timezone: Europe/Berlin
    country: DE
networks:
  - name: staff
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.199
  - name: printers
    range: 192.168.20.0/24
    vlan: 20
  - name: uplink
    internet: exposed
  - name: remote
    range: 10.20.0.0/24
    wireguard:
      peers:
        - name: laptop
          address: 10.20.0.11
          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
machines:
  - name: gw
    instances: one
  - name: keeper
    instances: one
";

/// The machine that runs everything: a router with a pool, whose staff reach
/// its printers (which the reflector reflects), a kiosk on its screen, a
/// service of the operator's, its accounts, keys and name.
const EVERYTHING: &str = "\
keyboard: de
locale: de_DE.UTF-8
hardware: [intel_graphics, audio, wifi]
packages: [htop]
networks:
  - network: staff
    role: provider
  - network: printers
    role: provider
  - network: remote
    role: provider
  - network: uplink
    role: consumer
    address: dhcp
firewall:
  routes:
    - from: staff
      to: printers
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
pools:
  - name: data
    disks: 2
    encrypted: true
    datasets:
      - name: srv
        path: /srv
users:
  - name: lena
    service: false
    groups: [sudo]
  - name: kiosk
    service: true
ssh:
  reachable_from: [staff]
  users:
    - user: lena
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
dyndns:
  dyndns2: https://dyndns.example.net/nic/update
  username: studio
  password: vault:dyndns-password
kiosk:
  user: kiosk
  url: https://intranet.studio.example.com/
services:
  - name: echo
    command: [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]
    speaks: [tcp/7000]
    reachable_from: [staff]
files:
  - from: ./motd
    to: /etc/motd
    replaces_atomos: true
";

/// The modules that plan no step of their own: base modules, which the
/// module that knows why asks through Rust (`kea::hand_out`,
/// `systemd::install`), so that what they write is in the tree of the steps
/// of others -- each with why.
const BASE: &[(&str, &str)] = &[
    (
        "system-file",
        "files are asked for through systemfile::install",
    ),
    ("account", "accounts are asked for through account::install"),
    (
        "signer",
        "the signer is asked for through signer::install, by the module whose unit asks it",
    ),
    (
        "systemd-unit",
        "units are asked for through systemd::install",
    ),
    (
        "networkmanager",
        "the networks' module asks for the backend",
    ),
    (
        "unbound",
        "the networks' module asks for a served network's names",
    ),
    ("kea", "the networks' module asks for a network's addresses"),
];

/// The modules that plan no step on any machine, and so write no unit to
/// ask, each with why: a module that names a program the build lays and no
/// unit of its own runs.
const PLANS_NOTHING: &[(&str, &str)] = &[(
    "aosh",
    "it names the Shell, which the build lays where the table of programs places it",
)];

/// The root of the project's internal authority, as the build that made it
/// wrote it beside the project: the trust module's golden case's, a
/// certificate the module reads -- what is asked here is the units.
const ROOT: &str = include_str!("fixtures/trust/office-root.pem");

/// The machine whose pool holds [`EVERYTHING`]'s backups.
const KEEPER: &str = "\
networks:
  - network: staff
    address: 192.168.10.2
vault:
  unlock: passphrase
pools:
  - name: backups
    disks: 2
    holds: [backups]
";

/// A machine of its own with a desktop session, which shares no screen with
/// the kiosk [`EVERYTHING`] shows.
const DESK: &str = "\
users:
  - name: ada
    service: false
    shell: /bin/bash
desktop:
  users: [ada]
";

/// The public half of each of the backup's keys, as the build reads it from
/// beside the project.
const PUBLIC: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// [`EVERYTHING`], assembled in its project, with what the build reads from
/// beside the project bound, and built in process, what it copies read from
/// `tests/fixtures/state/`; and [`DESK`] beside it.
fn everything() -> (common::Built, common::Built, common::Built) {
    let mut config = common::projects::every(PROJECT, &[EVERYTHING, KEEPER])
        .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)))
        .swap_remove(0);
    let backup = config.backup.as_mut().expect("the machine is backed up");
    let hub = backup.to.as_mut().expect("to the keeper");
    hub.key = Some(PUBLIC.to_owned());
    hub.host_key = Some(PUBLIC.to_owned());
    backup.signer = Some(PUBLIC.to_owned());
    backup.deposit = Some(PUBLIC.to_owned());
    config
        .trust
        .as_mut()
        .expect("the keeper's clock is of the internal authority")
        .root = Some(ROOT.to_owned());
    let sources = atomos_modulekit::sources::Sources::new(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state"),
    );
    (
        common::built_config(config, &sources),
        common::built_config(common::alone(DESK), &sources),
        // A server of a site's cluster, which no router is (decision 0148).
        common::built_config(common::cluster().swap_remove(0), &sources),
    )
}

/// Every directory a service unit atomos wrote into `image` names in
/// `StateDirectory=`, without the link a `name:link` names: the links that
/// enable a unit are passed over, as the unit is read where it is.
fn state_directories(image: &Rootfs) -> Vec<String> {
    let mut named: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with("etc/systemd/system/")
                && path.ends_with(".service")
                && matches!(entry.content, Content::File(_))
        })
        .flat_map(|(path, _)| {
            common::files::text(image, &format!("/{path}"))
                .lines()
                .filter_map(|line| line.strip_prefix("StateDirectory="))
                .flat_map(|listed| listed.split(' ').map(str::to_owned).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        })
        .map(|directory| directory.split(':').next().unwrap_or_default().to_owned())
        .collect();
    named.sort();
    named.dedup();
    named
}

#[test]
fn every_module_s_units_keep_state_only_where_the_state_model_knows_it() {
    let (built, desk, member) = everything();

    // Every module of the registry planned a step, but the base modules,
    // which plan none of their own: a module added without this
    // configuration growing to it is a module whose units go unasked.
    let registry = atomos_modules::registry().expect("the registry");
    let (base, planning): (Vec<&str>, Vec<&str>) = registry
        .ordered()
        .map(|module| module.id().word())
        .partition(|id| BASE.iter().any(|(base, _)| base == id));
    assert_eq!(
        base.len(),
        BASE.len(),
        "a base module that is none: {BASE:?}"
    );
    let planned = |id: &str| {
        [&built, &desk, &member].iter().any(|machine| {
            machine
                .plan
                .steps
                .iter()
                .any(|step| step.module.word() == id)
        })
    };
    let idle: Vec<&str> = planning
        .into_iter()
        .filter(|id| !planned(id) && PLANS_NOTHING.iter().all(|(none, _)| none != id))
        .collect();
    assert!(
        idle.is_empty(),
        "modules that plan no step for the machine that runs everything, whose units this test \
         does not see: {idle:?}"
    );
    for (id, why) in BASE {
        assert!(
            !planned(id),
            "{id} plans a step of its own, and is no base module: {why}"
        );
    }
    for (id, why) in PLANS_NOTHING {
        assert!(
            registry.named(id).is_some() && !planned(id),
            "{id} is no module of the registry, or plans a step: {why}"
        );
    }

    // The tree holds a unit of each class the model has: what is kept on the
    // pool, what is rebuilt -- the kiosk's among it -- and a gap named.
    let named = state_directories(&built.image);
    for directory in [
        atomos_config::threats::ACCOUNT,
        atomos_config::expectations::NAMING,
        atomos_config::schema::kiosk::STATE,
        "echo",
    ] {
        assert!(
            named.iter().any(|name| name == directory),
            "no unit names {directory} as its state directory: {named:?}"
        );
    }

    // The desk's scan service, where the desk runs it, keeps the scanners'
    // keys, a place of the model (roadmap M22.261), whose unit the audit
    // holds to its owner and mode; and while the Desktop root does not take
    // it (M22.130), no unit keeps them.
    assert_eq!(
        state_directories(&desk.image)
            .iter()
            .any(|name| name == atomos_config::state::SCANNER_KEYS.directory()),
        atomos_config::schema::desktop::scans(&common::alone(DESK)),
        "{:?}",
        state_directories(&desk.image)
    );

    // And the audit's own rule holds every one of them, as it holds a
    // finished image: the desk's too.
    for image in [&built.image, &desk.image, &member.image] {
        atomos_engine::audit::every_state_is_classified(image).unwrap_or_else(|error| {
            panic!(
                "{}\nthe units' state directories: {:?}",
                atomos_error::said(&error),
                state_directories(image)
            )
        });
    }
}
