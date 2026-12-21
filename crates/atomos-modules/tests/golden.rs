// SPDX-License-Identifier: Apache-2.0

//! What each module writes, held to its golden copy (Q-230, analysis A1's
//! golden files): every path a module's steps declare, its kind, mode and
//! owner, and a file's text, for each case -- a whole configuration, built in
//! process against the stand-in image. A line changed is a reviewed diff:
//! `ATOMOS_BLESS=1 cargo test -p atomos-modules --test golden` writes the
//! copies again, and `git diff` is what to read before committing them.
//!
//! The cases are named `<module>/<case>`, under `tests/golden/`; the `contract`
//! stage refuses a module that writes files and has none.

mod common;

use common::{built, built_assembled, built_example, built_on};

/// Every module that writes something for `built`, each held to its golden
/// copy as the case `<module>/<case>`.
fn every_writer(built: &common::Built, case: &str) {
    for module in built.writers() {
        built.golden(module, &format!("{module}/{case}"));
    }
}

/// A gateway's start: its name, `gate`, and the domain of its project.
const NAMED: &str =
    "name: office\ndomain: office.example.com\nmachines:\n  - name: gate\n    instances: one\n";

/// A machine whose first pool is encrypted, and so has an early key: the
/// pool's units as storage writes them, its early key's among them.
const ENCRYPTED_FIRST: &str = "\
vault:
  unlock: passphrase
pools:
  - name: system
    disks: 1
    mirrored: false
    encrypted: true
    datasets:
      - name: srv
        path: /srv
";

#[test]
fn storage_writes_an_early_key_s_goldens() {
    built(ENCRYPTED_FIRST).golden("storage", "storage/encrypted-first");
}

/// A virtual machine with an encrypted pool whose vault its hypervisor
/// opens at boot, and so a keyring to escrow the journal's sealing key with.
const SEALABLE: &str = "target: vm\nvault:\n  unlock: hypervisor\npools:\n  - name: data\n    \
                        disks: 1\n    mirrored: false\n    encrypted: true\n    capacity: 8GiB\n    \
                        datasets:\n      - name: srv\n        path: /srv\n";

#[test]
fn journal_writes_a_sealed_journal_s_goldens() {
    // The journal sealed from its first file, its key escrowed to the
    // project's administrator: the sealing unit among what it writes.
    let mut config = common::alone(SEALABLE);
    config.recipients = vec![atomos_vault::administrator::PublicKey::read(NICK).expect("a key")];
    common::built_config(config, &common::nothing_to_read()).golden("journal", "journal/sealed");
}

#[test]
fn hostname_writes_its_goldens() {
    built_assembled(common::projects::machine(NAMED, "gate", "").expect("assembled"))
        .golden("hostname", "hostname/named");
    built("").golden("hostname", "hostname/unnamed");
}

#[test]
fn timezone_writes_its_goldens() {
    built_on(
        "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n",
        "",
    )
    .golden("timezone", "timezone/berlin");
}

#[test]
fn time_writes_its_goldens() {
    // A virtual machine's clock (round 16, M5.7): the hypervisor's first,
    // where that is KVM, and the unit that hands it to chrony.
    built("target: vm\n").golden("time", "time/kvm-guest");
}

#[test]
fn layers_writes_its_goldens() {
    built("").golden("layers", "layers/every-image");
}

#[test]
fn memory_writes_its_goldens() {
    built("").golden("memory", "memory/every-image");
}

#[test]
fn locale_writes_its_goldens() {
    built("locale: de_DE.UTF-8\n").golden("locale", "locale/german");
}

#[test]
fn keyboard_writes_its_goldens() {
    built("keyboard: de\n").golden("keyboard", "keyboard/german");
}

#[test]
fn sleep_writes_its_goldens() {
    built("sleep: never\n").golden("sleep", "sleep/never");
    // Allowed, the default, said or not: nothing of atomos's about it.
    for source in ["", "sleep: allowed\n"] {
        let built = built(source);
        assert!(!built.writers().contains(&"sleep"), "{source}");
        assert!(built.written_by("sleep").is_empty(), "{source}");
    }
}

#[test]
fn updates_writes_its_goldens() {
    // Every machine, each on a disk with its slots (decisions 0061 and
    // 0063), the virtual machine's among them.
    built("").golden("updates", "updates/on-a-disk");
    let virtual_machine = built("target: vm\n");
    assert!(virtual_machine.writers().contains(&"updates"));
}

/// A machine of a project that admits an administrator (decision 0098), on
/// the network it provides, which the receiver answers on, its vault opened
/// at boot to give the receiver its key, and the project's recovery key.
fn pushed_to() -> atomos_config::schema::Config {
    let mut config = common::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: vec![atomos_vault::administrator::Administrator {
            name: "nick".to_owned(),
            key: atomos_vault::administrator::PublicKey::read(NICK).expect("a key"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }],
        recovery: Some(atomos_config::schema::update::RecoveryKey {
            key: atomos_vault::administrator::PublicKey::read(RECOVERY).expect("a key"),
            at: atomos_config::error::Location {
                line: 12,
                column: 8,
            },
        }),
        brake: atomos_brake::limits::Limits::default(),
    });
    // The network versions are pushed from, as the machine's file writes it.
    config.updates =
        atomos_config::project::machine("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
            .expect("it reads")
            .updates;
    config
}

/// The administrator [`pushed_to`]'s project admits.
const NICK: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";

/// The public half of [`pushed_to`]'s project's recovery key.
const RECOVERY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi";

#[test]
fn updates_writes_the_brake_s_limits_and_the_recovery_key_where_there_is_one() {
    let config = pushed_to();
    // Without a recovery key, nothing is written of one.
    let mut unrecovered = common::alone("");
    unrecovered.published =
        config
            .published
            .clone()
            .map(|published| atomos_config::schema::update::Published {
                recovery: None,
                ..published
            });
    let written = built_assembled(unrecovered).written_by("updates");
    assert!(
        written.contains("== /etc/atomos/brake ") && !written.contains("== /etc/atomos/recovery "),
        "{written}"
    );
    let built = built_assembled(config);
    // The velocity brake's limits, as the writer reads them (decision 0097).
    assert_eq!(
        atomos_brake::limits::Limits::read(&built.text(atomos_brake::limits::IN_IMAGE))
            .expect("read"),
        atomos_brake::limits::Limits::default()
    );
    // The recovery key, as the writer reads it.
    assert_eq!(
        atomos_update::administrators::recovery(
            &built.text(atomos_config::schema::update::RECOVERY)
        )
        .expect("read")
        .to_string(),
        RECOVERY
    );
}

#[test]
fn updates_writes_the_updater_for_a_machine_an_administrator_pushes_versions_to() {
    // The names the build's units and the program share, and what it is
    // told -- each file read back by the program's own readers.
    let built = built_assembled(pushed_to());
    built.golden("updates", "updates/takes-updates");
    assert!(built.installs("tpm2-tools"));
    let settings = atomos_update::settings::read(&built.text("/etc/atomos/update")).expect("read");
    assert_eq!(settings.url("manifest"), None);
    // The account the receiver runs as, which logs in nowhere, and the
    // keyring's table that gives it the key the project made for the
    // machine: the entry the vault holds it under, for each connection's
    // unit.
    let passwd = built.text("/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-receive:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    let given: Vec<String> = built
        .text(atomos_config::schema::update::RECEIVER_TABLE)
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(
        given,
        [format!(
            "give\t{}\t{}\treceiver_gw",
            atomos_config::schema::update::RECEIVER,
            atomos_update::program::RECEIVER_KEY
        )]
    );
    let listed = atomos_update::administrators::read(&built.text("/etc/atomos/administrators"))
        .expect("read");
    assert_eq!(listed[0].name, "nick");
    assert_eq!(listed[0].key.to_string(), NICK);
    // Where the units the build writes beside the program say it listens,
    // and what they call it: the program's own names.
    for slot in atomos_config::schema::update::SLOTS {
        assert_eq!(
            atomos_config::schema::update::pushed_at(slot),
            format!("/{}{slot}", atomos_update::program::PUSHED_AT)
        );
    }
    assert_eq!(
        atomos_config::schema::update::REPORTED_AT,
        format!("/{}", atomos_update::program::REPORTED_AT)
    );
    assert_eq!(
        atomos_config::schema::update::TAKE_REFUSED,
        atomos_update::program::REFUSED
    );
    assert_eq!(
        atomos_config::schema::update::RECEIVER_KEY,
        atomos_update::program::RECEIVER_KEY
    );
    assert_eq!(
        atomos_config::schema::update::SLOTS.to_vec(),
        atomos_update::machine::SlotName::ALL.map(atomos_update::machine::SlotName::word)
    );
    assert_eq!(
        atomos_config::schema::update::SLOT_LINKS,
        atomos_update::machine::LINKS
    );
    // The verified root it tells the running slot by, as atomos-init
    // names it.
    assert_eq!(
        atomos_update::machine::VERIFIED_ROOT,
        atomos_init::verity::NAME
    );
}

#[test]
fn identity_writes_its_goldens() {
    built("description: The office's gateway\n").golden("identity", "identity/described");
}

#[test]
fn dyndns_writes_its_goldens() {
    let keyed = "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n  \
                 rfc2136: ns1.example.net:5353\n  key_name: office-update.example.net\n  key: \
                 vault:tsig\n";
    built_on(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
        keyed,
    )
    .golden("dyndns", "dyndns/rfc2136");
    let behind = "networks:\n  - network: lan\nvault:\n  unlock: passphrase\ndyndns:\n  \
                  dyndns2: https://dyndns.example.net/nic/update\n  username: office\n  \
                  password: vault:dyndns\n  address_from: https://checkip.example.net\n";
    built_on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: outbound\n",
        behind,
    )
    .golden("dyndns", "dyndns/behind-nat");
}

#[test]
fn telemetry_writes_its_goldens() {
    // A machine of a project that names a receiver, whose vault opens at
    // boot: its journal in memory, and on a pool -- the shipper's cursor
    // kept beside it.
    let project = "domain: office.example.com\ntelemetry:\n  to: \
                   https://telemetry.office.example.com:4318\nnetworks:\n  - name: lan\n    \
                   internet: outbound\n";
    let shipping = "networks:\n  - network: lan\nvault:\n  unlock: passphrase\n";
    built_on(project, shipping).golden("telemetry", "telemetry/in-memory");
    let pooled = format!(
        "{shipping}pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      \
         - name: srv\n        path: /srv\n"
    );
    built_on(project, &pooled).golden("telemetry", "telemetry/kept");
}

#[test]
fn backup_writes_its_goldens() {
    // A site of two: `keeper`, whose pool holds the backups, and `files`,
    // which it pulls (Q-454) -- each public half of the backup's keys read
    // as the build reads them from beside the project.
    let project = "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - \
                   name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
                   keeper\n    instances: one\n  - name: files\n    instances: one\n";
    let keeper = "networks:\n  - network: lab\n    address: 10.9.0.2\nvault:\n  unlock: \
                  passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: backups\n";
    let files = "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: \
                 passphrase\npools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                 encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n";
    let public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let machines = common::projects::every(project, &[keeper, files]).expect("assembled");
    for (mut config, case) in machines.into_iter().zip(["backup/hub", "backup/pulled"]) {
        if let Some(backup) = config.backup.as_mut() {
            if let Some(hub) = backup.to.as_mut() {
                hub.key = Some(public.to_owned());
                hub.host_key = Some(public.to_owned());
                backup.signer = Some(public.to_owned());
            }
            if let Some(holding) = backup.holding.as_mut() {
                for source in &mut holding.sources {
                    source.key = Some(public.to_owned());
                    source.host_key = Some(public.to_owned());
                }
            }
        }
        built_assembled(config).golden("backup", case);
    }
}

#[test]
fn services_writes_its_goldens() {
    // The test laptop's release page (Q-332): Debian's nginx, on port 80 of
    // the home network, reading the releases' directory -- and a program the
    // image has already, on a port above 1024, reading nothing.
    common::built_case(common::RELEASE_PAGE).golden("services", "services/release-page");
    let unprivileged = "networks:\n  - network: home\nservices:\n  - name: echo\n    command: \
                        [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    \
                        ports: [tcp/7000]\n    reachable_from: [home]\n";
    built_on(common::RELEASE_PAGE.0, unprivileged).golden("services", "services/unprivileged");
}

#[test]
fn a_public_server_answers_its_handshakes_through_the_syn_proxy() {
    // The page of RELEASE_PAGE on a network the internet reaches into: its
    // port answered by the SYN proxy, its senders counted once they answered
    // the cookie, bogons refused there, and the table a share of the memory.
    let (project, machine) = common::RELEASE_PAGE;
    let public = project.replace(
        "internet: outbound\n    range: 192.168.1.0/24",
        "internet: exposed",
    );
    built_on(&public, machine).golden("firewall", "firewall/public-server");
}

#[test]
fn the_office_gateway() {
    // Everything the example declares: a router with a network of its own, an
    // uplink by PPPoE, SSH, accounts, a file copied, packages, the firewall
    // -- and what every image has, the hardening, the journal, the kernel.
    every_writer(&built_example("office/gw01.atomos.yaml"), "office-gateway");
}

#[test]
fn a_router_answers_the_other_machines_of_its_project() {
    // One with an address of its own, one that takes its address by DHCP:
    // answered as its address, and by its lease.
    built_assembled(common::neighbouring_router()).golden("networks", "networks/neighbours");
}

#[test]
fn a_machine_of_a_project_trusts_the_instance_s_root() {
    // The router of a project, which serves its network NTS with a
    // certificate of the internal CA, with the root the build made
    // bound to it.
    let mut gw = common::neighbouring_router();
    gw.trust
        .as_mut()
        .expect("the router's clock is of the internal CA")
        .root =
        Some("-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----\n".to_owned());
    let built = built_assembled(gw);
    built.golden("trust", "trust/root");
    // And the bundle made again with it, by Debian's own program.
    assert!(
        built
            .asked
            .iter()
            .any(|command| command == &["/usr/sbin/update-ca-certificates"]),
        "{:?}",
        built.asked
    );
    assert!(built.installs("ca-certificates"));
}

#[test]
fn a_machine_whose_root_is_not_made_trusts_nothing_of_the_instance_s() {
    let built = built_assembled(common::neighbouring_router());
    assert_eq!(built.written_by("trust"), "");
    assert!(
        !built
            .asked
            .iter()
            .any(|command| command == &["/usr/sbin/update-ca-certificates"])
    );
}

#[test]
fn kiosk_writes_its_goldens() {
    built_example("lobby/kiosk01.atomos.yaml").golden("kiosk", "kiosk/example");
}

#[test]
fn desktop_writes_its_goldens() {
    // The browser's defaults for a person's desktop session: what a page
    // handed to it opens in.
    built(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
    )
    .golden("desktop", "desktop/a-person");
}

#[test]
fn drivers_writes_its_goldens() {
    built_on(
        "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n    country: DE\n",
        "hardware: [amd_graphics, intel_graphics, audio, wifi]\n",
    )
    .golden("drivers", "drivers/four");
}

#[test]
fn wireguard_writes_its_goldens() {
    let project = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                   name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
                   name: branch-office\n          address: 10.99.0.2\n          key: \
                   AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: office\n    range: \
                   10.98.0.0/24\n    vlan: 20\n    wireguard:\n      port: 51821\n      \
                   peers:\n        - name: sensor-hall\n          address: 10.98.0.2\n          key: \
                   +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\n";
    let gateway = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\n  - \
                   network: office\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                   149.112.112.112]\nvault:\n  unlock: passphrase\n";
    built_on(project, gateway).golden("wireguard", "wireguard/two-networks");
}

/// The modules that write nothing in their own name, and why: what they
/// answer for is something else, held elsewhere. The `contract` stage reads
/// this list beside `tests/golden/`.
const WRITE_NOTHING: &[(&str, &str)] = &[
    (
        "system-file",
        "a base module: what it writes is its caller's",
    ),
    (
        "systemd-unit",
        "a base module: what it writes is its caller's",
    ),
    ("account", "a base module: what it writes is its caller's"),
    (
        "apt",
        "a base module: what it writes is its caller's, and the packages'",
    ),
    ("unbound", "a base module: what it writes is the networks'"),
    ("kea", "a base module: what it writes is the networks'"),
    (
        "networkmanager",
        "a base module: what it writes is the networks'",
    ),
    (
        "kernel",
        "it installs packages: the kernel, the stub, the microcode",
    ),
    ("manuals", "it installs the manual's reader"),
    ("bus", "it installs the system bus"),
    (
        "nss",
        "it installs systemd's module of the name service switch",
    ),
    ("packages", "it installs what the configuration lists"),
    ("keyring", "it installs the libraries atomos-keyring links"),
    (
        "zfs",
        "it installs the package it built, atomos-openzfs, and what it depends on",
    ),
];

#[test]
fn what_writes_nothing_of_its_own_writes_nothing() {
    // In every case here: a module on the list that started writing would
    // need golden cases of its own.
    for built in [
        built_example("office/gw01.atomos.yaml"),
        built_example("lobby/kiosk01.atomos.yaml"),
    ] {
        for (module, why) in WRITE_NOTHING {
            assert_eq!(built.written_by(module), "", "{module}: {why}");
        }
        for writer in built.writers() {
            assert!(
                WRITE_NOTHING.iter().all(|(module, _)| *module != writer),
                "{writer} writes"
            );
        }
    }
}

#[test]
fn the_modules_run_in_levels_each_after_what_it_names() {
    // A level is every module whose named ones run in levels before it, in
    // the order of the names: the library modules others write through
    // first, then what writes through them -- the order a build's steps
    // start from, worked out by the one dependency model's engine (decision
    // 0159). A module that names another, or names one no longer, moves a
    // line here: a reviewed diff.
    let registry = atomos_modules::registry()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let mut written = String::new();
    for (level, modules) in registry.levels().iter().enumerate() {
        written.push_str(&(level + 1).to_string());
        written.push_str(": ");
        written.push_str(&modules.join(" "));
        written.push('\n');
    }
    common::golden_text("the registry's levels", "registry/levels", &written);
}
