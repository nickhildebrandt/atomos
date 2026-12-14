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

use common::{built, built_assembled, built_example};

/// Every module that writes something for `built`, each held to its golden
/// copy as the case `<module>/<case>`.
fn every_writer(built: &common::Built, case: &str) {
    for module in built.writers() {
        built.golden(module, &format!("{module}/{case}"));
    }
}

/// A gateway's start: a name, and the domain it answers to.
const NAMED: &str = "name: gw\ndomain: office.example.com\nsystem:\n  hostname: gate\n";

#[test]
fn hostname_writes_its_goldens() {
    built(NAMED).golden("hostname", "hostname/named");
    built("name: gw\n").golden("hostname", "hostname/unnamed");
}

#[test]
fn timezone_writes_its_goldens() {
    built("name: gw\nsystem:\n  timezone: Europe/Berlin\n").golden("timezone", "timezone/berlin");
}

#[test]
fn time_writes_its_goldens() {
    // A virtual machine's clock (round 16, M5.7): the hypervisor's first,
    // where that is KVM, and the unit that hands it to chrony.
    built("name: guest\ntarget: vm\n").golden("time", "time/kvm-guest");
}

#[test]
fn memory_writes_its_goldens() {
    built("name: gw\n").golden("memory", "memory/every-image");
}

#[test]
fn locale_writes_its_goldens() {
    built("name: gw\nsystem:\n  locale: de_DE.UTF-8\n").golden("locale", "locale/german");
}

#[test]
fn keyboard_writes_its_goldens() {
    built("name: gw\nsystem:\n  keyboard: de\n").golden("keyboard", "keyboard/german");
}

#[test]
fn sleep_writes_its_goldens() {
    built("name: gw\nsystem:\n  sleep: never\n").golden("sleep", "sleep/never");
    // Allowed, the default, said or not: nothing of atomos's about it.
    for source in ["name: gw\n", "name: gw\nsystem:\n  sleep: allowed\n"] {
        let built = built(source);
        assert!(!built.writers().contains(&"sleep"), "{source}");
        assert!(built.written_by("sleep").is_empty(), "{source}");
    }
}

#[test]
fn updates_writes_its_goldens() {
    // Every machine, each on a disk with its slots (decisions 0061 and
    // 0063), the virtual machine's among them.
    built("name: gw\n").golden("updates", "updates/on-a-disk");
    let virtual_machine = built("name: runner\ntarget: vm\n");
    assert!(virtual_machine.writers().contains(&"updates"));
}

#[test]
fn updates_writes_the_updater_for_a_machine_that_takes_its_updates_from_an_address() {
    // A machine whose project says where its updates come from (decision
    // 0067): the names the build's units and the program share, and what it is told --
    // each file read back by the program's own readers.
    let mut config = atomos_config::read("gw.yaml", "name: gw\n").expect("parses");
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        from: "https://images.example.net/office/".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: vec![atomos_vault::administrator::Administrator {
            name: "nick".to_owned(),
            key: atomos_vault::administrator::PublicKey::read(key).expect("a key"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }],
    });
    let built = built_assembled(config);
    built.golden("updates", "updates/takes-updates");
    assert!(built.installs("ca-certificates"));
    let settings = atomos_update::settings::read(&built.text("/etc/atomos/update")).expect("read");
    assert_eq!(
        settings.url("manifest"),
        "https://images.example.net/office/gw/manifest"
    );
    let listed = atomos_update::administrators::read(&built.text("/etc/atomos/administrators"))
        .expect("read");
    assert_eq!(listed[0].name, "nick");
    assert_eq!(listed[0].key.to_string(), key);
    // Where the units the build writes beside the program say it listens,
    // and what they call it: the program's own names.
    assert_eq!(
        atomos_config::schema::update::FETCHING_AT,
        format!("/{}", atomos_update::source::SOCKET)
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
    built("name: gw\ndescription: The office's gateway\n").golden("identity", "identity/described");
}

#[test]
fn dyndns_writes_its_goldens() {
    let keyed = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
                 consumer\n    address: dhcp\n    internet: exposed\nvault:\n  unlock: passphrase\n\
                 dyndns:\n  rfc2136: ns1.example.net:5353\n  key_name: \
                 office-update.example.net\n  key: vault:tsig\n";
    built(keyed).golden("dyndns", "dyndns/rfc2136");
    let behind = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
                  consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndyndns:\n  \
                  dyndns2: https://dyndns.example.net/nic/update\n  username: \
                  office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n  \
                  every: 10min\n";
    built(behind).golden("dyndns", "dyndns/behind-nat");
}

#[test]
fn backup_writes_its_goldens() {
    // The project's SFTP target, which the machine names.
    let project = "name: office\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: \
                   keeper\n    instances: one\nbackups:\n  - name: nas\n    to: \
                   sftp://restic@nas.example.com/srv/restic\n    host_key: ssh-ed25519 \
                   AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n";
    let keeper = "vault:\n  unlock: passphrase\nstorage:\n  pools:\n    - name: data\n      \
                  disks: 1\n      mirrored: false\n      subvolumes:\n        - name: \
                  srv\n          path: /srv\nbackup:\n  to: nas\n  key: vault:backup-ssh\n  \
                  repository: vault:backup-repository\n";
    built_assembled(common::of_a_project(project, keeper)).golden("backup", "backup/sftp");
}

#[test]
fn postgres_writes_its_goldens() {
    // Two databases on a machine with nothing to keep them on, and the same
    // on one with a pool, which the server waits for.
    let declared = "name: gw\npostgres:\n  databases:\n    - name: wiki\n    - name: shop\n\
                    acknowledge:\n  - warning: databases-in-memory\n    because: a test \
                    bench, which begins empty\n";
    built(declared).golden("postgres", "postgres/in-memory");
    let kept = "name: gw\ntarget: vm\npostgres:\n  databases:\n    - name: wiki\nstorage:\n  \
                pools:\n    - name: data\n      disks: 1\n      mirrored: false\n      \
                subvolumes:\n        - name: srv\n          path: /srv\nvm:\n  pools:\n    \
                - pool: data\n      size: 1GiB\n";
    built(kept).golden("postgres", "postgres/kept");
}

#[test]
fn services_writes_its_goldens() {
    // The test laptop's release page (Q-332): Debian's nginx, on port 80 of
    // the home network, reading the releases' directory -- and a program the
    // image has already, on a port above 1024, reading nothing.
    built(common::RELEASE_PAGE).golden("services", "services/release-page");
    let unprivileged = "name: laptop\nnetworks:\n  - name: home\n    role: consumer\n    \
                        address: dhcp\n    internet: outbound\n    range: 192.168.1.0/24\n\
                        services:\n  - name: echo\n    command: [/usr/bin/socat, \
                        \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    ports: [tcp/7000]\n    \
                        reachable_from: [home]\n";
    built(unprivileged).golden("services", "services/unprivileged");
}

#[test]
fn the_office_gateway() {
    // Everything the example declares: a router with a network of its own, an
    // uplink by PPPoE, SSH, accounts, a file copied, packages, the firewall
    // -- and what every image has, the hardening, the journal, the kernel.
    every_writer(
        &built_example("office/gateway.atomos.yaml"),
        "office-gateway",
    );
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
    built_example("lobby/kiosk.atomos.yaml").golden("kiosk", "kiosk/example");
}

#[test]
fn drivers_writes_its_goldens() {
    built("name: gw\ndrivers: [amd_graphics, intel_graphics, audio, wifi]\nsystem:\n  timezone: Europe/Berlin\n")
        .golden("drivers", "drivers/four");
}

#[test]
fn wireguard_writes_its_goldens() {
    let gateway = "name: gw\ndomain: home.arpa\n\
                   networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
                   internet: exposed\n  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n  - \
                   name: office\n    role: provider\n    vlan: 20\n    address: 10.98.0.1/24\ndns:\n  \
                   upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n\
                   wireguard:\n  - \
                   network: vpn\n    peers:\n      - name: branch-office\n        address: 10.99.0.2\n        \
                   key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - network: office\n    port: \
                   51821\n    peers:\n      - name: sensor-hall\n        address: 10.98.0.2\n        key: \
                   +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\n";
    built(gateway).golden("wireguard", "wireguard/two-networks");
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
        built_example("office/gateway.atomos.yaml"),
        built_example("lobby/kiosk.atomos.yaml"),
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
