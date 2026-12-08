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

mod base;

use base::{built, built_assembled, built_example};

/// Every module that writes something for `built`, each held to its golden
/// copy as the case `<module>/<case>`.
fn every_writer(built: &base::Built, case: &str) {
    for module in built.writers() {
        built.golden(module, &format!("{module}/{case}"));
    }
}

/// A gateway's start: a name, and the domain it answers to.
const NAMED: &str = "name: gw\ndomain: office.example.com\nsystem:\n  hostname: gate\n";

#[test]
fn hostname() {
    built(NAMED).golden("hostname", "hostname/named");
    built("name: gw\n").golden("hostname", "hostname/unnamed");
}

#[test]
fn timezone() {
    built("name: gw\nsystem:\n  timezone: Europe/Berlin\n").golden("timezone", "timezone/berlin");
}

#[test]
fn memory() {
    built("name: gw\n").golden("memory", "memory/every-image");
}

#[test]
fn locale() {
    built("name: gw\nsystem:\n  locale: de_DE.UTF-8\n").golden("locale", "locale/german");
}

#[test]
fn keyboard() {
    built("name: gw\nsystem:\n  keyboard: de\n").golden("keyboard", "keyboard/german");
}

#[test]
fn sleep() {
    built("name: gw\nsystem:\n  sleep: never\n").golden("sleep", "sleep/never");
    // Allowed, the default, said or not: nothing of atomos's about it.
    for source in ["name: gw\n", "name: gw\nsystem:\n  sleep: allowed\n"] {
        let built = built(source);
        assert!(!built.writers().contains(&"sleep"), "{source}");
        assert!(built.written_by("sleep").is_empty(), "{source}");
    }
}

#[test]
fn identity() {
    built("name: gw\ndescription: The office's gateway\n").golden("identity", "identity/described");
}

#[test]
fn dyndns() {
    let keyed = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
                 consumer\n    address: dhcp\n    public: true\nvault:\n  unlock: passphrase\n\
                 dyndns:\n  protocol: rfc2136\n  server: ns1.example.net:5353\n  key_name: \
                 office-update.example.net\n  key: vault:tsig\n";
    built(keyed).golden("dyndns", "dyndns/rfc2136");
    let behind = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
                  consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndyndns:\n  \
                  protocol: dyndns2\n  server: https://dyndns.example.net/nic/update\n  username: \
                  office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n  \
                  every: 10min\n";
    built(behind).golden("dyndns", "dyndns/behind-nat");
}

#[test]
fn backup() {
    let keeper = "name: keeper\nvault:\n  unlock: passphrase\nstorage:\n  pools:\n    - name: \
                  data\n      disks: 1\n      enforce_integrity: false\n      subvolumes:\n        \
                  - name: srv\n          mount: /srv\nbackup:\n  to: \
                  sftp://restic@nas.example.com/srv/restic\n  host_key: ssh-ed25519 \
                  AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n  key: vault:backup-ssh\n  \
                  repository: vault:backup-repository\n";
    built(keeper).golden("backup", "backup/sftp");
}

#[test]
fn caddy() {
    // Two sites on two networks, one kept from the other's clients, and a
    // port that is none.
    let sites = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: private\n    \
                 role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: lab\n    \
                 role: provider\n    vlan: 20\n    address: 192.168.20.1/24\napps:\n  - name: wiki\n    \
                 description: The wiki\n    command: [/usr/bin/wiki]\n    isolated: false\n    \
                 port: 8080\n    reachable_from: [private]\n  - name: books\n    \
                 description: The books\n    command: [/usr/bin/books]\n    isolated: false\n    \
                 port: 8081\n    reachable_from: [private, lab]\n  - name: postgres\n    \
                 description: The database\n    command: [/usr/bin/postgres]\n    \
                 isolated: false\n    port: 5432\n    proxied: false\n    \
                 reachable_from: [private]\nvault:\n  unlock: passphrase\n";
    built(sites).golden("caddy", "caddy/sites");
    // And on a machine with an uplink: the wiki the internet reaches, with a
    // certificate of Let's Encrypt's, the books with one too, their
    // challenge on 80 alone -- and the resolvers it asks through it.
    let public = sites
        .replace(
            "apps:\n",
            "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\napps:\n",
        )
        .replace(
            "  - name: lab\n",
            "  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n  \
             - name: lab\n",
        )
        .replace(
            "    port: 8080\n",
            "    port: 8080\n    certificate: public\n",
        )
        .replace(
            "    port: 8081\n",
            "    port: 8081\n    certificate: public\n",
        )
        .replace(
            "vault:\n",
            "exposure:\n  apps: [wiki]\nacme:\n  email: ops@office.example.com\nvault:\n",
        );
    built(&public).golden("caddy", "caddy/public");
}

#[test]
fn postgres() {
    // Two databases on a machine with nothing to keep them on, and the same
    // on one with a pool, which the server waits for.
    let declared = "name: gw\npostgres:\n  databases:\n    - name: wiki\n    - name: shop\n\
                    acknowledge:\n  - warning: databases-in-memory\n    because: a test \
                    bench, which begins empty\n";
    built(declared).golden("postgres", "postgres/in-memory");
    let kept = "name: gw\ntarget: vm\npostgres:\n  databases:\n    - name: wiki\nstorage:\n  \
                pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
                subvolumes:\n        - name: srv\n          mount: /srv\nvm:\n  pools:\n    \
                - pool: data\n      size: 1GiB\n";
    built(kept).golden("postgres", "postgres/kept");
    // And two apps of one database, one writing, one reading, each told
    // where it is.
    let used = "name: gw\nusers:\n  - name: keeper\n    service: true\n  - name: seer\n    \
                service: true\npostgres:\n  databases:\n    - name: notes\n    - name: \
                archive\napps:\n  - name: notekeeper\n    description: Keeps the notes\n    \
                command: [/usr/bin/sleep, infinity]\n    isolated: true\n    user: keeper\n    \
                databases:\n      - name: notes\n  - name: noteseer\n    description: Reads \
                the notes\n    command: [/usr/bin/sleep, infinity]\n    isolated: true\n    user: \
                seer\n    databases:\n      - name: notes\n        access: read\n      - name: \
                archive\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
                bench, which begins empty\n";
    let built = built(used);
    built.golden("postgres", "postgres/apps");
    built.golden("apps", "apps/databases");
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
    // One with an address of its own and a site, one that takes its address
    // by DHCP and serves one too: answered as its address, and by its lease.
    built_assembled(base::neighbouring_router()).golden("networks", "networks/neighbours");
}

#[test]
fn a_machine_of_a_project_trusts_the_instance_s_root() {
    // The router of a project whose file server serves a site of the
    // internal CA, with the root `atomos vault ca` made bound to it.
    let mut gw = base::neighbouring_router();
    gw.trust
        .as_mut()
        .expect("the wiki is of the internal CA")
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
    let built = built_assembled(base::neighbouring_router());
    assert_eq!(built.written_by("trust"), "");
    assert!(
        !built
            .asked
            .iter()
            .any(|command| command == &["/usr/sbin/update-ca-certificates"])
    );
}

#[test]
fn the_kiosk() {
    built_example("lobby/kiosk.atomos.yaml").golden("kiosk", "kiosk/example");
}

#[test]
fn a_service() {
    let source = "name: gw\napps:\n  - name: app\n    description: The office's app\n    \
                  command: [/usr/bin/app, --serve]\n    isolated: true\n";
    built(source).golden("apps", "apps/isolated");
}

#[test]
fn drivers() {
    built("name: gw\ndrivers: [amd_graphics, intel_graphics, audio, wifi]\nsystem:\n  timezone: Europe/Berlin\n")
        .golden("drivers", "drivers/four");
}

#[test]
fn wireguard() {
    let gateway = "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
                   public: true\n  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n  - \
                   name: office\n    role: provider\n    vlan: 20\n    address: 10.98.0.1/24\ndns:\n  \
                   upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nwireguard:\n  - \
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
    ("dnsmasq", "a base module: what it writes is the networks'"),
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
