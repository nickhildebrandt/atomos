// SPDX-License-Identifier: Apache-2.0

//! What a machine's services keep from one start to the next (decision
//! 0094): each place a dataset of the first pool's, what it keeps
//! outliving a reboot, and -- without a pool -- each place in memory, as
//! the build says.

use atomos_config::expectations::{Breaker, Check, Level};
use indoc::indoc;

use super::common::claims::{claim, claims_on};
use super::inside;

/// A project whose network `lan` hands out addresses, and runs DNS threat
/// protection, as a provider does by default.
const LEASED: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: lan
        range: 192.168.10.0/24
        vlan: 10
        dhcp: 192.168.10.100-192.168.10.200
      - name: wan
        internet: exposed
"};

/// The router of [`LEASED`]: it serves `lan` and goes out by `wan`.
const ROUTER: &str = indoc! {"
    vault:
      unlock: passphrase
    networks:
      - network: lan
        role: provider
      - network: wan
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
"};

/// A pool for [`ROUTER`], with a dataset of its own.
const POOL: &str = indoc! {"
    pools:
      - name: data
        disks: 2
        datasets:
          - name: srv
            path: /srv
"};

/// Requirement: STD-STRUCT-27 -- every machine claims that its start wrote
/// beside `/var` only the paths the state model declares and the places
/// the configuration mounts a filesystem at, once the machine settled,
/// broken by its kind. Technique: equivalence partitioning -- no pool and
/// no mount, a pool's dataset beside `/var`, a filesystem of `mounts`
/// beside `/var` and one below it, which `/var` already covers, and a
/// person, whose home their session writes. Oracle:
/// the state model's `BESIDE_VAR`, written down -- `atomos-init`'s own
/// files (decision 0054, Q-273) and the account databases' lock PID 1 takes
/// for a dynamic user (`lckpwdf(3)`), and k3s's link to a member's
/// kubeconfig, and nothing a start's programs make, which they write under
/// `/run` (the SSH host key, the connection table's files, a member's
/// kubeconfig; roadmap M15.125) -- and the configuration's paths.
#[test]
fn every_machine_claims_its_start_wrote_only_where_the_model_declares() {
    let identity = [
        "/etc/machine-id",
        "/etc/hostid",
        "/etc/hostname",
        "/etc/hosts",
        "/etc/.pwd.lock",
        "/etc/rancher/k3s/k3s.yaml",
    ];
    // k3s's link is declared for what it is, and says what would end it.
    let link = atomos_config::state::BESIDE_VAR
        .iter()
        .find(|row| row.path == "/etc/rancher/k3s/k3s.yaml")
        .expect("k3s's link declared");
    assert!(link.because.starts_with("a link to "), "{}", link.because);
    assert!(
        link.because
            .contains("a setting of k3s's that leaves the link out would end this row"),
        "{}",
        link.because
    );
    let mounts = "mounts:\n  - path: /srv/work\n    label: work\n  - path: /var/lib/scratch\n    \
                  label: scratch\n";
    for (host, beside) in [
        (ROUTER.to_owned(), &[][..]),
        // Where a filesystem is mounted, the image lays its place: no
        // start writes it, and what is written into it unmounted breaks.
        (format!("{ROUTER}{POOL}"), &[][..]),
        (format!("{ROUTER}{mounts}"), &[][..]),
        (
            format!("{ROUTER}users:\n  - name: ada\n    service: false\n"),
            &["/home/ada"][..],
        ),
    ] {
        let asked = claims_on(LEASED, &host);
        let written = claim(&asked, "state:written_where_declared");
        assert_eq!(written.level, Level::Three);
        assert_eq!(written.breaker, Breaker::OfItsKind);
        assert_eq!(written.origin.field, "(always)");
        assert_eq!(
            written.check,
            Check::WritesDeclared {
                declared: identity
                    .iter()
                    .chain(beside)
                    .map(|path| (*path).to_owned())
                    .collect(),
            },
            "{host}"
        );
    }
}

/// Verifies: REQ-PERM-155. Technique: partition. Oracle: specification (each place read
/// and written as the account that owns it, `_kea` and `atomos-feeds`).
#[test]
fn each_kept_place_is_claimed_its_dataset_s_and_to_outlive_a_reboot() {
    // Decision 0094, and CONTRIBUTING §7: every kept place gets a reboot
    // claim beside the storage claim of its dataset.
    let asked = claims_on(LEASED, &format!("{ROUTER}{POOL}"));
    for (place, content) in [
        ("/var/lib/kea", Some("/var/lib/kea/kea-leases4-*.csv")),
        (
            "/var/lib/atomos-feeds",
            Some("find /var/lib/atomos-feeds -maxdepth 1"),
        ),
    ] {
        // Its dataset, whose root its service's: the storage claim.
        claim(&asked, &format!("storage:owned{place}"));
        let outlived = claim(&asked, &format!("state:outlived{place}"));
        assert_eq!(outlived.origin.field, "pools.name");
        let Check::CommandSucceeds { argv } = inside(&outlived.check) else {
            panic!("{:?}", outlived.check);
        };
        assert!(
            argv[2].contains(&format!("'{place}/.atomos-outlived'")),
            "{argv:?}"
        );
        assert!(
            argv[2].contains(&format!("s|^outlived {place} ||p")),
            "{argv:?}"
        );
        // Kea's leases held to the witness besides, and the feeds' zones.
        assert!(
            content.is_some_and(|held| argv[2].contains(held)),
            "{argv:?}"
        );
        let Breaker::Commands { breaks, mends } = &outlived.breaker else {
            panic!("{:?}", outlived.breaker);
        };
        assert!(
            breaks.contains(&format!("echo 'outlived {place} 'broken")),
            "{breaks}"
        );
        // Whatever is read or written in the place, as its service's
        // account: never root following a link that account laid.
        let (user, owner) = if place == "/var/lib/kea" {
            ("_kea", "setpriv --reuid=_kea --regid=_kea --clear-groups")
        } else {
            (
                "atomos-feeds",
                "setpriv --reuid=atomos-feeds --regid=atomos-feeds --clear-groups",
            )
        };
        assert!(breaks.starts_with(&format!("{owner} sh -c ")), "{breaks}");
        assert!(
            mends.starts_with(&format!(
                "{owner} mv '{place}/.atomos-outlived'.kept '{place}/.atomos-outlived'"
            )) && mends.contains(&format!("$({owner} head -n 1 ")),
            "{mends}"
        );
        assert!(
            argv[2].contains(&format!("{owner} sh -c ")) && argv[2].contains("mktemp "),
            "{user}: {argv:?}"
        );
    }
    // Nothing is said to be in memory where the pool keeps it.
    assert!(
        !asked
            .iter()
            .any(|claim| claim.id.starts_with("state:in_memory"))
    );
}

#[test]
fn without_a_pool_each_place_is_claimed_in_memory_as_the_build_says() {
    let asked = claims_on(LEASED, ROUTER);
    let ids: Vec<&str> = asked
        .iter()
        .filter(|claim| claim.id.starts_with("state:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "state:written_where_declared",
            "state:in_memory/var/lib/kea",
            "state:in_memory/var/lib/atomos-feeds",
            "state:in_memory/var/lib/systemd/timesync",
            "state:in_memory/var/lib/systemd/timers"
        ]
    );
    let memory = claim(&asked, "state:in_memory/var/lib/kea");
    // Nothing mounted there: findmnt finds nothing, and fails.
    let Check::CommandSucceeds { argv } = &memory.check else {
        panic!("{:?}", memory.check);
    };
    assert_eq!(
        argv[2],
        "! findmnt --noheadings --mountpoint '/var/lib/kea'"
    );
    // Broken by a filesystem laid over the place, its directory made first:
    // a place whose service a socket starts is not there until the service
    // starts (the scan service's, M22.261). Mended by the filesystem taken
    // away (Technique: the one case each side; Oracle: mount(8), umount(8)).
    let Breaker::Commands { breaks, mends } = &memory.breaker else {
        panic!("{:?}", memory.breaker);
    };
    assert_eq!(
        breaks,
        "mkdir -p '/var/lib/kea' && mount -t tmpfs atomos-broken '/var/lib/kea'"
    );
    assert_eq!(mends, "umount '/var/lib/kea'");
}

/// Verifies: REQ-PERM-155. Technique: partition. Oracle: specification (the place read
/// and written as `atomos-time`, which owns it).
#[test]
fn a_machine_that_serves_nothing_keeps_its_clock_s_saved_time_and_the_timers_records_alone() {
    // A machine on the network, serving nothing: the places it keeps are
    // the last time its clock was known synchronised, which outlives a
    // reboot on its own dataset as its time service's account, and the
    // timers' records (roadmap M24.61), which every machine keeps -- their
    // dataset root's, outliving a reboot as root reads and writes it, the
    // account systemd keeps them as; nothing of either place's own held
    // besides the witness.
    let asked = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n",
        &format!("networks:\n  - network: wan\n{POOL}"),
    );
    let ids: Vec<&str> = asked
        .iter()
        .filter(|claim| claim.id.starts_with("state:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "state:written_where_declared",
            "state:outlived/var/lib/systemd/timesync",
            "state:outlived/var/lib/systemd/timers"
        ]
    );
    claim(&asked, "storage:owned/var/lib/systemd/timesync");
    claim(&asked, "storage:owned/var/lib/systemd/timers");
    let outlived = claim(&asked, "state:outlived/var/lib/systemd/timesync");
    let Check::CommandSucceeds { argv } = inside(&outlived.check) else {
        panic!("{:?}", outlived.check);
    };
    let owner = "setpriv --reuid=atomos-time --regid=atomos-time --clear-groups";
    assert!(
        argv[2].contains("'/var/lib/systemd/timesync/.atomos-outlived'")
            && argv[2].contains(&format!("{owner} sh -c ")),
        "{argv:?}"
    );
    let outlived = claim(&asked, "state:outlived/var/lib/systemd/timers");
    let Check::CommandSucceeds { argv } = inside(&outlived.check) else {
        panic!("{:?}", outlived.check);
    };
    assert!(
        argv[2].contains("setpriv --reuid=root --regid=root --clear-groups sh -c ")
            && argv[2].contains("'/var/lib/systemd/timers/.atomos-outlived'"),
        "{argv:?}"
    );
    // Without a pool, in memory, as the build says.
    let alone = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: wan\n",
    );
    let ids: Vec<&str> = alone
        .iter()
        .filter(|claim| claim.id.starts_with("state:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "state:written_where_declared",
            "state:in_memory/var/lib/systemd/timesync",
            "state:in_memory/var/lib/systemd/timers"
        ]
    );
}
