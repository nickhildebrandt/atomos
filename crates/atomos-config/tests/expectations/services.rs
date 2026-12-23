// SPDX-License-Identifier: Apache-2.0

//! The daemons a machine runs: measured, confined, and broken by stopping
//! them.

use atomos_config::expectations::{Breaker, Check};

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME};

#[test]
fn a_service_that_runs_once_and_ends_is_measured_and_not_claimed_running() {
    // The fetcher of the DNS threat feeds and its loader (decision 0089).
    let claims = claims_on(HOME, COHERENT);
    for unit in ["atomos-feeds.service", "atomos-feeds-load.service"] {
        assert!(
            claims
                .iter()
                .any(|claim| claim.id == format!("hardening:confined/{unit}"))
        );
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id == format!("hardening:running/{unit}"))
        );
    }
}

#[test]
fn every_daemon_is_measured_where_it_runs() {
    // The clock's keeper and smartd on every machine -- the time service's
    // three units (decision 0207), and its server where the machine serves
    // time (roadmap M5.155) --, the keyring where the vault opens
    // at boot, NetworkManager where there are networks, Unbound where one is
    // served, and Kea and the service naming its leases where one is handed
    // addresses, and the fetcher of the DNS threat feeds and its loader where
    // the resolver asks upstream: each held under its ceiling, and running
    // -- smartd where it runs, real hardware, which its own claim knows, and
    // the two that run once and end not at all.
    let confined = |blocks: &str, source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .filter_map(|expectation| {
                expectation
                    .id
                    .strip_prefix("hardening:confined/")
                    .map(str::to_owned)
            })
            .collect()
    };
    assert_eq!(
        confined(HOME, COHERENT),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-wait.service",
            "atomos-time-serve.service",
            "smartmontools.service",
            "atomos-keyring.service",
            "atomos-feeds.service",
            "atomos-feeds-load.service",
            "atomos-ingress.service",
            "atomos-ingress@private.service",
            "NetworkManager.service",
            "unbound.service"
        ]
    );
    let pooled = HOME.replace(
        "    range: 192.168.10.0/24\n",
        "    range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n",
    );
    assert_eq!(
        confined(&pooled, COHERENT),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-wait.service",
            "atomos-time-serve.service",
            "smartmontools.service",
            "atomos-keyring.service",
            "atomos-feeds.service",
            "atomos-feeds-load.service",
            "atomos-ingress.service",
            "atomos-ingress@private.service",
            "atomos-ingress-clients.service",
            "NetworkManager.service",
            "unbound.service",
            "atomos-kea@private.service",
            "atomos-lease-names.service"
        ]
    );
    let pooled_claims = claims_on(&pooled, COHERENT);
    let running = |unit: &str| {
        pooled_claims
            .iter()
            .any(|expectation| expectation.id == format!("hardening:running/{unit}"))
    };
    assert!(running("atomos-kea@private.service"), "and running");
    // The clients' teller runs; the ingress program's oneshots are done.
    assert!(running("atomos-ingress-clients.service"));
    assert!(!running("atomos-ingress.service"));
    assert!(!running("atomos-ingress@private.service"));
    assert_eq!(
        confined(
            "networks:\n  - name: lan\n    internet: none\n",
            "networks:\n  - network: lan\n"
        ),
        // No wait for a clock nothing can set (decision 0207): no server
        // it reaches, no hypervisor's clock.
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "smartmontools.service",
            "atomos-ingress.service",
            "atomos-ingress@lan.service",
            "NetworkManager.service"
        ]
    );
    assert!(
        claims_on(HOME, COHERENT)
            .iter()
            .any(|expectation| expectation.id == "hardening:running/unbound.service"),
        "and running"
    );
}

#[test]
fn the_time_server_is_measured_under_its_ceiling_and_running_where_it_serves() {
    // Roadmap M5.155: where the machine serves time, `atomos-time serve`
    // under the ceiling its unit was measured to, and running -- systemd
    // starts it with its sockets.
    let gateway = claims_on(HOME, COHERENT);
    let measured = gateway
        .iter()
        .find(|expectation| expectation.id == "hardening:confined/atomos-time-serve.service")
        .expect("measured");
    assert_eq!(
        measured.check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!(
                    "--threshold={}",
                    atomos_config::expectations::TIME_SERVER_EXPOSURE
                ),
                "atomos-time-serve.service",
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert!(
        gateway
            .iter()
            .any(|expectation| expectation.id == "hardening:running/atomos-time-serve.service"),
        "and running"
    );
}

#[test]
fn the_time_service_s_units_are_measured_and_its_steerer_not_stopped() {
    // Decision 0207, where the time service keeps the clock: each of its
    // units under its ceiling, and running -- but the steerer, which
    // starts once a boot by its socket: stopped, nothing starts it again,
    // and whether it runs is `time:steerer_alone`'s. The wait for the
    // clock where anything can set it (a virtual machine reads its
    // hypervisor's): on a real machine that reaches no server, none.
    let confined = |blocks: &str, source: &str| -> Vec<String> {
        claims_on(blocks, source)
            .into_iter()
            .filter_map(|expectation| {
                expectation
                    .id
                    .strip_prefix("hardening:confined/")
                    .map(str::to_owned)
            })
            .collect()
    };
    assert_eq!(
        confined("", ""),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "smartmontools.service"
        ]
    );
    assert_eq!(
        confined("", "target: vm\n"),
        [
            "atomos-time-steer.service",
            "atomos-time.service",
            "atomos-time-wait.service",
            "smartmontools.service"
        ]
    );
    let minimal = claims("target: vm\n");
    let running_on = |unit: &str| {
        minimal
            .iter()
            .any(|expectation| expectation.id == format!("hardening:running/{unit}"))
    };
    assert!(running_on("atomos-time.service"));
    assert!(running_on("atomos-time-wait.service"));
    assert!(!running_on("atomos-time-steer.service"));
    let ceiling = |unit: &str| {
        let Some(Check::CommandSucceeds { argv }) = minimal
            .iter()
            .find(|expectation| expectation.id == format!("hardening:confined/{unit}"))
            .map(|expectation| &expectation.check)
        else {
            panic!("{unit} measured");
        };
        argv[2].clone()
    };
    for (unit, exposure) in [
        (
            "atomos-time-steer.service",
            atomos_config::expectations::TIME_STEERER_EXPOSURE,
        ),
        (
            "atomos-time.service",
            atomos_config::expectations::TIME_SYNCHRONISER_EXPOSURE,
        ),
        (
            "atomos-time-wait.service",
            atomos_config::expectations::TIME_WAITER_EXPOSURE,
        ),
    ] {
        assert_eq!(ceiling(unit), format!("--threshold={exposure}"), "{unit}");
    }
}

/// The script of the claim that every running service is confined or named,
/// run against a `systemctl` of the test's own that says `running` are
/// running, with `/etc` units for `ours` and each of `dropped_in` with a
/// drop-in of that name.
fn every_daemon_against(
    running: &[&str],
    ours: &[&str],
    dropped_in: &[(&str, &str)],
) -> (bool, String) {
    use std::fmt::Write as _;
    let claim = claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:every_daemon_confined_or_named")
        .expect("claimed on every machine");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-every-daemon-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let mut fake = String::from("#!/bin/sh\ncase \"$1 $2 $4\" in\n");
    let mut listed = String::new();
    for unit in running {
        let _ = writeln!(listed, "{unit} loaded active running something");
    }
    let _ = writeln!(fake, "  list-units*) printf '{listed}' ;;");
    for unit in ours {
        let _ = writeln!(
            fake,
            "  'show --property=FragmentPath {unit}') echo /etc/systemd/system/{unit} ;;"
        );
    }
    for (unit, drop_in) in dropped_in {
        let _ = writeln!(
            fake,
            "  'show --property=DropInPaths {unit}') \
             echo /etc/systemd/system/{unit}.d/{drop_in} ;;"
        );
    }
    fake.push_str(
        "  'show --property=FragmentPath '*) echo /usr/lib/systemd/system/$4 ;;\n  *) echo ;;\nesac\n",
    );
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn every_running_service_is_confined_or_named_with_its_reason() {
    // What a router runs: sshd and dbus as shipped, for the reasons written
    // down; Unbound under its drop-in; a service of the configuration's own.
    let fine = [
        "ssh.service",
        "dbus.service",
        "getty@tty1.service",
        "systemd-journald.service",
        "unbound.service",
        "site.service",
    ];
    assert_eq!(
        every_daemon_against(
            &fine,
            &["site.service"],
            &[("unbound.service", "90-atomos-hardening.conf")]
        ),
        (true, String::new())
    );
    // A daemon a package started, and nobody confined or named -- and one with
    // a drop-in that is not the hardening, which is not a confinement.
    let (passed, said) = every_daemon_against(
        &["ssh.service", "lighttpd.service", "rogue.service"],
        &[],
        &[("lighttpd.service", "10-timeout.conf")],
    );
    assert!(!passed, "{said}");
    assert!(
        said.contains("neither confined nor named: lighttpd.service rogue.service"),
        "every one is named: {said}"
    );
    // Each name is a reason: none may be said in fewer words than a sentence.
    for (pattern, why) in atomos_config::expectations::AS_SHIPPED {
        assert!(pattern.ends_with(".service"), "{pattern}");
        assert!(why.split(' ').count() > 5, "{pattern}: {why}");
    }
}

#[test]
fn a_running_service_is_broken_by_stopping_it_but_never_the_keyring() {
    // Q-230: stopped and started again -- but never the keyring holding the
    // vault open, which would want a passphrase nothing on the machine has.
    let expectations = claims_on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
         192.168.10.0/24\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: lan\n    role: provider\n  - network: wan\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    );
    let breaker = |unit: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == format!("hardening:running/{unit}"))
            .unwrap_or_else(|| panic!("{unit} is claimed running"))
            .breaker
            .clone()
    };
    assert!(
        matches!(breaker("atomos-keyring.service"), Breaker::Unbreakable(..)),
        "{:?}",
        breaker("atomos-keyring.service")
    );
    assert_eq!(
        breaker("unbound.service"),
        Breaker::Commands {
            breaks: "systemctl stop 'unbound.service'".to_owned(),
            mends: "systemctl start 'unbound.service'".to_owned(),
        }
    );
}
