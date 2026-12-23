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
    // chrony and smartd on every machine, the keyring where the vault opens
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
        confined("", ""),
        ["chrony.service", "smartmontools.service"]
    );
    assert_eq!(
        confined(HOME, COHERENT),
        [
            "chrony.service",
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
            "chrony.service",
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
        [
            "chrony.service",
            "smartmontools.service",
            "atomos-ingress.service",
            "atomos-ingress@lan.service",
            "NetworkManager.service"
        ]
    );
    let gateway = claims_on(HOME, COHERENT);
    let measured = gateway
        .iter()
        .find(|expectation| expectation.id == "hardening:confined/chrony.service")
        .expect("measured");
    assert_eq!(
        measured.check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!(
                    "--threshold={}",
                    atomos_config::expectations::CLOCK_EXPOSURE
                ),
                "chrony.service",
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert!(
        gateway
            .iter()
            .any(|expectation| expectation.id == "hardening:running/unbound.service"),
        "and running"
    );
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
    // down; chrony under its drop-in; a service of the configuration's own.
    let fine = [
        "ssh.service",
        "dbus.service",
        "getty@tty1.service",
        "systemd-journald.service",
        "chrony.service",
        "site.service",
    ];
    assert_eq!(
        every_daemon_against(
            &fine,
            &["site.service"],
            &[("chrony.service", "90-atomos-hardening.conf")]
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

/// The script of the claim that the resolver runs under atomos's own unit,
/// run against a `systemctl` of the test's own that shows `shown` -- each
/// property's value, as `systemctl show -P` prints it -- and with the paths
/// it asks after under a root of the test's own, `present` there.
fn own_unit_against(shown: &[(&str, &str)], present: &[&str]) -> (bool, String) {
    use std::fmt::Write as _;
    let claim = claims_on(HOME, COHERENT)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:own_unit/unbound.service")
        .expect("claimed where the resolver is served");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let root = at.join("root");
    for path in present {
        let file = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(&file, "").expect("written");
    }
    let mut fake = String::from("#!/bin/sh\ncase \"$1 $2 $3 $4\" in\n");
    for (property, value) in shown {
        let _ = writeln!(
            fake,
            "  'show -P {property} unbound.service') printf '%s\\n' '{value}' ;;"
        );
    }
    fake.push_str("  *) echo ;;\nesac\n");
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    // The paths it asks after, under the test's root rather than the
    // machine's: the build machine's own are not the image's.
    let script = argv[2].replace("test ! -e /", &format!("test ! -e {}/", root.display()));
    let out = atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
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
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Requirement: the resolver runs under atomos's own unit and no other --
/// systemd reads it from `/etc`, as the `unbound` account, reloaded through
/// its control program, nothing run around its start -- and nothing of
/// Debian's unit, its helper or its System V script is on the machine
/// (Q-091, measurement 0225). Technique: decision table, one condition
/// broken a row. Oracle: the claim's own script against a `systemctl` of
/// the test's own, systemd 257's words for each property.
#[test]
fn the_resolver_s_own_unit_is_claimed_and_each_departure_from_it_fails() {
    use atomos_config::expectations::{RESOLVER_NOT_UNPACKED, RESOLVER_UNIT};
    // Claimed where the resolver is served, and nowhere else.
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("hardening:own_unit/")),
        "a machine that serves no network runs no resolver"
    );
    let claim = claims_on(HOME, COHERENT)
        .into_iter()
        .find(|expectation| expectation.id == "hardening:own_unit/unbound.service")
        .expect("claimed where the resolver is served");
    let Breaker::Commands { breaks, .. } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert!(breaks.contains("ExecStartPre=/usr/bin/true"), "{breaks}");

    let reload = "{ path=/usr/sbin/unbound-control ; argv[]=/usr/sbin/unbound-control reload ; \
                  ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; \
                  status=0/0 }";
    let atomos_s = [
        ("FragmentPath", RESOLVER_UNIT),
        ("User", "unbound"),
        ("ExecStartPre", ""),
        ("ExecStopPost", ""),
        ("ExecReload", reload),
    ];
    let (passed, said) = own_unit_against(&atomos_s, &[]);
    assert!(passed, "atomos's own unit, nothing of Debian's: {said}");

    let helper = "{ path=/usr/libexec/unbound-helper ; argv[]=/usr/libexec/unbound-helper \
                  chroot_setup ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; \
                  code=(null) ; status=0/0 }";
    let signalled = "{ path=/usr/bin/kill ; argv[]=/usr/bin/kill -HUP $MAINPID ; ignore_errors=no ; \
                     start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
    for (property, value) in [
        ("FragmentPath", "/usr/lib/systemd/system/unbound.service"),
        ("User", ""),
        ("User", "root"),
        ("ExecStartPre", helper),
        ("ExecStopPost", helper),
        ("ExecReload", signalled),
        ("ExecReload", ""),
    ] {
        let shown: Vec<(&str, &str)> = atomos_s
            .iter()
            .map(|&(name, atomos)| (name, if name == property { value } else { atomos }))
            .collect();
        let (passed, said) = own_unit_against(&shown, &[]);
        assert!(!passed, "{property}={value} passed: {said}");
    }
    for path in RESOLVER_NOT_UNPACKED {
        let (passed, said) = own_unit_against(&atomos_s, &[path]);
        assert!(!passed, "{path} on the machine passed: {said}");
    }
}
