// SPDX-License-Identifier: Apache-2.0

//! The expectations a configuration implies.
//!
//! Derivation is a pure function of the parsed model, so all of this runs in
//! microseconds and belongs in the ordinary test run rather than behind a VM.

use std::collections::BTreeSet;

use atomos_config::expectations::{
    Breaker, Check, KERNEL_COMMAND_LINE, Level, Member, Speaks, TlsFrom, derive,
};
use atomos_config::parse;
use atomos_config::schema::{Port, Protocol};
use indoc::indoc;
use std::os::unix::fs::PermissionsExt as _;

fn config(source: &str) -> atomos_config::Config {
    parse("test.yaml", source).expect("fixture must parse")
}

#[test]
fn a_minimal_file_still_makes_claims() {
    // Defaults are claims too. A file that declares no timezone still promises
    // the system is on UTC, and that promise is checkable.
    let expectations = derive(&config("name: minimal\n"));
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "system:hostname/file",
        "system:hostname/live",
        "system:timezone/link",
        "system:timezone/live",
        "system:keyboard/file",
        "system:locale/file",
        "identity:image_id",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
}

#[test]
fn a_machine_that_never_sleeps_is_asked_so_and_one_that_may_is_not() {
    let ids = |source: &str| -> BTreeSet<String> {
        derive(&config(source))
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("system:sleep/"))
            .collect()
    };
    assert!(ids("name: minimal\n").is_empty());
    assert!(ids("name: minimal\nsystem:\n  sleep: allowed\n").is_empty());
    assert_eq!(
        ids("name: minimal\nsystem:\n  sleep: never\n"),
        [
            "system:sleep/lid",
            "system:sleep/lid-file",
            "system:sleep/never-file",
            "system:sleep/refused"
        ]
        .map(str::to_owned)
        .into()
    );
    // Said of the line the field is on.
    let never = derive(&config("name: minimal\nsystem:\n  sleep: never\n"));
    let lid = never
        .iter()
        .find(|expectation| expectation.id == "system:sleep/lid")
        .expect("the claim");
    assert_eq!(
        (lid.origin.field.as_str(), lid.origin.line),
        ("system.sleep", Some(3))
    );
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    let expectations = derive(&config("name: minimal\n"));
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/file")
        .expect("hostname claim");
    assert_eq!(
        hostname.check,
        Check::FileEquals {
            path: "/etc/hostname".to_owned(),
            content: "minimal".to_owned()
        }
    );
    // Not written as a host name, and so said of the line its name is
    // written on: the name is what it is.
    assert_eq!(hostname.origin.field, "name");
    assert_eq!(hostname.origin.line, Some(1));
}

#[test]
fn a_declared_value_carries_the_line_it_was_written_on() {
    let source = indoc! {"
        name: gw
        system:
          hostname: gw01
    "};
    let expectations = derive(&config(source));
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/live")
        .expect("hostname claim");
    assert_eq!(
        hostname.origin.line,
        Some(3),
        "a failure must be able to point at the declaration"
    );
    assert_eq!(hostname.origin.field, "system.hostname");
}

#[test]
fn every_setting_is_proven_against_the_running_system_not_only_the_file() {
    // Level 1 is never proof on its own (§7). Each setting must have a claim
    // that asks the system, not only one that reads back a file.
    //
    // The keyboard was the one exception for a while, because nothing in the
    // image applied a console keymap and a permanently red claim is how a
    // check teaches people to ignore checks. It is not an exception any more:
    // console-setup applies it and the claim asks the console what it is
    // holding (Q-045).
    let expectations = derive(&config("name: minimal\n"));
    for area in ["hostname", "timezone", "keyboard", "locale"] {
        let has_live = expectations.iter().any(|expectation| {
            expectation.id.starts_with(&format!("system:{area}"))
                && expectation.level >= Level::Three
        });
        assert!(has_live, "{area} is only checked at level 1");
    }
}

#[test]
fn negative_claims_are_derived_too() {
    // Claims that fail on a machine where something is there that should
    // not be: root reachable by a password, the image's own filesystem
    // blocked.
    let expectations = derive(&config("name: minimal\n"));
    for id in ["system:root/no_password", "hardening:blocked/not_squashfs"] {
        assert!(
            expectations.iter().any(|expectation| expectation.id == id),
            "{id}: nothing is checked from the side that should fail"
        );
    }
}

#[test]
fn derivation_is_deterministic() {
    // §13: the same configuration yields a byte-identical expectation set. Two
    // separate parses, because a stray pointer or hash order would show here.
    let source = indoc! {"
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let first = derive(&config(source));
    let second = derive(&config(source));
    assert_eq!(first, second);
    assert_eq!(
        format!("{first:?}"),
        format!("{second:?}"),
        "the rendered form must match too, since it is what gets embedded"
    );
}

#[test]
fn identifiers_are_unique() {
    // Two claims sharing an identifier means one of them cannot be reported or
    // skipped by name.
    let source = indoc! {"
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let expectations = derive(&config(source));
    let unique: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(unique.len(), expectations.len(), "duplicate expectation id");
}

#[test]
fn a_description_is_claimed_when_present_and_not_when_absent() {
    let with = derive(&config("name: gw\ndescription: a gateway\n"));
    assert!(
        with.iter()
            .any(|expectation| expectation.id == "identity:pretty_name")
    );

    let without = derive(&config("name: gw\n"));
    assert!(
        !without
            .iter()
            .any(|expectation| expectation.id == "identity:pretty_name")
    );
}

#[test]
fn every_declared_package_is_claimed_installed() {
    let source = indoc! {"
        name: gw
        packages:
          - vim
          - tcpdump
    "};
    let expectations = derive(&config(source));
    for package in ["vim", "tcpdump"] {
        assert!(
            expectations
                .iter()
                .any(|expectation| expectation.id == format!("packages:installed/{package}")),
            "no claim for {package}"
        );
    }
    // dpkg's record of the package, by its whole name: `vim` is not found
    // in the record of `vim-common`.
    let listed = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:listed/vim")
        .expect("the listed claim");
    assert_eq!(
        listed.check,
        Check::FileContains {
            path: "/var/lib/dpkg/status".to_owned(),
            needle: "Package: vim\n".to_owned(),
        }
    );
}

#[test]
fn declaring_packages_claims_none_was_left_half_installed() {
    // The negative half. A package left unpacked but unconfigured reports
    // success from apt and breaks at first boot.
    let source = "name: gw\npackages:\n  - vim\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:none_half_installed")
        .expect("the half-installed claim");
    // Every state dpkg leaves a package in half-way, not only `unpacked`:
    // anything that is not installed, removed with its configuration kept,
    // or not there at all.
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("db:Status-Status"), "{script}");
    assert!(
        script.contains("grep -qvxE 'installed|config-files|not-installed'"),
        "{script}"
    );
}

#[test]
fn a_file_with_no_packages_makes_no_package_claims() {
    let expectations = derive(&config("name: gw\n"));
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id.starts_with("packages:")),
        "claims must follow from declarations, not exist regardless"
    );
}

#[test]
fn an_account_is_claimed_to_have_no_usable_password() {
    // Section 20: key pairs only. The claim that matters is the negative one.
    let source = "name: gw\nusers:\n  - name: nick\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:no_password/nick")
        .expect("the no-password claim");
    // Locked, asked for positively: an empty password field (`NP`) is a way
    // in too, and it does not contain `P ` after the name.
    assert!(
        matches!(&claim.check, Check::CommandOutputContains { needle, .. } if needle == "nick L "),
        "{:?}",
        claim.check
    );
    // The account database's answer, and said as such: trying a password on
    // the running system would need a password to try.
    assert_eq!(claim.level, Level::Two);

    // What runs as the account is the kernel's answer.
    let runs = expectations
        .iter()
        .find(|expectation| expectation.id == "users:runs_as/nick")
        .expect("a process runs as it");
    assert_eq!(runs.level, Level::Three);
}

#[test]
fn a_declared_key_is_claimed_present_by_its_body_not_its_comment() {
    let expectations = derive(&config(COHERENT));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:key/nick/0")
        .expect("the key claim");
    let Check::FileContains { path, needle } = &claim.check else {
        panic!("expected a file check");
    };
    assert_eq!(path, "/home/nick/.ssh/authorized_keys");
    assert_eq!(needle, "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse");
    assert!(!needle.contains("@ws"), "the comment is free text");
}

#[test]
fn group_membership_is_proven_against_the_running_system() {
    let source = "name: gw\nusers:\n  - name: nick\n    groups: [sudo]\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:group/nick/sudo")
        .expect("the group claim");
    assert!(
        claim.level >= Level::Three,
        "reading /etc/group is not proof"
    );
}

#[test]
fn a_declared_shell_is_claimed_against_the_line_it_was_written_on() {
    let source = indoc! {"
        name: gw
        users:
          - name: svc
            shell: /usr/sbin/nologin
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:shell/svc")
        .expect("the shell claim");
    assert_eq!(claim.origin.field, "users.shell");
    assert_eq!(claim.origin.line, Some(4));
}

// --- networks and ssh --------------------------------------------------

const COHERENT: &str = indoc! {"
    name: gw
    users:
      - name: nick
      - name: archivist
    networks:
      - name: private
        role: provider
        vlan: 10
        address: 192.168.10.1/24
      - name: external
        role: consumer
        address: pppoe
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
        internet: exposed
    ssh:
      reachable_from: [private]
      users:
        - user: nick
          keys:
            - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

#[test]
fn what_answers_on_each_network_is_claimed_to_be_what_the_ruleset_opens_there_and_no_more() {
    // Round 14's security scan by default: every TCP port asked on each of
    // the machine's networks from that network, and the ruleset's openings
    // there the answer -- of UDP what a scanner can tell answering, which a
    // WireGuard access's port never is.
    let expectations = derive(&config(
        &format!(
            "{COHERENT}wireguard:\n  - network: vpn\n    peers:\n      - name: phone\n        \
         key: xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n        address: 10.99.0.2\n"
        )
        .replace(
            "  - name: external\n    role: consumer\n    address: pppoe\n",
            "  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n  - name: external\n    \
         role: consumer\n    address: pppoe\n",
        ),
    ));
    let ports = |network: &str| {
        let Check::Exposed {
            network: asked,
            on,
            ports,
            answered,
        } = check_of(&expectations, &format!("firewall:answers/{network}"))
        else {
            panic!("a scan of {network}");
        };
        assert_eq!(
            (asked.as_str(), on.as_str(), answered),
            (network, network, true)
        );
        ports
            .iter()
            .map(|port| format!("{}/{}", port.protocol.word(), port.number))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ports("private"),
        ["tcp/22", "tcp/53", "udp/53", "udp/123"],
        "SSH, the resolver both ways, the clock: no DHCP where nothing is handed out"
    );
    assert!(
        ports("external").is_empty(),
        "WireGuard's port answers no scanner"
    );
}

#[test]
fn the_world_s_resolvers_are_asked_only_where_the_machine_has_a_way_to_them() {
    // A machine that serves a network and has no way out reaches a resolver
    // on its own network, and the world only through it: one on the
    // internet it could not reach is refused (Q-268), and one it reaches
    // through its way out is the world's.
    let source = indoc! {"
        name: gw
        networks:
          - name: lan
            role: provider
            vlan: 10
            address: 192.168.10.1/24
        dns:
          upstream: [192.168.10.53, 192.168.10.54]
    "};
    let ids = |source: &str| -> Vec<String> {
        derive(&config(source))
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("dns:"))
            .collect()
    };
    let asked = ids(source);
    for written in [
        "dns:upstream/192.168.10.53",
        "dns:reaches/192.168.10.53",
        "dns:reaches/192.168.10.54",
        "dns:asks_nowhere_else",
        // What it answers for the world, it answers through them.
        "dns:answers_for_the_world",
    ] {
        assert!(asked.iter().any(|id| id == written), "{written}: {asked:?}");
    }
    // One on the internet, with no way to it, is no resolver of its.
    assert!(parse("test.yaml", &source.replace("192.168.10.54", "9.9.9.9")).is_err());
    // Through the network it marks public, the world is reached.
    let public = ids(&source
        .replace("192.168.10.53, 192.168.10.54", "9.9.9.9, 149.112.112.112")
        .replace(
            "networks:\n",
            "networks:\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n",
        ));
    for world in [
        "dns:reaches/9.9.9.9",
        "dns:answers_for_the_world",
        "dns:validates",
    ] {
        assert!(public.iter().any(|id| id == world), "{world}: {public:?}");
    }
}

#[test]
fn a_resolver_that_asks_only_the_internet_is_claimed_to_pass_on_no_private_address() {
    // The world the prober stands for answers rebinding.example with a
    // private address; the machine's resolver must give nothing of it.
    // An answer, and not a resolver that reached nothing, whose empty answer
    // has no address in it either.
    let gateway = derive(&config(COHERENT));
    let Check::CommandSucceeds { argv: asked } = check_of(&gateway, "dns:refuses_rebinding") else {
        panic!("a command that succeeds");
    };
    let script = &asked[2];
    assert!(
        script.contains("dig +time=3 +tries=1 rebinding.example"),
        "{script}"
    );
    assert!(
        script.contains("grep -qE 'status: (NOERROR|NXDOMAIN)'"),
        "{script}"
    );
    assert!(
        script.contains("! printf '%s\\n' \"$said\" | grep -qF '192.168.1.5'"),
        "{script}"
    );
    // An office's own resolver answers with private addresses as a matter of
    // course: no such claim where one is asked.
    let office = derive(&config(
        &COHERENT.replace("upstream: [9.9.9.9,", "upstream: [10.0.0.53,"),
    ));
    assert!(
        !office
            .iter()
            .any(|claim| claim.id == "dns:refuses_rebinding"),
        "{:?}",
        office.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
}

#[test]
fn the_network_is_claimed_to_wait_for_the_firewall_wherever_there_is_one() {
    // A machine with no network has no NetworkManager to wait.
    let minimal = derive(&config("name: minimal\n"));
    assert!(
        !minimal
            .iter()
            .any(|expectation| expectation.id == "firewall:before_the_network")
    );
    let gateway = derive(&config(COHERENT));
    let Check::CommandSucceeds { argv } = check_of(&gateway, "firewall:before_the_network") else {
        panic!("a script")
    };
    // The script, against a systemctl that answers as systemd would: the
    // firewall's unit among what NetworkManager requires and among what it
    // starts after, and a name that only begins like it is not it.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-systemctl-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    for (requires, after, holds) in [
        (
            "dbus.socket nftables.service",
            "network-pre.target nftables.service",
            true,
        ),
        ("dbus.socket", "network-pre.target nftables.service", false),
        ("nftables.service", "network-pre.target", false),
        ("nftables.service.d", "nftables.service", false),
    ] {
        let program = stand_in.join("systemctl");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\ncase \"$2\" in --property=Requires) echo '{requires}' ;; \
                 --property=After) echo '{after}' ;; esac\n"
            ),
        )
        .expect("a stand-in");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("runnable");
        let ran = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{requires} / {after}");
    }
}

/// chrony's list of what it may select from, as chronyd 4.6.1 printed it
/// with four NTS sources, one a network named that could not prove its
/// address, and a plain one added by hand that `authselectmode require` made
/// noselect: following the first network's.
const SELECTED: &str = "\
P,192.53.103.108,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000125033,0.000132894,Normal
P,194.94.95.123,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000241504,0.000229135,Normal
*,192.0.2.123,Y,-,P,-,-,-,-,P,-,-,-,18,1.0,-0.000111252,0.000111528,Normal
M,192.0.2.124,Y,-,P,-,-,-,-,P,-,-,-,0,1.0,0.000000000,0.000000000,Not synchronised
N,192.0.2.125,N,-,-,-,-,-,N,-,-,-,-,0,1.0,0.000000000,0.000000000,Not synchronised
";

/// Whether `argv` succeeds with a `chronyc` that prints `said` -- or, where
/// it is `None`, cannot talk to the daemon.
fn with_chronyc(argv: &[String], said: Option<&str>) -> bool {
    // A directory of each call's own: the tests that ask run side by side.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-chronyc-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let stand_in = temporary.path();
    std::fs::write(stand_in.join("said"), said.unwrap_or_default()).expect("written");
    let program = stand_in.join("chronyc");
    std::fs::write(
        &program,
        match said {
            Some(_) => format!("#!/bin/sh\ncat '{}/said'\n", stand_in.display()),
            None => "#!/bin/sh\necho 506 Cannot talk to daemon >&2\nexit 1\n".to_owned(),
        },
    )
    .expect("a stand-in");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("runnable");
    let ran = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
        .status()
        .expect("sh runs");
    ran.success()
}

#[test]
fn what_the_resolver_passes_on_is_checked_unless_the_configuration_says_not() {
    // Q-151: every answer checked, and claimed so -- that one checked is
    // marked so, and the world's forged one refused.
    let checked = derive(&config(COHERENT));
    let validates = checked
        .iter()
        .find(|claim| claim.id == "dns:validates")
        .expect("claimed");
    assert_eq!(validates.origin.field, "dns.upstream");
    assert!(
        checked
            .iter()
            .any(|claim| claim.id == "dns:refuses_forgeries")
    );
    // Said in so many words: the claims point there.
    let said = derive(&config(&COHERENT.replace(
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: true\n",
    )));
    let validates = said
        .iter()
        .find(|claim| claim.id == "dns:validates")
        .expect("claimed");
    assert_eq!(
        (
            validates.origin.field.as_str(),
            validates.origin.line.is_some()
        ),
        ("dns.dnssec", true)
    );
    // Off: nothing is claimed of the signatures; the warning says the rest.
    let unchecked = derive(&config(&COHERENT.replace(
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n",
    )));
    assert!(
        !unchecked
            .iter()
            .any(|claim| claim.id == "dns:validates" || claim.id == "dns:refuses_forgeries"),
        "{:?}",
        unchecked.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    assert!(
        unchecked
            .iter()
            .any(|claim| claim.id == "dns:answers_for_the_world")
    );
}

#[test]
fn the_clock_follows_only_what_proved_who_it_is() {
    // Q-150: every machine's servers speak NTS, and none that has not proven
    // who it is may set the clock.
    let minimal = derive(&config("name: minimal\n"));
    let Check::CommandSucceeds { argv } = check_of(&minimal, "time:authenticated") else {
        panic!("a script");
    };
    assert!(
        with_chronyc(&argv, Some(SELECTED)),
        "noselect where unproven"
    );
    // A plain source chrony would select: the line the breaker makes.
    let selectable = SELECTED.replace(
        "N,192.0.2.125,N,-,-,-,-,-,N,",
        "?,192.0.2.125,N,-,-,-,-,-,-,",
    );
    assert!(!with_chronyc(&argv, Some(&selectable)));
    // Nothing chrony says is not an answer.
    assert!(!with_chronyc(&argv, None));
    // And with no source at all there is nothing unproven to select.
    assert!(with_chronyc(&argv, Some("")));
    let authenticated = minimal
        .iter()
        .find(|claim| claim.id == "time:authenticated")
        .expect("claimed");
    assert_eq!(authenticated.origin.line, None, "atomos's own servers");
    let Breaker::Commands { breaks, mends } = &authenticated.breaker else {
        panic!("commands");
    };
    assert!(breaks.contains("authselectmode ignore"), "{breaks}");
    assert!(
        breaks.contains("systemctl reset-failed chrony.service && systemctl restart"),
        "{breaks}"
    );
    assert!(mends.starts_with("rm /etc/chrony/conf.d/"), "{mends}");
}

#[test]
fn a_machine_with_a_way_to_its_servers_follows_one() {
    // Nothing to follow without a network: the prober, a machine with no
    // network of its own, keeps its clock and claims no more.
    let minimal = derive(&config("name: minimal\n"));
    assert!(!minimal.iter().any(|claim| claim.id == "time:synchronised"));
    // Nor where it only runs networks and names no server: its way out is
    // nobody's here.
    let served = derive(&config(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n",
    ));
    assert!(!served.iter().any(|claim| claim.id == "time:synchronised"));
    // Nor where it joins a network it does not mark public: no default
    // route is on it, and the internet is nowhere -- nor its resolvers.
    let inward = derive(&config(
        &COHERENT
            .replace("    internet: exposed\n", "")
            .replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", ""),
    ));
    assert!(!inward.iter().any(|claim| claim.id == "time:synchronised"));
    // The network it marks public is its way out; servers it names are on
    // any network it has.
    let joined = derive(&config(COHERENT));
    let Check::CommandSucceeds { argv } = check_of(&joined, "time:synchronised") else {
        panic!("a script");
    };
    let synchronised = joined
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("claimed");
    assert_eq!(synchronised.level, Level::Four);
    assert!(with_chronyc(&argv, Some(SELECTED)));
    // Following a source that proved nothing is not following one that did.
    let unproven = SELECTED.replace("*,192.0.2.123,Y,", "*,192.0.2.123,N,");
    assert!(!with_chronyc(&argv, Some(&unproven)));
    // Every source offline: the breaker's state, nothing selected.
    let offline = SELECTED.replace("*,192.0.2.123", "S,192.0.2.123");
    assert!(!with_chronyc(&argv, Some(&offline)));
    assert!(!with_chronyc(&argv, None));

    let named = derive(&config(&format!(
        "{}time:\n  servers: [192.168.10.5]\n",
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    )));
    let synchronised = named
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("servers it names are on a network it has");
    assert_eq!(synchronised.origin.line, Some(14));
    // A name, though, is asked of the world's resolvers, which only the
    // network marked public reaches: on a machine with none, the clock it
    // names is claimed of nobody.
    let by_name = derive(&config(&format!(
        "{}time:\n  servers: [clock.example.net]\n",
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n"
    )));
    assert!(!by_name.iter().any(|claim| claim.id == "time:synchronised"));
}

#[test]
fn the_clock_is_kept_everywhere_and_answers_where_it_is_served() {
    // Every machine keeps time; a machine that runs a network serves it, and
    // is asked for it on its own address there -- without the prefix, which
    // is how a client addresses it (Q-091).
    let minimal = derive(&config("name: minimal\n"));
    let ids: Vec<&str> = minimal
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(ids.contains(&"time:kept"), "{ids:?}");
    assert!(
        !ids.iter().any(|id| id.starts_with("time:answers")),
        "{ids:?}"
    );
    // And on every machine nothing holds chrony's command port, which any
    // account could reach: the kernel's own list of UDP sockets, read for
    // port 323 in hex, after the address and before the next column.
    let closed = check_of(&minimal, "time:command_closed");
    assert_eq!(
        closed,
        Check::CommandSucceeds {
            argv: argv(&[
                "sh",
                "-c",
                "! grep -q ':0143 ' /proc/net/udp /proc/net/udp6"
            ])
        }
    );
    assert_eq!(format!("{:04X}", 323), "0143");

    let gateway = derive(&config(COHERENT));
    let answers: Vec<_> = gateway
        .iter()
        .filter(|expectation| expectation.id.starts_with("time:answers/"))
        .collect();
    assert_eq!(
        answers.len(),
        1,
        "one served network, one claim: {answers:?}"
    );
    assert_eq!(answers[0].id, "time:answers/private");
    assert_eq!(answers[0].level, Level::Three);
    assert_eq!(
        answers[0].check,
        Check::ClockAnswers {
            address: "192.168.10.1".to_owned()
        }
    );
    assert!(
        answers[0].origin.line.is_some(),
        "from the role that serves"
    );
}

#[test]
fn every_daemon_is_measured_where_it_runs() {
    // chrony and smartd on every machine, the keyring where the vault opens
    // at boot, NetworkManager where there are networks, and dnsmasq where one
    // is served: each held under its ceiling, and running -- smartd where it
    // runs, real hardware, which its own claim knows.
    let confined = |source: &str| -> Vec<String> {
        derive(&config(source))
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
        confined("name: minimal\n"),
        ["chrony.service", "smartmontools.service"]
    );
    assert_eq!(
        confined(COHERENT),
        [
            "chrony.service",
            "smartmontools.service",
            "atomos-keyring.service",
            "NetworkManager.service",
            "dnsmasq.service"
        ]
    );
    let joins = indoc! {"
        name: client
        networks:
          - name: lan
            role: consumer
            address: dhcp
    "};
    assert_eq!(
        confined(joins),
        [
            "chrony.service",
            "smartmontools.service",
            "NetworkManager.service"
        ]
    );
    let gateway = derive(&config(COHERENT));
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
            .any(|expectation| expectation.id == "hardening:running/dnsmasq.service"),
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
    let claim = derive(&config("name: minimal\n"))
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
    let systemctl = at.join("systemctl");
    std::fs::write(&systemctl, fake).expect("written");
    std::fs::set_permissions(
        &systemctl,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("executable");
    let out = std::process::Command::new(&argv[0])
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

/// A kiosk run by this account, showing this address.
fn a_kiosk_of(user: &str, url: &str) -> String {
    format!(
        "name: lobby\nusers:\n  - name: {user}\n    service: true\nkiosk:\n  user: \
         {user}\n  url: \"{url}\"\n"
    )
}

#[test]
fn a_kiosk_is_claimed_running_showing_its_page_and_confined_as_a_browser() {
    let none = derive(&config("name: minimal\n"));
    assert!(
        !none
            .iter()
            .any(|expectation| expectation.id.starts_with("kiosk:")),
        "no kiosk, no claim"
    );

    let claims: Vec<_> = derive(&config(&a_kiosk_of("kiosk", "https://example.com/lobby")))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("kiosk:"))
        .collect();
    let ids: Vec<&str> = claims
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "kiosk:running",
            "kiosk:shows",
            "kiosk:as",
            "kiosk:display",
            "kiosk:hardened",
            "kiosk:kept",
            "kiosk:devices"
        ]
    );
    // What it can open, asked inside its own mount namespace: no block
    // device, and -- drawing -- the input it is handed.
    let Check::CommandSucceeds { argv } = &claims[6].check else {
        panic!("a script: {:?}", claims[6].check);
    };
    assert!(
        argv[2].contains("nsenter") && argv[2].contains("find /dev -type b"),
        "{}",
        argv[2]
    );
    assert!(argv[2].contains("[ -d /dev/input ]"), "{}", argv[2]);
    // What it keeps, in a file system of its own, a tenth of the memory.
    let Check::CommandSucceeds { argv } = &claims[5].check else {
        panic!("a script: {:?}", claims[5].check);
    };
    assert!(
        argv[2].contains("stat -f -c %T /var/lib/atomos-kiosk"),
        "{}",
        argv[2]
    );
    let hardened = &claims[4];
    let Check::CommandSucceeds { argv } = &hardened.check else {
        panic!("a script: {:?}", hardened.check);
    };
    for property in [
        "'MemoryDenyWriteExecute=no'",
        "'ProcSubset=all'",
        "'RestrictNamespaces=net pid user'",
        "'NoNewPrivileges=yes'",
        "'ProtectSystem=strict'",
    ] {
        assert!(argv[2].contains(property), "{property} in {}", argv[2]);
    }
    assert_eq!(hardened.level, Level::Two);
}

#[test]
fn an_application_is_claimed_shown_on_what_it_is_shown_on_and_confined_as_any_service() {
    let claims = |kiosk: &str| -> Vec<(String, String)> {
        derive(&config(&format!(
            "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n{kiosk}"
        )))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("kiosk:"))
        .map(|expectation| {
            (
                expectation.id.clone(),
                format!("{:?} {}", expectation.check, expectation.origin.field),
            )
        })
        .collect()
    };
    let console =
        claims("  user: kiosk\n  command: [/usr/bin/htop, -d, '10']\n  display: console\n");
    let said = |id: &str| {
        console.iter().find(|(claim, _)| claim == id).map_or_else(
            || panic!("no {id} in {console:?}"),
            |(_, said)| said.clone(),
        )
    };
    assert!(
        said("kiosk:shows").contains("'/usr/bin/htop'"),
        "{}",
        said("kiosk:shows")
    );
    assert!(said("kiosk:shows").ends_with(" kiosk.command"));
    assert!(
        said("kiosk:as").contains("User=kiosk\\n"),
        "{}",
        said("kiosk:as")
    );
    assert!(said("kiosk:as").ends_with(" kiosk.user"));
    assert!(
        said("kiosk:display").contains("/dev/tty1"),
        "{}",
        said("kiosk:display")
    );
    assert!(
        said("kiosk:hardened").contains("'MemoryDenyWriteExecute=yes'"),
        "no browser's exceptions: {}",
        said("kiosk:hardened")
    );
}

#[test]
fn the_page_is_claimed_shown_by_a_browser_of_the_account_s_with_its_address() {
    // A process called chromium, of this test's own account, started with the
    // address -- one with a quote in it, which the script has to say as it is.
    let account = std::process::Command::new("id")
        .arg("-un")
        .output()
        .expect("id runs");
    let account = String::from_utf8(account.stdout)
        .expect("text")
        .trim()
        .to_owned();
    let url = "https://example.com/it's";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-kiosk-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    // A link rather than a copy: a program written here can be held open by
    // another test's fork at the moment it is run, which the kernel refuses
    // with "text file busy"; a link writes nothing, and the process still
    // has the name it was started by.
    let chromium = at.join("chromium");
    std::os::unix::fs::symlink("/bin/sh", &chromium).expect("a program called chromium");
    let mut browser = std::process::Command::new(&chromium)
        .args(["-c", "sleep 30; :", url])
        .spawn()
        .expect("it runs");
    // Until the copy has its own name in /proc, which it has once it runs.
    std::thread::sleep(std::time::Duration::from_millis(200));

    let asked = |user: &str, url: &str| {
        let claim = derive(&config(&a_kiosk_of(user, url)))
            .into_iter()
            .find(|expectation| expectation.id == "kiosk:shows")
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .status()
            .expect("sh runs")
            .success()
    };
    let shown = asked(&account, url);
    let elsewhere = asked(&account, "https://example.com/other");
    let somebody_else = asked("nobodyatall", url);
    let _ = browser.kill();
    let _ = browser.wait();
    assert!(shown, "the page, shown by {account}'s chromium");
    assert!(!elsewhere, "another page is not this one");
    assert!(!somebody_else, "nor is another account's browser");
}

#[test]
fn reachability_is_claimed_from_both_sides() {
    // The canonical case: naming one network says something about all of them.
    let expectations = derive(&config(COHERENT));
    let reachable = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:reachable/private")
        .expect("the positive claim");
    assert!(matches!(
        reachable.check,
        Check::PortReachableFrom {
            port: Port {
                protocol: Protocol::Tcp,
                number: 22
            },
            ..
        }
    ));

    let unreachable = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:unreachable/external")
        .expect("the negative claim");
    assert!(matches!(
        unreachable.check,
        Check::PortNotReachableFrom {
            port: Port {
                protocol: Protocol::Tcp,
                number: 22
            },
            ..
        }
    ));
    assert_eq!(
        unreachable.level,
        Level::Four,
        "asked from outside, not of the host"
    );

    // And where it answers, it is audited as a client meets it -- from there,
    // and nowhere it does not answer.
    let audited = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:audited/private")
        .expect("the audit");
    assert_eq!(
        audited.check,
        Check::SshAudited {
            network: "private".to_owned(),
            on: "private".to_owned()
        }
    );
    assert_eq!(audited.level, Level::Four);
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:audited/external"),
        "nothing to audit where it does not answer"
    );
}

#[test]
fn an_account_not_granted_access_is_claimed_to_be_denied() {
    let expectations = derive(&config(COHERENT));
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:denied/archivist"),
        "adding an account must not quietly add a way in"
    );
}

#[test]
fn a_security_key_is_claimed_accepted_and_only_when_touched() {
    let source = indoc! {"
        name: gw
        users:
          - name: nick
          - name: ada
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys:
                - sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== nick@token
            - user: ada
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:security_key/nick")
        .expect("the security-key claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("sshd's own reading: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("sshd -T -C user=nick"), "{script}");
    assert!(
        script.contains("pubkeyauthoptions touch-required"),
        "{script}"
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:security_key/ada"),
        "an account without one has no such claim"
    );
}

#[test]
fn no_ssh_block_claims_the_port_is_shut_on_every_network() {
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 20
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let expectations = derive(&config(source));
    for network in ["private", "external"] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == format!("ssh:closed/{network}"))
            .unwrap_or_else(|| panic!("no closed claim for {network}"));
        assert!(matches!(claim.check, Check::PortNotReachableFrom { .. }));
    }
}

#[test]
fn a_consumer_network_is_claimed_to_serve_nothing() {
    let expectations = derive(&config(COHERENT));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:serves_nothing/external")
        .expect("the consumer negative");
    // The exact line, as a yes or no: a substring would find `external` in
    // `interface=external2`, and a failing grep has no output to look in.
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    assert!(
        argv.last()
            .is_some_and(|script| script.contains("grep -qsx 'interface=external'")),
        "{argv:?}"
    );
}

#[test]
fn generating_a_key_claims_none_of_it_reached_the_image() {
    let source = indoc! {"
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "hardening:no_private_keys")
        .expect("the private-key claim");
    assert!(matches!(claim.check, Check::NoPrivateKeyMaterial { .. }));
}

#[test]
fn every_image_is_asked_for_private_keys_and_not_only_the_ones_that_made_one() {
    // It was once derived from `keys: generate`, which is the case somebody
    // would have thought of. A key in an image is the same fault whoever put it
    // there -- a package's example, a `files` copy, a module's mistake -- so it
    // is a standing promise beside the hardening ones rather than a consequence
    // of one declaration.
    let expectations = derive(&config(COHERENT));
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "hardening:no_private_keys"),
        "an image with no generated key is still an image that must carry none"
    );
}

#[test]
fn a_dhcp_consumer_is_claimed_to_use_automatic_addressing() {
    let source = indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: dhcp
    "};
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:address/wan")
        .expect("the address claim");
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    // The method's whole line, as a static address's claim takes its own.
    assert_eq!(needle, "auto\n");
}

#[test]
fn a_wired_network_that_asks_for_its_address_is_claimed_to_ask_again_for_ever() {
    // Measurement 0059: four tries, then five minutes of nothing. A written
    // address has nothing to ask, and a WLAN is left as it is.
    let expectations = derive(&config(indoc! {"
        name: gw
        drivers: [wifi]
        networks:
          - name: wan
            role: consumer
            address: dhcp
          - name: lab
            role: consumer
            address: 10.0.0.2/24
          - name: away
            role: consumer
            address: dhcp
            wlan:
              ssid: away
              passphrase: vault:away
        vault:
          unlock: passphrase
    "}));
    let Check::CommandSucceeds { argv } = check_of(&expectations, "networks:asks_again/wan") else {
        panic!("a command that holds or not");
    };
    assert!(
        argv[2].contains("nmcli -g connection.autoconnect-retries connection show 'wan'"),
        "{argv:?}"
    );
    assert!(argv[2].contains("'0\n.'"), "the whole answer: {argv:?}");
    for none in ["networks:asks_again/lab", "networks:asks_again/away"] {
        assert!(
            expectations
                .iter()
                .all(|expectation| expectation.id != none),
            "{none}"
        );
    }
}

#[test]
fn a_fixed_address_is_claimed_whole_with_its_method() {
    // `nmcli -g ipv4.method,ipv4.addresses` prints each on a line of its own;
    // the address with its line break, so that /2 is not found in /24.
    let claim = check_of(
        &derive(&config(
            "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: 10.0.0.1/2\n",
        )),
        "networks:address/wan",
    );
    let Check::CommandOutputContains { argv, needle } = &claim else {
        panic!("expected a command check: {claim:?}");
    };
    assert!(
        argv.contains(&"ipv4.method,ipv4.addresses".to_owned()),
        "{argv:?}"
    );
    assert!("manual\n10.0.0.1/2\n".contains(needle.as_str()));
    assert!(!"manual\n10.0.0.1/24\n".contains(needle.as_str()));
    assert!(!"auto\n10.0.0.1/2\n".contains(needle.as_str()));
}

#[test]
fn a_fixed_address_s_way_out_is_through_the_router_it_names() {
    // Q-275: the default route through the provider's router, as the
    // address's `gateway` names it.
    let Check::CommandOutputContains { needle, .. } = check_of(
        &derive(&config(
            "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: \
             198.51.100.20/24\n    gateway: 198.51.100.1\n    internet: exposed\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\n",
        )),
        "networks:way_out/wan",
    ) else {
        panic!("expected a command check");
    };
    assert_eq!(needle, " via 198.51.100.1 dev wan ");
}

#[test]
fn the_way_out_is_asked_of_an_address_no_network_here_holds() {
    // A route asked for an address on one of the machine's own networks is
    // answered on that network, or by the machine itself -- never by the
    // default route the claim is about.
    let asked = |source: &str| {
        let Check::CommandOutputContains { argv, .. } =
            check_of(&derive(&config(source)), "networks:way_out/wan")
        else {
            panic!("expected a command check");
        };
        argv.last().expect("an address").clone()
    };
    let wan = "  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n";
    assert_eq!(asked(&format!("name: gw\nnetworks:\n{wan}")), "192.0.2.1");
    assert_eq!(
        asked(&format!(
            "name: gw\nnetworks:\n{wan}  - name: lab\n    role: provider\n    vlan: 9\n    \
             address: 192.0.2.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        )),
        "198.51.100.1"
    );
}

#[test]
fn a_network_is_claimed_up_with_its_address_or_a_lease() {
    // What the profile came to on the running machine: a carrier, and the
    // declared address, with the space after it so that a shorter prefix
    // cannot pass on a longer one -- or, for DHCP, an address of global scope,
    // which only a lease gives. A PPPoE session is the PPPoE claims' to ask
    // about.
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 20
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let expectations = derive(&config(source));
    let up = |network: &str, address: &str| {
        assert_eq!(
            check_of(&expectations, &format!("networks:up/{network}")),
            Check::CommandSucceeds {
                argv: argv(&[
                    "sh",
                    "-c",
                    &format!("ip -o link show dev '{network}' | grep -q LOWER_UP && {address}"),
                ]),
            }
        );
    };
    up(
        "private",
        "ip -4 -o address show dev 'private' | grep -qF ' inet 192.168.10.1/24 '",
    );
    up(
        "wan",
        "ip -4 -o address show dev 'wan' scope global | grep -q ' inet '",
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "networks:up/external"),
        "a PPPoE session is asked about by its own claims"
    );
}

// --- storage -----------------------------------------------------------

#[test]
fn integrity_is_claimed_from_whichever_side_was_asked_for() {
    // On: the data profile is mirrored, asked for as such -- "not single"
    // would let two copies on one disk pass. Off: it is unmirrored -- a pool
    // that quietly ended up mirrored is a surprise about where the capacity
    // went, and the file should be able to catch that too.
    let on = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = on
        .iter()
        .find(|expectation| expectation.id == "storage:integrity/data")
        .expect("the integrity claim");
    assert!(
        matches!(inside(&claim.check), Check::CommandOutputContains { needle, .. } if needle == "Data, RAID1"),
        "{:?}",
        claim.check
    );
    assert_eq!(claim.origin.line, None, "it was not written in the file");

    let off = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = off
        .iter()
        .find(|expectation| expectation.id == "storage:integrity/data")
        .expect("the integrity claim");
    assert!(matches!(
        inside(&claim.check),
        Check::CommandOutputContains { .. }
    ));
    assert_eq!(claim.origin.line, Some(6), "it was written on line 6");
}

#[test]
fn a_pool_s_health_is_claimed_its_timers_and_each_run_once() {
    // V5: the scrub's timer and the error counters' timer active, broken by
    // stopping them; a scrub run to its end, broken by a drop-in that makes
    // it fail; and the counters' check passing, which only a failing device
    // breaks.
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    // A timer active; a unit started where the pool's device is there.
    let active = |what: &str| {
        argv(&[
            "systemctl",
            "is-active",
            "--quiet",
            &format!("atomos-{what}-data.timer"),
        ])
    };
    let runs = |what: &str| {
        argv(&[
            "sh",
            "-c",
            &format!(
                "[ -e '/dev/disk/by-label/data' ] && systemctl start 'atomos-{what}-data.service'"
            ),
        ])
    };
    for (id, argv_of) in [
        ("storage:scrubbed_monthly/data", active("scrub")),
        ("storage:scrubs/data", runs("scrub")),
        ("storage:balanced_monthly/data", active("balance")),
        ("storage:balances/data", runs("balance")),
        ("storage:errors_watched/data", active("device-errors")),
        ("storage:device_errors/data", runs("device-errors")),
    ] {
        assert_eq!(
            inside(&check_of(&expectations, id)),
            &Check::CommandSucceeds { argv: argv_of },
            "{id}"
        );
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .expect("claimed");
        assert_eq!(claim.origin.field, "storage.pools.name", "{id}");
        match (id, &claim.breaker) {
            ("storage:device_errors/data", Breaker::Unbreakable(..)) => {}
            ("storage:scrubs/data" | "storage:balances/data", Breaker::Commands { breaks, .. }) => {
                assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
            }
            (_, Breaker::Commands { breaks, mends }) => {
                assert!(breaks.starts_with("systemctl stop "), "{breaks}");
                assert!(mends.contains("systemctl start "), "{mends}");
            }
            (_, breaker) => panic!("{id}: {breaker:?}"),
        }
    }
    // And trimmed, where a disk of it takes a discard and does not rotate:
    // `discard` among the first mount's options, broken by a remount without.
    let trimmed = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:trimmed/data")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = inside(&trimmed.check) else {
        panic!("{:?}", trimmed.check);
    };
    assert!(argv[2].contains("findmnt -no OPTIONS '/srv'"), "{argv:?}");
    assert!(argv[2].contains("lsblk -dno DISC-MAX"), "{argv:?}");
    // A pool no device carries is not one trimmed: a failure, which an
    // installation whose pool the installer makes says is not built.
    assert!(argv[2].contains("no device carries the pool"), "{argv:?}");
    assert!(
        matches!(&trimmed.breaker, Breaker::Commands { breaks, .. } if breaks.contains("remount,nodiscard"))
    );
}

#[test]
fn encryption_is_claimed_in_both_directions() {
    // Each device carrying the label asked about itself, as a yes or no, and
    // no device at all a failure: with nothing named, `lsblk` lists every
    // device there is.
    // The quote before it, so that `= crypt` is not found inside `!= crypt`.
    for (encrypted, comparison) in [(true, "\" = crypt"), (false, "\" != crypt")] {
        let source = format!(
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      encrypted: {encrypted}\n      subvolumes:\n        - name: srv\n          path: /srv\n"
        );
        let claim = derive(&config(&source))
            .into_iter()
            .find(|expectation| expectation.id == "storage:encrypted/data")
            .expect("the encryption claim");
        let Check::CommandSucceeds { argv } = inside(&claim.check) else {
            panic!("a yes or no: {:?}", claim.check);
        };
        let script = argv.last().expect("a script");
        assert!(
            script.contains(comparison),
            "for encrypted: {encrypted}: {script}"
        );
        assert!(script.contains("[ -n \"$devices\" ]"), "{script}");
    }
}

#[test]
fn a_subvolume_claims_both_its_filesystem_and_its_identity() {
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: postgres
                  path: /var/lib/postgresql
    "}));
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "storage:mounted/var/lib/postgresql")
    );
    let subvol = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:subvol/var/lib/postgresql")
        .expect("the subvolume claim");
    // One mount option matched whole: "subvol=/postgres" is inside
    // "subvol=/postgres_old", and mounting the wrong subvolume is silent. Of
    // the filesystem seen there, mounted last: one laid over the subvolume
    // hides it.
    assert_eq!(
        inside(&subvol.check),
        &Check::CommandSucceeds {
            argv: argv(&[
                "sh",
                "-c",
                "findmnt --noheadings --output OPTIONS --mountpoint '/var/lib/postgresql' | tail \
                 -n 1 | tr , '\\n' | grep -qx 'subvol=/postgres'",
            ]),
        }
    );
}

#[test]
fn the_declared_disk_count_is_claimed() {
    let expectations = derive(&config(indoc! {"
        name: gw
        storage:
          pools:
            - name: data
              disks: 4
              subvolumes:
                - name: srv
                  path: /srv
    "}));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "storage:disks/data")
        .expect("the disk-count claim");
    // At least four, as a number: the pool needs four and may be given more,
    // and one disk is not found in "Total devices 10".
    let Check::CommandSucceeds { argv } = inside(&claim.check) else {
        panic!("expected a yes or no: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("btrfs filesystem show 'data'"), "{script}");
    assert!(script.ends_with("\" -ge 4"), "{script}");
}

#[test]
fn an_installation_s_pool_is_the_installer_s_to_make_and_its_claims_say_so() {
    // The pool's own claims, the journal's on it and PostgreSQL's, which
    // keeps its databases there: not built where they do not hold, as the
    // installer that makes the pool is not.
    let source = indoc! {"
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: srv
                  path: /srv
        postgres:
          databases:
            - name: notes
    "};
    let claims = derive(&config(source));
    let pooled: Vec<&atomos_config::expectations::Expectation> = claims
        .iter()
        .filter(|claim| {
            ["storage:", "journal:kept", "postgres:"]
                .iter()
                .any(|start| claim.id.starts_with(start))
                || claim.id == "hardening:running/atomos-postgresql.service"
        })
        .collect();
    assert!(pooled.len() >= 11, "{pooled:?}");
    for claim in &pooled {
        assert!(
            matches!(&claim.check, Check::Unbuilt { why, .. } if why.contains("installer")),
            "{} is asked as if the pool were made",
            claim.id
        );
    }
    // A virtual machine's pool the build makes, on its disk: asked as it is.
    let vm = derive(&config(&format!(
        "{}vm:\n  pools:\n    - pool: data\n      size: 8GiB\n",
        source.replace("target: installation", "target: vm")
    )));
    assert!(
        vm.iter()
            .filter(|claim| ["storage:", "postgres:"]
                .iter()
                .any(|start| claim.id.starts_with(start)))
            .all(|claim| !matches!(claim.check, Check::Unbuilt { .. }))
    );
}

// --- firewall ----------------------------------------------------------

#[test]
fn every_ordered_pair_of_networks_is_claimed_one_way_or_the_other() {
    // Three networks make six ordered pairs. One rule permits one of them;
    // the other five are claims that traffic does not pass.
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 40
            address: 192.168.10.1/24
          - name: guest
            role: provider
            vlan: 50
            address: 192.168.20.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        firewall:
          routes:
            - from: private
              to: external
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let expectations = derive(&config(source));

    let routes: Vec<&str> = expectations
        .iter()
        .filter(|expectation| expectation.id.starts_with("firewall:routes/"))
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(routes, vec!["firewall:routes/private->external"]);

    let closed = expectations
        .iter()
        .filter(|expectation| expectation.id.starts_with("firewall:closed/"))
        .count();
    assert_eq!(
        closed, 5,
        "the pairs nobody wrote a rule for are claims too"
    );
}

#[test]
fn a_pair_with_no_rule_is_claimed_from_the_default() {
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 60
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let claim = derive(&config(source))
        .into_iter()
        .find(|expectation| expectation.id == "firewall:closed/external->private")
        .expect("the closed claim");
    assert_eq!(
        claim.origin.line, None,
        "nothing was written; the default decided"
    );
    assert!(matches!(claim.check, Check::DoesNotRouteFrom { .. }));
}

// --- delivery ----------------------------------------------------------

#[test]
fn a_machine_booted_from_a_disk_claims_the_id_it_keeps_on_its_esp() {
    // Q-149: whatever the pools, a machine booted from a disk runs with the
    // ID atomos-init kept on its ESP -- asked at L3, of what atomos-init said.
    for source in [
        "name: gw\n",
        "name: gw\ntarget: installation\n",
        "name: runner\ntarget: vm\n",
    ] {
        let claims = derive(&config(source));
        let claim = claims
            .iter()
            .find(|expectation| expectation.id == "boot:machine_id_kept")
            .unwrap_or_else(|| panic!("no machine ID claim for {source:?}"));
        assert_eq!(claim.check, Check::MachineIdKept, "{source}");
        assert_eq!(claim.level, Level::Three);
        assert_eq!(claim.origin.field, "target");
    }
    // One booted over the network has no ESP to keep it on.
    assert!(
        !derive(&config("name: gw\ntarget: network_boot\n"))
            .iter()
            .any(|expectation| expectation.id == "boot:machine_id_kept")
    );
    // Nothing claims the first-boot unit any more: it never existed.
    assert!(
        !derive(&config("name: gw\n"))
            .iter()
            .any(|expectation| expectation.id.starts_with("first_boot:"))
    );
}

#[test]
fn the_default_output_is_claimed_as_a_default() {
    let expectations = derive(&config("name: gw\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/uki")
        .expect("the uki claim");
    assert_eq!(claim.origin.line, None, "nothing was written");
    assert!(matches!(claim.check, Check::ArtefactExists { .. }));

    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "output:built/live_installer"),
        "a claim must follow from a declaration"
    );
}

#[test]
fn a_declared_output_carries_its_line() {
    let expectations = derive(&config("name: gw\noutputs:\n  - live_installer\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/live_installer")
        .expect("the live installer claim");
    assert_eq!(claim.origin.line, Some(3));
}

#[test]
fn declared_file_metadata_carries_its_own_line() {
    // Each of mode, owner and group points at the line it was written on
    // rather than at the copy as a whole, so a wrong group sends the reader
    // to the group.
    let source = indoc! {"
        name: gw
        users:
          - name: nick
            groups: [staff]
        files:
          - from: ./f
            to: /etc/thing
            mode: \"0600\"
            owner: nick
            group: staff
    "};
    let expectations = derive(&config(source));
    for (id, field, line) in [
        ("files:mode/etc/thing", "files.mode", 8),
        ("files:owner/etc/thing", "files.owner", 9),
        ("files:group/etc/thing", "files.group", 10),
    ] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        assert_eq!(claim.origin.field, field);
        assert_eq!(claim.origin.line, Some(line), "for {id}");
    }
}

#[test]
fn the_way_out_is_claimed_to_carry_the_default_route() {
    let expectations = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 70
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "networks:way_out/external"),
        "the public network makes a claim"
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "networks:way_out/private"),
        "a network not marked public makes none"
    );
}

#[test]
fn a_wlan_claims_its_ssid_and_that_the_secret_did_not_leak() {
    let expectations = derive(&config(indoc! {"
        name: laptop
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: 'Cafe:Gu\\est'
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
    let ssid = check_of(&expectations, "networks:wlan/office");
    // Whole, and as `nmcli -g` prints it, a colon and a backslash escaped:
    // the network passes on itself, and not on one whose name holds it.
    assert!(decides(&ssid, "nmcli", "Cafe\\:Gu\\\\est"));
    assert!(!decides(&ssid, "nmcli", "Cafe\\:Gu\\\\est-5G"));
    assert!(!decides(&ssid, "nmcli", "My Cafe\\:Gu\\\\est"));
    assert!(!decides(&ssid, "nmcli", "Cafe:Gu\\est"));

    // The one that matters: a reference in the configuration must not have
    // become a literal on the way into the image.
    let secret = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wlan_secret_not_in_image/office")
        .expect("the passphrase claim");
    // Every keyfile, not one by a name the installer may write differently.
    let Check::CommandSucceeds { argv } = &secret.check else {
        panic!("a yes or no: {:?}", secret.check);
    };
    assert!(
        argv.last().is_some_and(
            |script| script.contains("/etc/NetworkManager/system-connections")
                && !script.contains(".nmconnection")
        ),
        "{argv:?}"
    );
    assert_eq!(secret.origin.field, "networks.wlan.passphrase");

    // Broken by another name in the profile, and by a passphrase written down
    // where the profiles are -- each mended again.
    let Breaker::Commands { breaks, mends } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wlan/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert!(
        breaks.ends_with("802-11-wireless.ssid 'atomos-broken'"),
        "{breaks}"
    );
    assert!(mends.contains("nmcli connection load"), "{mends}");
    let Breaker::Commands { breaks, mends } = &secret.breaker else {
        panic!("a breaker of its own");
    };
    assert!(
        breaks.contains("psk=") && breaks.contains("/etc/NetworkManager/system-connections/"),
        "{breaks}"
    );
    assert!(mends.starts_with("rm "), "{mends}");
}

#[test]
fn a_wlan_named_as_the_breaker_names_one_is_broken_by_another_name() {
    let expectations = derive(&config(indoc! {"
        name: laptop
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: atomos-broken
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
    let Breaker::Commands { breaks, .. } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wlan/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert!(
        breaks.ends_with("802-11-wireless.ssid 'atomos-broken-2'"),
        "{breaks}"
    );
}

#[test]
fn the_domain_is_claimed_to_be_the_machines_own_name() {
    // One claim, the whole name: the machine's own name under the domain,
    // which says the domain was adopted and says it of this machine.
    let expectations = derive(&config("name: gw\ndomain: office.example.com\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("the domain claim");
    assert_eq!(claim.level, Level::Three, "asking a file is not enough");
    assert_eq!(claim.origin.field, "domain");
    assert!(
        matches!(&claim.check, Check::CommandSucceeds { argv } if argv.last().is_some_and(|script| script.contains("'gw.office.example.com'"))),
        "{:?}",
        claim.check
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "domain:resolves"),
        "and not a second claim that asks the same and looks for less"
    );
}

/// A gateway whose way out is narrowed to its printers, on one port.
const NARROWED: &str = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 80
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        firewall:
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
                  mac: \"aa:bb:cc:dd:ee:ff\"
              rate: 100/min
          routes:
            - from: private
              to: external
              only: [printers]
              ports: [tcp/443]
              rate: 1000/s
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
"};

#[test]
fn a_route_narrowed_to_groups_is_asked_as_one_of_their_clients() {
    let expectations = derive(&config(NARROWED));
    // What a narrowed route lets through is a host on the far network, through
    // this machine -- not this machine's own address there -- for a client of
    // the group it is narrowed to, as the first of them; and for a host on the
    // network that is in no group, not.
    let printer = Some(Member {
        ip: "192.168.10.50".to_owned(),
        mac: Some("aa:bb:cc:dd:ee:ff".to_owned()),
    });
    let forwarded = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:port/private->external/tcp/443")
        .expect("the port is claimed");
    assert_eq!(
        forwarded.check,
        Check::ForwardsPort {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: Port::tcp(443),
            member: printer.clone(),
        }
    );
    let shut_out = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:narrowed_out/private->external/tcp/443")
        .expect("the narrowing is claimed from outside the group");
    assert_eq!(
        shut_out.check,
        Check::DoesNotRouteFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: Some(Port::tcp(443)),
        }
    );
    assert_eq!(shut_out.level, Level::Four);
    // Every entry for the pair narrowed: the route itself is asked as the
    // printer, because from anybody else it does not cross.
    let routed = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:routes/private->external")
        .expect("the route");
    assert_eq!(
        routed.check,
        Check::RoutesFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
            member: printer,
        }
    );
}

#[test]
fn a_narrowed_route_claims_each_of_its_narrowings() {
    let expectations = derive(&config(NARROWED));
    // What a narrowed route lets through is a host on the far network, through
    // this machine -- not this machine's own address there.
    let forwarded = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:port/private->external/tcp/443")
        .expect("the port is claimed");
    assert!(
        matches!(forwarded.check, Check::ForwardsPort { port, .. } if port == Port::tcp(443)),
        "{:?}",
        forwarded.check
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "firewall:port/private->external/tcp/443",
        "firewall:only/private->external/printers",
        "firewall:rate/private->external/printers/egress",
        "firewall:rate/private->external/printers/ingress",
        "firewall:rate_counts/private->external/printers/egress",
        "firewall:rate_counts/private->external/printers/ingress",
        "firewall:narrowed/private->external/tcp/443",
        "firewall:group/printers",
        "firewall:reserved/printers/192.168.10.50",
        "firewall:member/printers/192.168.10.50",
        "firewall:member_mac/printers/192.168.10.50",
        "firewall:group_rate/printers/egress",
        "firewall:group_rate_counts/printers/ingress",
    ] {
        assert!(ids.contains(&expected), "missing {expected}");
    }

    // Each one names the rule it is about rather than something every
    // ruleset has: the nftables oracle in the module's tests asks nftables
    // itself whether these are what it lists.
    let needle = |id: &str| match &expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .expect(id)
        .check
    {
        Check::CommandOutputContains { needle, .. }
        | Check::CommandOutputExcludes { needle, .. }
        | Check::FileContains { needle, .. } => needle.clone(),
        other => panic!("{id} is {other:?}"),
    };
    // The entry's ceiling is a named limit of its own each way (Q-095,
    // Q-124), as nftables lists one, and the entry's rules go through it.
    for way in ["egress", "ingress"] {
        assert_eq!(
            needle(&format!("firewall:rate/private->external/printers/{way}")),
            "rate over 1000/second"
        );
        assert_eq!(
            needle(&format!(
                "firewall:rate_counts/private->external/printers/{way}"
            )),
            format!("limit name \"route.private.external.for.printers.{way}\" drop")
        );
    }
    // The group's is the group's, one bucket each way however many routes.
    assert_eq!(
        needle("firewall:group_rate_counts/printers/egress"),
        "limit name \"group.printers.egress\" drop"
    );
    assert_eq!(
        needle("firewall:group_rate/printers/ingress"),
        "rate over 100/minute"
    );
    assert_eq!(
        needle("firewall:only/private->external/printers"),
        "iifname \"private\" oifname \"external\" ether saddr . ip saddr @group.printers.bound "
    );
    assert_eq!(
        needle("firewall:member/printers/192.168.10.50"),
        "elements = { aa:bb:cc:dd:ee:ff . 192.168.10.50 }"
    );
    assert_eq!(
        needle("firewall:reserved/printers/192.168.10.50"),
        "dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.50\n"
    );
}

#[test]
fn every_client_s_ceilings_are_claimed_and_a_group_s_own_beside_them() {
    // Q-156, Q-196: the table as the kernel holds it, everyone's ceilings in
    // the ruleset, and a group's own, each from the line that said it.
    let raised = NARROWED.replace(
        "      rate: 100/min\n",
        "      rate: 100/min\n      connections:\n        concurrent: 20000\n        \
         new: 10/s\n",
    );
    assert_ne!(raised, NARROWED, "the group's rate is where it was");
    let expectations = derive(&config(&raised));
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .expect(id)
    };
    let needle = |id: &str| match &find(id).check {
        Check::CommandOutputContains { needle, .. } => needle.clone(),
        other => panic!("{id} is {other:?}"),
    };
    assert_eq!(
        needle("firewall:ceiling/concurrent"),
        "add @atomos_concurrent { ip saddr ct count over 8192 }"
    );
    assert_eq!(
        needle("firewall:ceiling/new"),
        "add @atomos_new { ip saddr limit rate over 256/second burst 1024 packets }"
    );
    assert_eq!(
        needle("firewall:ceiling/printers/concurrent"),
        "add @atomos_concurrent_printers { ip saddr ct count over 20000 }"
    );
    assert_eq!(
        needle("firewall:ceiling/printers/new"),
        "add @atomos_new_printers { ip saddr limit rate over 10/second burst 40 packets }"
    );
    for (id, field) in [
        (
            "firewall:ceiling/printers/concurrent",
            "firewall.groups.connections.concurrent",
        ),
        (
            "firewall:ceiling/printers/new",
            "firewall.groups.connections.new",
        ),
    ] {
        assert_eq!(find(id).origin.field, field, "{id}");
    }
    // The table's size, as sysctl answers it, on every image.
    for setting in ["nf_conntrack_max", "nf_conntrack_buckets"] {
        let held = find(&format!("firewall:connection_table/{setting}"));
        assert_eq!(held.level, Level::Three);
        assert!(
            matches!(&held.breaker, Breaker::Commands { breaks, .. } if breaks.contains(setting)),
            "{:?}",
            held.breaker
        );
    }
    // A group that says nothing of its own claims nothing of its own.
    let ids: Vec<String> = derive(&config(NARROWED))
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("firewall:ceiling/printers")),
        "{ids:?}"
    );
    // And one that raises one ceiling claims that one alone.
    let concurrent = NARROWED.replace(
        "      rate: 100/min\n",
        "      rate: 100/min\n      connections:\n        concurrent: 20000\n",
    );
    let ids: Vec<String> = derive(&config(&concurrent))
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(
        ids.iter()
            .any(|id| id == "firewall:ceiling/printers/concurrent"),
        "{ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id == "firewall:ceiling/printers/new"),
        "{ids:?}"
    );
}

/// A gateway whose `private` to `external` has the entries `routes` lists.
fn routing(routes: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
         vlan: 80\n    address: 192.168.10.1/24\n  - name: external\n    role: consumer\n    \
         address: dhcp\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
         firewall:\n  groups:\n    - name: printers\n      network: private\n      \
         clients:\n        - address: 192.168.10.50\n    - name: admins\n      network: private\n      \
         clients:\n        - address: 192.168.10.60\n  routes:\n{routes}\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    )
}

#[test]
fn a_narrowing_is_claimed_port_by_port_of_what_nftables_holds() {
    // Q-095: a pair may be open on some ports and narrowed on others, so the
    // claim is each narrowed port's own -- asked of nftables' answer, rule by
    // rule -- and a narrowed entry with no ports claims every port nothing
    // else on the pair answers for.
    let narrowings = |routes: &str| -> Vec<(String, Check)> {
        derive(&config(&routing(routes)))
            .into_iter()
            .filter(|expectation| expectation.id.starts_with("firewall:narrowed/"))
            .map(|expectation| (expectation.id, expectation.check))
            .collect()
    };
    let narrowed = |port: Option<Port>, exempt: &[Port], sets: &[&str]| Check::NarrowedTo {
        from: "private".to_owned(),
        to: "external".to_owned(),
        port,
        exempt: exempt.to_vec(),
        sets: sets.iter().map(|set| (*set).to_owned()).collect(),
    };

    assert_eq!(
        narrowings(
            "    - from: private\n      to: external\n      only: [printers]\n      \
             ports: [tcp/443, udp/123]\n"
        ),
        [
            (
                "firewall:narrowed/private->external/tcp/443".to_owned(),
                narrowed(Some(Port::tcp(443)), &[], &["group.printers"])
            ),
            (
                "firewall:narrowed/private->external/udp/123".to_owned(),
                narrowed(Some(Port::udp(123)), &[], &["group.printers"])
            ),
        ]
    );
    assert_eq!(
        narrowings("    - from: private\n      to: external\n      only: [printers]\n"),
        [(
            "firewall:narrowed/private->external/any".to_owned(),
            narrowed(None, &[], &["group.printers"])
        )]
    );

    // The web for everyone, SSH for the administrators, and everything else
    // for the printers: SSH is the administrators' -- and the printers', whose
    // entry grants every port -- and every port but those two is the printers'.
    assert_eq!(
        narrowings(
            "    - from: private\n      to: external\n      ports: [tcp/80]\n    \
             - from: private\n      to: external\n      only: [admins]\n      ports: [tcp/22]\n    \
             - from: private\n      to: external\n      only: [printers]\n"
        ),
        [
            (
                "firewall:narrowed/private->external/tcp/22".to_owned(),
                narrowed(
                    Some(Port::tcp(22)),
                    &[],
                    &["group.admins", "group.printers"]
                )
            ),
            (
                "firewall:narrowed/private->external/any".to_owned(),
                narrowed(None, &[Port::tcp(22), Port::tcp(80)], &["group.printers"])
            ),
        ]
    );
}

#[test]
fn a_narrowing_exempts_only_what_is_open_on_its_own_pair() {
    // Open entries on other pairs -- from the same network to another, to
    // the same network from another -- are theirs, and exempt nothing here.
    let lab = routing(
        "    - from: private\n      to: lab\n      ports: [tcp/8080]\n    - from: lab\n      \
         to: external\n      ports: [tcp/25]\n    - from: private\n      to: external\n      \
         only: [printers]\n",
    )
    .replace(
        "  - name: external\n",
        "  - name: lab\n    role: provider\n    vlan: 81\n    address: 192.168.11.1/24\n  - \
         name: external\n",
    );
    let narrowed: Vec<(String, Check)> = derive(&config(&lab))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("firewall:narrowed/"))
        .map(|expectation| (expectation.id, expectation.check))
        .collect();
    assert_eq!(
        narrowed,
        [(
            "firewall:narrowed/private->external/any".to_owned(),
            Check::NarrowedTo {
                from: "private".to_owned(),
                to: "external".to_owned(),
                port: None,
                exempt: Vec::new(),
                sets: vec!["group.printers".to_owned()],
            }
        )]
    );
}

#[test]
fn a_group_is_claimed_by_the_set_its_clients_are_matched_by() {
    // By address alone where any client is, by hardware and address where
    // every client is bound: the set nftables lists the group as.
    let set = |source: &str| -> String {
        match derive(&config(source))
            .into_iter()
            .find(|expectation| expectation.id == "firewall:group/printers")
            .expect("the group is claimed")
            .check
        {
            Check::CommandOutputContains { needle, .. } => needle,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(set(NARROWED), "set group.printers.bound {");
    assert_eq!(
        set(&routing(
            "    - from: private\n      to: external\n      only: [printers]\n"
        )),
        "set group.printers {"
    );
}

#[test]
fn an_address_is_kept_for_a_bound_client_only_where_this_machine_hands_them_out() {
    // A group on a network this machine joins -- somebody else's DHCP --
    // has nobody here to keep an address for it, however many networks this
    // machine does serve.
    let ids = |source: &str| -> Vec<String> {
        derive(&config(source))
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("firewall:reserved/"))
            .collect()
    };
    assert_eq!(ids(NARROWED), ["firewall:reserved/printers/192.168.10.50"]);
    let theirs = NARROWED
        .replace("      network: private\n", "      network: external\n")
        .replace("      rate: 100/min\n", "")
        .replace("      only: [printers]\n", "");
    assert_eq!(ids(&theirs), Vec::<String>::new());
}

#[test]
fn a_pair_with_an_entry_for_each_group_claims_each_entry_once() {
    // Two entries narrowed to two groups, on different ports and with
    // different ceilings: each rate is its entry's, the narrowing and a port
    // both name are the pair's, and no two claims share a name.
    let expectations = derive(&config(&routing(
        "    - from: private\n      to: external\n      only: [printers]\n      \
         ports: [tcp/443]\n      rate: 10/s\n    - from: private\n      to: external\n      \
         only: [admins, printers]\n      ports: [tcp/22, tcp/443]\n      rate: 20/s\n",
    )));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "duplicate expectation id: {ids:?}");
    for (id, times) in [
        ("firewall:rate/private->external/printers/egress", 1),
        ("firewall:rate/private->external/admins,printers/ingress", 1),
        ("firewall:narrowed/private->external/tcp/443", 1),
        ("firewall:narrowed/private->external/tcp/22", 1),
        ("firewall:port/private->external/tcp/443", 1),
        ("firewall:port/private->external/tcp/22", 1),
        ("firewall:only/private->external/printers", 1),
        ("firewall:only/private->external/admins", 1),
    ] {
        assert_eq!(ids.iter().filter(|i| **i == id).count(), times, "{id}");
    }

    // An entry open to the whole network is the pair's only one, and its rate
    // is named by the pair alone.
    let expectations = derive(&config(&routing(
        "    - from: private\n      to: external\n      rate: 10/s\n",
    )));
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "firewall:rate/private->external/egress")
    );
}

#[test]
fn a_group_without_a_rate_or_a_mac_claims_neither() {
    // A claim follows from a declaration, not from the shape of the type.
    let expectations = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 90
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        firewall:
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.50
          routes:
            - from: private
              to: external
              only: [printers]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(!ids.contains(&"firewall:group_rate/printers"));
    assert!(!ids.contains(&"firewall:member_mac/printers/192.168.10.50"));
    assert!(!ids.iter().any(|i| i.starts_with("firewall:rate/")));
}

#[test]
fn the_resolver_follows_the_matrix_in_both_directions() {
    // dnsmasq is one process on several interfaces, and Linux answers for all
    // its addresses on every interface -- so the ruleset drops a packet for
    // this machine's address on one network arriving on another network's
    // interface. A route forwards between two networks; it does not open the
    // resolver on the private network's address to the guests, and the claim
    // says closed whatever the routes are.
    let expectations = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 100
            address: 192.168.10.1/24
          - name: guest
            role: consumer
            address: dhcp
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        firewall:
          routes:
            - from: guest
              to: private
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();

    assert!(
        ids.contains(&"services:resolver/private"),
        "it answers where it serves"
    );
    assert!(
        ids.contains(&"services:resolver_closed/private/from/guest"),
        "a route from guest does not open the resolver on private's address"
    );
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("services:resolver_reachable")),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"services:resolver_closed/private/from/external"),
        "external may not, so it must not"
    );
}

#[test]
fn dhcp_is_only_claimed_where_it_serves() {
    // It is not routed by anybody, so "reachable from another network" is not
    // a state it can be in and a claim about it would be noise. Without a pool
    // there is nothing to serve, and the claim turns round.
    let without = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 110
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    let ids: Vec<&str> = without
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(!ids.contains(&"services:dhcp/private"), "{ids:?}");
    let closed = without
        .iter()
        .find(|expectation| expectation.id == "services:dhcp_closed/private")
        .expect("the closed half");
    assert!(matches!(
        closed.check,
        Check::PortNotReachableFrom {
            port: Port {
                protocol: Protocol::Udp,
                number: 67
            },
            ..
        }
    ));

    let expectations = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 110
            address: 192.168.10.1/24
            dhcp:
              range: 192.168.10.100-192.168.10.200
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(ids.contains(&"services:dhcp/private"));
    assert!(!ids.iter().any(|i| i.starts_with("services:dhcp_")));
    let served = expectations
        .iter()
        .find(|expectation| expectation.id == "services:dhcp/private")
        .expect("claimed");
    assert_eq!(served.origin.field, "networks.dhcp");
}

#[test]
fn a_client_may_carry_its_own_limit() {
    // The innermost of the three levels: a group limit caps the group
    // together, this catches one outlier inside it.
    let expectations = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 120
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: pppoe
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
            internet: exposed
        firewall:
          groups:
            - name: printers
              network: private
              rate: 1000/min
              clients:
                - address: 192.168.10.50
                  rate: 100/min
          routes:
            - from: private
              to: external
              only: [printers]
              rate: 10000/min
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "}));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "firewall:rate/private->external/printers/egress",
        "firewall:group_rate/printers/ingress",
        "firewall:member_rate/printers/192.168.10.50/egress",
        "firewall:member_rate_counts/printers/192.168.10.50/ingress",
    ] {
        assert!(ids.contains(&expected), "missing {expected}");
    }
}

#[test]
fn a_rate_apart_claims_the_ways_it_holds_where_each_was_written() {
    // Q-124: a way left out is not held, so it is not claimed either; each
    // way that is, from the line it was written on.
    let expectations = derive(&config(&routing(
        "    - from: private\n      to: external\n      download: 10MiB/s\n",
    )));
    let ingress = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:rate/private->external/ingress")
        .expect("the way held is claimed");
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "firewall:rate/private->external/egress"),
        "and the way left out is not"
    );
    assert_eq!(ingress.origin.field, "firewall.routes.download");
    assert_eq!(ingress.origin.line, Some(27), "the line `download:` is on");
    let Check::CommandOutputContains { argv, needle } = &ingress.check else {
        panic!("{:?}", ingress.check);
    };
    assert_eq!(
        argv.last().map(String::as_str),
        Some("route.private.external.ingress")
    );
    assert_eq!(needle, "rate over 10 mbytes/second");

    // And the way out from its own line, where both are given apart.
    let expectations = derive(&config(&routing(
        "    - from: private\n      to: external\n      download: 10MiB/s\n      \
         upload: 1MiB/s\n",
    )));
    let egress = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:rate/private->external/egress")
        .expect("the way out is claimed");
    assert_eq!(egress.origin.field, "firewall.routes.upload");
    assert_eq!(egress.origin.line, Some(28), "the line `upload:` is on");
}

// --- hardening ---------------------------------------------------------

#[test]
fn every_image_claims_the_standing_hardening() {
    // None of it is configurable, which is exactly why it needs claiming: an
    // unchecked promise is a sentence in a document.
    let expectations = derive(&config("name: gw\n"));
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for facet in [
        "hardening:syncookies",
        "hardening:rp_filter/all",
        "hardening:redirects/accept",
        "hardening:source_route",
        "hardening:martians",
        "hardening:aslr",
        "hardening:kptr",
        "hardening:dmesg",
        "hardening:ipv6/all",
        // What replaced the module lock (§12, Q-064): the kernel refuses what
        // is unsigned, modprobe refuses what is blocked, and squashfs is not.
        "hardening:modules/signed_only",
        "hardening:modules/lockdown",
        "hardening:blocked/protocols",
        "hardening:blocked/firewire",
        "hardening:blocked/filesystems",
        "hardening:blocked/test_drivers",
        "hardening:blocked/not_squashfs",
    ] {
        assert!(ids.contains(&facet), "missing {facet}");
    }
    assert!(
        !ids.iter().any(|id| id.contains("modules_locked")),
        "module loading is open on purpose; a claim that it is locked would fail on every \
         machine for the right reason"
    );
}

#[test]
fn the_blocklist_is_asked_of_modprobe_and_squashfs_stays_loadable() {
    let expectations = derive(&config("name: gw\n"));
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };

    // What modprobe would do, asked without doing it: a blocked module is one
    // whose loading is replaced by a program that fails.
    let Check::CommandOutputContains { argv, needle } = &find("hardening:blocked/protocols").check
    else {
        panic!("a command claim");
    };
    assert_eq!(
        argv,
        &["/usr/sbin/modprobe", "--dry-run", "--verbose", "dccp"]
    );
    assert_eq!(needle, "install /bin/false");

    // And the one module the owner said must stay: the image is a squashfs,
    // and it is always loaded, so it is asked of modprobe's configuration --
    // a dry run of a loaded module prints nothing whatever is configured.
    let Check::CommandSucceeds { argv } = &find("hardening:blocked/not_squashfs").check else {
        panic!("a yes or no");
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("modprobe --showconfig"), "{script}");
    assert!(!script.contains("--dry-run"), "{script}");
    assert!(script.contains("(install|blacklist) squashfs"), "{script}");

    // The kernel is asked about signatures, not the command line that set them.
    let Check::FileContains { path, needle } = &find("hardening:modules/signed_only").check else {
        panic!("a file claim");
    };
    assert_eq!(path, "/sys/module/module/parameters/sig_enforce");
    assert_eq!(needle, "Y");
}

#[test]
fn every_word_that_hardens_the_kernel_is_asked_of_the_running_kernel() {
    // Asked of what the kernel reports, says or does -- never of
    // `/proc/cmdline`, which keeps a word the kernel did not understand as
    // faithfully as one it did.
    let expectations = derive(&config("name: gw\n"));
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is not claimed"))
    };
    let mut asked = BTreeSet::new();
    for word in KERNEL_COMMAND_LINE {
        let id = match *word {
            "lockdown=integrity" => "hardening:modules/lockdown",
            "module.sig_enforce=1" => "hardening:modules/signed_only",
            "init_on_alloc=1" => "hardening:kernel/init_on_alloc",
            "init_on_free=1" => "hardening:kernel/init_on_free",
            "slab_nomerge" => "hardening:kernel/slab_nomerge",
            "page_alloc.shuffle=1" => "hardening:kernel/page_alloc_shuffle",
            "vsyscall=none" => "hardening:kernel/vsyscall",
            "iommu.passthrough=0" => "hardening:kernel/iommu_translated",
            "iommu.strict=1" => "hardening:kernel/iommu_strict",
            "proc_mem.force_override=never" => "hardening:kernel/proc_mem",
            "kfence.sample_interval=100" => "hardening:kernel/kfence",
            "ia32_emulation=0" => "hardening:kernel/ia32",
            // The two the kernel reports nowhere: where a system call's stack
            // starts, and whether a copy was checked, are the kernel's alone
            // to see.
            "randomize_kstack_offset=on" | "hardened_usercopy=1" => continue,
            other => panic!("{other}: a word of the command line no claim asks the kernel about"),
        };
        let claim = find(id);
        assert!(
            !format!("{:?}", claim.check).contains("/proc/cmdline"),
            "{id} reads the line back"
        );
        asked.insert(id);
    }
    // And no claim is left over from a word that went.
    let claimed: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("hardening:kernel/"))
        .collect();
    assert_eq!(
        claimed,
        asked
            .iter()
            .copied()
            .filter(|id| id.starts_with("hardening:kernel/"))
            .collect()
    );

    // The one a running machine can change is changed, and set back to the
    // command line's own value -- the value the claim asks for.
    let kfence = find("hardening:kernel/kfence");
    let Check::FileEquals { path, content } = &kfence.check else {
        panic!("a file claim");
    };
    assert!(KERNEL_COMMAND_LINE.contains(&format!("kfence.sample_interval={content}").as_str()));
    let Breaker::Commands { breaks, mends } = &kfence.breaker else {
        panic!("a breaker of its own");
    };
    assert_eq!(breaks, &format!("echo 0 > {path}"));
    assert_eq!(mends, &format!("echo {content} > {path}"));
    // The rest are read once, as the kernel boots.
    for id in claimed.iter().filter(|id| **id != kfence.id) {
        assert!(matches!(find(id).breaker, Breaker::Unbreakable(..)), "{id}");
    }
}

#[test]
fn forwarding_is_claimed_on_only_where_a_network_is_run() {
    // A consumer-only machine that forwards is a router nobody asked for.
    let laptop = derive(&config(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
    "}));
    let claim = laptop
        .iter()
        .find(|expectation| expectation.id == "hardening:ip_forward")
        .expect("the forwarding claim");
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    assert_eq!(
        needle, "0",
        "a machine that runs no network does not forward"
    );

    let router = derive(&config(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 130
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    let claim = router
        .iter()
        .find(|expectation| expectation.id == "hardening:ip_forward")
        .expect("the forwarding claim");
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    assert_eq!(needle, "1", "a machine that runs a network is a router");
}

#[test]
fn a_domain_makes_the_fully_qualified_name_a_claim_of_its_own() {
    // Separate from the hostname on purpose: `hostname` reads a file and
    // `hostname -f` resolves, so this is the one that fails when /etc/hosts is
    // wrong -- which is the failure nobody notices until something else breaks.
    let source = indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw01
    "};
    let fqdn = derive(&config(source))
        .into_iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("fqdn claim");
    // The whole name, compared whole: a part of it is in longer names.
    assert_eq!(
        fqdn.check,
        Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "test \"$(hostname -f)\" = 'gw01.office.example.com'".to_owned(),
            ],
        }
    );
    assert!(fqdn.level >= Level::Three, "asking the file would not do");
}

#[test]
fn without_a_domain_there_is_no_fully_qualified_name_to_claim() {
    let ids: BTreeSet<String> = derive(&config("name: gw\n"))
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(!ids.contains("system:fqdn"), "invented a domain");
}

#[test]
fn the_fully_qualified_name_uses_the_build_name_when_no_hostname_is_declared() {
    let source = indoc! {"
        name: gw
        domain: office.example.com
    "};
    let fqdn = derive(&config(source))
        .into_iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("fqdn claim");
    let Check::CommandSucceeds { argv } = &fqdn.check else {
        panic!("a yes or no: {:?}", fqdn.check);
    };
    assert!(
        argv.last()
            .is_some_and(|script| script.ends_with("= 'gw.office.example.com'")),
        "{argv:?}"
    );
}

#[test]
fn a_recursive_copy_claims_the_tree_rather_than_each_file() {
    // Derivation is a pure function of the parsed model (§13). Naming the
    // files would mean reading the tree, and the expectation set would then
    // depend on the machine that derived it.
    let source = indoc! {"
        name: gw
        files:
          - from: ./site
            to: /srv/site
            recursive: true
            dot_files: false
    "};
    let expectations = derive(&config(source));
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();

    assert!(ids.contains("files:directory/srv/site"), "{ids:?}");
    assert!(ids.contains("files:tree/srv/site"), "{ids:?}");
    assert!(
        !ids.contains("files:content/srv/site"),
        "a tree is not one file's contents: {ids:?}"
    );

    let tree = expectations
        .iter()
        .find(|expectation| expectation.id == "files:tree/srv/site")
        .expect("the tree claim");
    assert_eq!(
        tree.check,
        Check::TreeMatchesSource {
            path: "/srv/site".to_owned(),
            source: "./site".to_owned(),
            dot_files: false,
        },
        "the dot-file answer decides what was copied, so the claim has to carry it"
    );

    // And each claim points at the line that decided it: `recursive` is on
    // line 6, `dot_files` on line 7.
    let directory = expectations
        .iter()
        .find(|expectation| expectation.id == "files:directory/srv/site")
        .expect("the directory claim");
    assert_eq!(
        (directory.origin.field.as_str(), directory.origin.line),
        ("files.recursive", Some(5))
    );
    assert_eq!(tree.origin.line, Some(6));
}

// --- services ----------------------------------------------------------

#[test]
fn root_is_claimed_refused_unless_the_block_lets_it_in_by_key() {
    // Q-178: sshd's own reading of its file for root, either way.
    let source = |also: &str| {
        format!(
            "name: gw\nusers:\n  - name: nick\nnetworks:\n  - name: lan\n    role: \
             provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: \
             consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
             nick\n      keys: [generate]\n{also}"
        )
    };
    let read = |expectations: &[atomos_config::expectations::Expectation], id: &str| {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{claim:?}");
        };
        (argv[2].clone(), claim.level)
    };
    let refused = derive(&config(&source("")));
    assert_eq!(
        read(&refused, "ssh:root_refused"),
        (
            "sshd -T -C user=root | grep -qx 'permitrootlogin no'".to_owned(),
            Level::Two
        )
    );
    assert!(
        !refused
            .iter()
            .any(|expectation| expectation.id == "ssh:root_by_key_only")
    );
    let rooted = derive(&config(&source(
        "    - user: root\n      keys: [generate]\n",
    )));
    assert_eq!(
        read(&rooted, "ssh:root_by_key_only").0,
        "sshd -T -C user=root | grep -qx 'permitrootlogin without-password'"
    );
    assert!(
        !rooted
            .iter()
            .any(|expectation| expectation.id == "ssh:root_refused")
    );
    // Its key where root's home is, and let in by name.
    let generated = rooted
        .iter()
        .find(|expectation| expectation.id == "ssh:generated_key/root")
        .expect("claimed");
    assert_eq!(
        generated.check,
        Check::FileContains {
            path: "/root/.ssh/authorized_keys".to_owned(),
            needle: "ssh-ed25519 ".to_owned(),
        }
    );
    assert!(
        rooted
            .iter()
            .any(|expectation| expectation.id == "ssh:allowed/root")
    );
    // And each generated key logs in from the first network SSH answers on,
    // asked by the prober with the private half the build kept (Q-159):
    // broken by the key's file set aside.
    for name in ["nick", "root"] {
        let logs_in = rooted
            .iter()
            .find(|expectation| expectation.id == format!("ssh:logs_in/{name}"))
            .expect("claimed");
        assert_eq!(
            logs_in.check,
            Check::LogsIn {
                network: "lan".to_owned(),
                account: name.to_owned(),
            }
        );
        assert_eq!(logs_in.level, Level::Four);
        let Breaker::Commands { breaks, mends } = &logs_in.breaker else {
            panic!("{logs_in:?}");
        };
        let home = if name == "root" {
            "/root".to_owned()
        } else {
            format!("/home/{name}")
        };
        assert_eq!(
            breaks,
            &format!("mv {home}/.ssh/authorized_keys {home}/.ssh/authorized_keys.broken")
        );
        assert!(
            mends.ends_with(&format!(" {home}/.ssh/authorized_keys")),
            "{mends}"
        );
    }
    // A key the configuration writes is the operator's, which no test holds.
    let declared = derive(&config(&source("").replace(
        "keys: [generate]",
        "keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@desk",
    )));
    assert!(
        !declared
            .iter()
            .any(|expectation| expectation.id.starts_with("ssh:logs_in/"))
    );
}

#[test]
fn no_port_is_claimed_open_and_closed_at_the_same_address() {
    // Two networks this machine serves, each with its resolver and clock: the
    // same port on two addresses. A claim that did not say which address it
    // approached would say "53 answers from guests" for the guests' resolver
    // and "53 does not answer from guests" for the private one -- and one of
    // the two would fail whatever the machine did.
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 140
            address: 192.168.10.1/24
          - name: guests
            role: provider
            vlan: 150
            address: 192.168.20.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let mut open = std::collections::BTreeSet::new();
    let mut closed = std::collections::BTreeSet::new();
    for expectation in derive(&config(source)) {
        match expectation.check {
            Check::PortReachableFrom { network, on, port } => {
                open.insert((network, on, port));
            }
            Check::PortNotReachableFrom { network, on, port } => {
                closed.insert((network, on, port));
            }
            _ => {}
        }
    }
    let both: Vec<_> = open.intersection(&closed).collect();
    assert!(both.is_empty(), "claimed both ways: {both:?}");
    assert!(
        closed.contains(&("guests".to_owned(), "private".to_owned(), Port::udp(53))),
        "and the resolver on the private network is still closed to the guests"
    );
}

#[test]
fn a_pppoe_connection_claims_its_account_and_that_it_holds_no_password() {
    // The negative is the one the vault exists for: `1` is NetworkManager's
    // flag for a secret an agent owns, and anything else means the image is
    // carrying the password.
    let claims = derive(&config(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
            vlan: 7
            pppoe:
              username: ISP-user-12345
              password: vault:pppoe-isp
        vault:
          unlock: passphrase
    "}));

    let by_id = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is not derived"))
            .clone()
    };

    let user = by_id("networks:pppoe_user/wan");
    assert_eq!(user.origin.field, "networks.pppoe.username");
    // The whole account name: not one that holds it.
    assert!(decides(&user.check, "nmcli", "ISP-user-12345"));
    assert!(!decides(&user.check, "nmcli", "ISP-user-123456"));
    // As `nmcli -g` prints a colon, which an account name may hold.
    let coloned = derive(&config(indoc! {"
        name: gw
        networks:
          - name: wan
            role: consumer
            address: pppoe
            pppoe:
              username: 'user:1@isp'
              password: vault:pppoe-isp
        vault:
          unlock: passphrase
    "}));
    let coloned = check_of(&coloned, "networks:pppoe_user/wan");
    assert!(decides(&coloned, "nmcli", "user\\:1@isp"));
    assert!(!decides(&coloned, "nmcli", "user\\:1@isp.example"));

    assert!(matches!(
        &by_id("networks:pppoe_secret_not_in_image/wan").check,
        Check::CommandOutputContains { needle, .. } if needle == "1"
    ));

    // Nothing chosen refuses nothing, which is what negotiating is: the
    // profile's `[ppp]` -- which asks whether the line is there -- refusing
    // nothing, and `nmcli -g` saying so after the profile's name. A profile
    // that is not there says nothing at all, and an empty line after the
    // answer is not the answer.
    let negotiated = by_id("networks:pppoe_authentication/wan");
    assert_eq!(negotiated.origin.line, None, "it came from a default");
    assert!(decides(&negotiated.check, "nmcli", "wan\nno\nno\nno"));
    assert!(!decides(&negotiated.check, "nmcli", "wan"));
    assert!(!decides(&negotiated.check, "nmcli", ""));
    assert!(!decides(&negotiated.check, "nmcli", "wan\nno\nyes\nyes"));
    assert!(!decides(&negotiated.check, "nmcli", "wan\nno\nno\nno\n"));

    // And the line asked whether it is there, given up when it is not, and
    // dialled again for ever.
    let kept = by_id("networks:pppoe_keepalive/wan");
    assert!(decides(&kept.check, "nmcli", "10\n3\n0"));
    assert!(!decides(&kept.check, "nmcli", "0\n0\n-1"));
}

#[test]
fn a_chosen_authentication_method_refuses_the_others() {
    // Writing one down is a statement that somebody found out what the
    // provider insists on -- so what is claimed is that the rest are refused.
    for (chosen, expected) in [
        ("pap", "wan\nno\nyes\nyes"),
        ("chap", "wan\nyes\nno\nyes"),
        ("ms_chap_v2", "wan\nyes\nyes\nno"),
    ] {
        let claims = derive(&config(&format!(
            "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    \
             address: pppoe\n    pppoe:\n      username: ISP-user\n      \
             password: vault:isp\n      authentication: {chosen}\nvault:\n  unlock: passphrase\n"
        )));
        let claim = claims
            .iter()
            .find(|claim| claim.id == "networks:pppoe_authentication/wan")
            .expect("derived");
        assert_eq!(
            claim.origin.line,
            Some(9),
            "a declared method points at the line it was written on"
        );
        assert!(
            decides(&claim.check, "nmcli", expected),
            "for {chosen}: {:?}",
            claim.check
        );
        assert!(
            !decides(&claim.check, "nmcli", "wan"),
            "for {chosen}: negotiating is not choosing"
        );
    }
}

#[test]
fn a_hardware_category_claims_what_can_be_asked_of_a_machine_without_the_hardware() {
    // The line worth holding: the image is tested in a virtual machine with no
    // graphics card, no sound card and no wireless card in it, so every claim
    // here is about what is *in* the image and settled about it. A claim that a
    // GPU works would fail on every run for the right reason, which is the same
    // as not being read.
    let expectations = derive(&config(indoc! {"
        name: gw
        drivers: [amd_graphics, audio]
    "}));
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "drivers:amd_graphics/installed",
        "drivers:audio/installed",
        "drivers:audio/starts_for_a_user",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
    // Nothing is written down to load early any more: that existed only for
    // the module lock, and the lock is gone (§12, Q-064).
    assert!(!ids.iter().any(|id| id.ends_with("loads_before_the_lock")));

    // And the claim points at the line the category was written on, so a
    // failure names the declaration rather than only the package (§6).
    let installed = expectations
        .iter()
        .find(|expectation| expectation.id == "drivers:amd_graphics/installed")
        .expect("the claim");
    assert_eq!(installed.origin.field, "drivers");
    assert_eq!(installed.origin.line, Some(2));
}

#[test]
fn every_hardware_category_claims_that_its_own_keystone_package_is_installed() {
    // One claim per category, and the package chosen is in each case the one the
    // category would be useless without -- so a category that silently installed
    // nothing would be caught by the machine rather than by a reader.
    let expectations = derive(&config(indoc! {"
        name: gw
        drivers: [wifi, intel_graphics, nvidia_graphics, amd_graphics, audio]
    "}));

    let claimed = |id: &str| {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is missing"));
        match &claim.check {
            Check::CommandOutputContains { argv, .. } => argv.last().cloned().unwrap_or_default(),
            Check::FileContains { needle, .. } => needle.clone(),
            other => panic!("{id} is {other:?}"),
        }
    };

    for (id, expected) in [
        ("drivers:amd_graphics/installed", "firmware-amd-graphics"),
        ("drivers:intel_graphics/installed", "intel-media-va-driver"),
        (
            "drivers:nvidia_graphics/installed",
            "firmware-nvidia-graphics",
        ),
        ("drivers:audio/installed", "pipewire"),
        ("drivers:wifi/installed", "wpasupplicant"),
    ] {
        assert_eq!(claimed(id), expected, "for {id}");
    }
}

#[test]
fn choosing_nvidia_no_longer_forbids_the_proprietary_driver() {
    // The owner lifted the hard block (Q-065) and decided against offering the
    // proprietary driver (Q-072): nouveau is the only NVIDIA driver this project
    // installs, and no claim fails an image because somebody else's package put
    // `nvidia-driver` there.
    let with = derive(&config("name: gw\ndrivers: [nvidia_graphics]\n"));
    assert!(
        !with
            .iter()
            .any(|expectation| expectation.id.contains("proprietary")),
        "no claim forbids the proprietary driver"
    );

    // Nothing is claimed about hardware nobody mentioned.
    let without = derive(&config("name: gw\n"));
    assert!(
        !without
            .iter()
            .any(|expectation| expectation.id.starts_with("drivers:"))
    );
}

#[test]
fn a_wireless_card_claims_the_country_the_kernel_answers() {
    // What the kernel answers, not what was written (Q-067): `iw reg get` asks
    // the regulatory core, so a database that did not load or a card that
    // ignored the hint is a failure here.
    let claims = derive(&config(indoc! {"
        name: gw
        system:
          timezone: Europe/Berlin
        drivers: [wifi]
    "}));
    let claim = claims
        .iter()
        .find(|expectation| expectation.id == "drivers:wifi/country")
        .expect("the country claim");
    let Check::CommandOutputContains { argv, needle } = &claim.check else {
        panic!("a command claim");
    };
    assert_eq!(argv, &["iw", "reg", "get"]);
    assert_eq!(needle, "country DE:");

    // Where the country was written, the claim points at that line, because
    // that is where a wrong one is fixed (§6).
    let overridden = derive(&config(indoc! {"
        name: gw
        system:
          country: LI
        drivers: [wifi]
    "}));
    let claim = overridden
        .iter()
        .find(|expectation| expectation.id == "drivers:wifi/country")
        .expect("the country claim");
    assert_eq!(claim.origin.field, "system.country");
    assert_eq!(claim.origin.line, Some(3));

    // And none for a machine that has no wireless card to tell.
    let wired = derive(&config("name: gw\ndrivers: [audio]\n"));
    assert!(
        !wired
            .iter()
            .any(|expectation| expectation.id == "drivers:wifi/country")
    );
}

#[test]
fn a_virtual_machine_claims_its_console_and_its_disk() {
    let claims = derive(&config(indoc! {"
        name: runner
        target: vm
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes: [{ name: work, path: /srv/work }]
        vm:
          pools:
            - pool: data
              size: 8GiB
    "}));
    let find = |id: &str| {
        claims
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is missing"))
    };

    assert!(matches!(
        &find("output:built/qcow2").check,
        Check::ArtefactExists { kind } if kind == "qcow2"
    ));
    let Check::FileContains { path, needle } = &find("target:vm/serial_console").check else {
        panic!("a file claim");
    };
    assert_eq!(
        (path.as_str(), needle.as_str()),
        ("/proc/cmdline", "console=ttyS0")
    );

    // The pool's partition is the one after the ESP, at the size the image
    // gave it, in the kernel's 512-byte sectors -- and the claim points at the
    // line the size was written on.
    let partition = find("target:vm/partition/data");
    let Check::FileEquals { path, content } = &partition.check else {
        panic!("a file claim");
    };
    assert_eq!(path, "/sys/block/vda/vda2/size");
    assert_eq!(content, &(8_u64 * 1024 * 1024 * 1024 / 512).to_string());
    assert_eq!(partition.origin.field, "vm.pools.size");
    assert_eq!(partition.origin.line, Some(12));

    // And it claims no firmware blobs, which a virtual machine is built without
    // (Q-068) -- the booted machine is what found this claim being made of it.
    assert!(
        !claims
            .iter()
            .any(|expectation| expectation.id == "base:firmware")
    );
    assert!(
        claims
            .iter()
            .any(|expectation| expectation.id == "base:microcode/intel")
    );
    let real = derive(&config("name: gw\n"));
    assert!(
        real.iter()
            .any(|expectation| expectation.id == "base:firmware")
    );

    // A stateless one has no partitions to claim.
    let stateless = derive(&config("name: runner\ntarget: vm\n"));
    assert!(
        !stateless
            .iter()
            .any(|expectation| expectation.id.starts_with("target:vm/partition/"))
    );
}

#[test]
fn a_locale_is_claimed_compiled_under_the_c_library_s_spelling() {
    // A modifier after the codeset, as the archive lists it: locale-gen
    // compiled sr_RS.UTF-8@latin into the build machine's own as
    // sr_RS.utf8@latin.
    for (written, listed) in [
        ("de_DE.UTF-8", "de_DE.utf8"),
        ("C.UTF-8", "C.utf8"),
        ("sr_RS.UTF-8@latin", "sr_RS.utf8@latin"),
    ] {
        let source = format!("name: gw\nsystem:\n  locale: {written}\n");
        let compiled = derive(&config(&source))
            .into_iter()
            .find(|expectation| expectation.id == "system:locale/compiled")
            .expect("claimed");
        assert_eq!(
            compiled.check,
            Check::CommandOutputContains {
                argv: vec!["locale".to_owned(), "-a".to_owned()],
                needle: listed.to_owned(),
            }
        );
    }
}

#[test]
fn a_bound_client_of_a_group_that_is_all_bound_claims_there_is_no_loose_set() {
    // With every client bound, the ruleset has no set that ignores hardware,
    // so that it is absent is the claim -- after the bound set is there.
    let source = indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 20
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        firewall:
          groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.51
                  mac: \"aa:bb:cc:dd:ee:ff\"
          routes:
            - from: private
              to: external
              only: [printers]
    "};
    let claim = derive(&config(source))
        .into_iter()
        .find(|claim| claim.id == "firewall:member_mac/printers/192.168.10.51")
        .expect("the bound-only claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    assert_eq!(
        argv.last().map(String::as_str),
        Some(
            "nft list set inet atomos group.printers.bound >/dev/null && ! nft list set inet atomos \
             group.printers >/dev/null 2>&1"
        )
    );

    // Beside a client named by its address alone, the loose set is there, and
    // the bound client's address is the one thing not in it.
    let mixed = source.replace(
        "      clients:\n",
        "      clients:\n        - address: 192.168.10.50\n",
    );
    let claim = derive(&config(&mixed))
        .into_iter()
        .find(|claim| claim.id == "firewall:member_mac/printers/192.168.10.51")
        .expect("the bound-only claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    assert!(
        argv.last().is_some_and(|script| script.ends_with(
            "! nft get element inet atomos group.printers '{ 192.168.10.51 }' >/dev/null 2>&1"
        )),
        "{argv:?}"
    );
}

// --- the words a claim looks for -----------------------------------------

/// The check a claim makes, by its id.
#[test]
fn ssh_behind_somebody_else_s_router_is_claimed_from_the_subnet_alone() {
    // Q-330: on a network the internet is behind and does not reach into,
    // an inward service is accepted from its own IPv4 subnet and its link's
    // IPv6 neighbours -- and from no source beyond them.
    let source = |network: &str| {
        format!(
            "name: desk\nnetworks:\n  - name: home\n    role: consumer\n{network}users:\n  - \
             name: nick\nssh:\n  reachable_from: [home]\n  users:\n    - user: nick\n      \
             keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n"
        )
    };
    let ranged = derive(&config(&source(
        "    address: dhcp\n    internet: outbound\n    range: 192.168.1.0/24\n",
    )));
    let claim = |id: &str| {
        ranged
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"))
    };
    let nft = vec!["nft".to_owned(), "list".to_owned(), "ruleset".to_owned()];
    for (id, needle) in [
        (
            "firewall:within/home/tcp/22",
            "iifname \"home\" ip saddr 192.168.1.0/24 tcp dport 22 accept",
        ),
        (
            "firewall:within_link/home/tcp/22",
            "iifname \"home\" ip6 saddr fe80::/10 tcp dport 22 accept",
        ),
    ] {
        let within = claim(id);
        assert_eq!(
            within.check,
            Check::CommandOutputContains {
                argv: nft.clone(),
                needle: needle.to_owned(),
            }
        );
        assert_eq!(within.level, Level::Two);
        assert_eq!(
            (within.origin.field.as_str(), within.origin.line),
            ("networks.range", Some(7))
        );
        let Breaker::Commands { breaks, .. } = &within.breaker else {
            panic!("{id} broken by a command");
        };
        assert!(breaks.contains("nft flush ruleset"), "{breaks}");
    }
    let beyond = claim("firewall:not_beyond/home/tcp/22");
    let everywhere = "iifname \"home\" tcp dport 22 accept";
    assert_eq!(
        beyond.check,
        Check::CommandOutputExcludes {
            argv: nft.clone(),
            needle: everywhere.to_owned(),
        }
    );
    assert_eq!(
        (beyond.origin.field.as_str(), beyond.origin.line),
        ("networks.internet", Some(6))
    );
    let Breaker::Commands { breaks, mends } = &beyond.breaker else {
        panic!("the absence broken by a command");
    };
    assert!(
        breaks.ends_with(&format!("nft add rule inet atomos input {everywhere}")),
        "{breaks}"
    );
    assert!(mends.contains("nft -f"), "{mends}");
    // A fixed address says its subnet with its prefix length.
    let fixed = derive(&config(&source(
        "    address: 192.168.1.20/24\n    internet: outbound\n    gateway: 192.168.1.1\ndns:\n  \
         upstream: [192.168.1.1, 9.9.9.9]\n",
    )));
    let within = fixed
        .iter()
        .find(|claim| claim.id == "firewall:within/home/tcp/22")
        .expect("claimed");
    assert_eq!(
        (within.origin.field.as_str(), within.origin.line),
        ("networks.address", Some(5))
    );
    // Where the internet is not behind it, nothing is narrowed: the
    // interface is what an opening is accepted on.
    for network in [
        "    address: dhcp\n",
        "    address: dhcp\n    internet: none\n",
    ] {
        assert!(
            !derive(&config(&source(network)))
                .iter()
                .any(|claim| claim.id.starts_with("firewall:within")),
            "{network}"
        );
    }
}

fn check_of(expectations: &[atomos_config::expectations::Expectation], id: &str) -> Check {
    expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"))
        .check
        .clone()
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// What a claim asks, where it is about what is not built yet too: an
/// installation's pool, which the installer makes, says so of each claim.
fn inside(check: &Check) -> &Check {
    match check {
        Check::Unbuilt { claim, .. } => claim,
        other => other,
    }
}

/// What a claim decides on a machine where `tool` prints `answer`: its script
/// run by `sh`, with `tool` on the `PATH` a stand-in that prints just that.
/// The claim's behaviour, rather than its text.
fn decides(check: &Check, tool: &str, answer: &str) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let directory = temporary.path();
    let stand_in = directory.join(tool);
    std::fs::write(&stand_in, "#!/bin/sh\nprintf '%s\\n' \"$ANSWER\"\n").expect("written");
    let mut permissions = std::fs::metadata(&stand_in).expect("there").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&stand_in, permissions).expect("executable");
    let status = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", directory.display()))
        .env("ANSWER", answer)
        .status()
        .expect("sh runs");
    status.success()
}

#[test]
fn a_claim_looks_for_the_whole_answer_and_not_a_word_inside_another() {
    // The needle is the claim. "active" is inside "inactive", "Data, " is in
    // every profile, and "default" is in every default route: each would
    // pass on a machine where the claim is false. So each is pinned whole.
    let expectations = derive(&config(indoc! {"
        name: gw
        target: installation
        networks:
          - name: private
            role: provider
            vlan: 70
            address: 192.168.10.1/24
          - name: external
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    let running = |unit: &str| Check::CommandOutputContains {
        argv: argv(&["systemctl", "show", "--property=ActiveState", unit]),
        needle: "ActiveState=active".to_owned(),
    };
    assert_eq!(
        check_of(&expectations, "networks:backend"),
        running("NetworkManager.service")
    );
    // And only root drives it: asked as `nobody`, every permission a plain
    // `no` -- something is printed, and nothing that is not.
    let Check::CommandSucceeds { argv: asked } = check_of(&expectations, "networks:root_only")
    else {
        panic!("a command that succeeds");
    };
    assert!(
        asked[2].starts_with("said=$(setpriv --reuid=65534 --regid=65534 --clear-groups"),
        "{asked:?}"
    );
    assert!(asked[2].contains("test -n \"$said\""), "{asked:?}");
    assert!(asked[2].ends_with("grep -qv ':no$'"), "{asked:?}");
    // The route the kernel would take, not a list of routes: a default route
    // through "external_lte" names "external" as well, and a second default
    // route of higher metric is listed but never taken.
    assert_eq!(
        check_of(&expectations, "networks:way_out/external"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "route", "get", "192.0.2.1"]),
            needle: " dev external ".to_owned(),
        }
    );
    for (integrity, profile) in [(true, "Data, RAID1"), (false, "Data, single")] {
        let expectations = derive(&config(&format!(
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 2\n      \
             enforce_integrity: {integrity}\n      subvolumes:\n        - name: srv\n          \
             path: /srv\n"
        )));
        assert_eq!(
            inside(&check_of(&expectations, "storage:integrity/data")),
            &Check::CommandOutputContains {
                argv: argv(&["btrfs", "filesystem", "df", "/srv"]),
                needle: profile.to_owned(),
            }
        );
    }
}

#[test]
fn a_claim_about_a_file_names_the_file_and_one_about_a_program_does_not() {
    // What decides whether a copy that replaces a file is a second answer in
    // it (Q-099): only the claims about a file's contents or shape name one.
    use atomos_config::expectations::{Check, PathKind};

    for (check, file) in [
        (
            Check::FileEquals {
                path: "/etc/a".to_owned(),
                content: "x".to_owned(),
            },
            Some("/etc/a"),
        ),
        (
            Check::FileContains {
                path: "/etc/b".to_owned(),
                needle: "x".to_owned(),
            },
            Some("/etc/b"),
        ),
        (
            Check::PathIs {
                path: "/etc/c".to_owned(),
                kind: PathKind::Anything,
            },
            Some("/etc/c"),
        ),
        (
            Check::SymlinkTargetEndsWith {
                path: "/etc/d".to_owned(),
                suffix: "x".to_owned(),
            },
            Some("/etc/d"),
        ),
        (
            Check::CommandSucceeds {
                argv: vec!["/usr/bin/true".to_owned()],
            },
            None,
        ),
    ] {
        assert_eq!(check.file(), file, "{check:?}");
    }
}

#[test]
fn a_mount_claims_the_filesystem_it_names_mounted_where_it_says_and_confined() {
    let config = atomos_config::parse(
        "gw.yaml",
        "name: runner\ntarget: vm\nmounts:\n  - path: /srv/cache\n    uuid: \
         0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n  - path: /var/lib/builds\n    label: scratch\n    \
         subvolume: data/builds\n",
    )
    .expect("it parses");
    let claims = atomos_config::expectations::derive(&config);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"))
    };
    for (id, field, says) in [
        ("mounts:mounted/srv/cache", "mounts.path", "TARGET"),
        (
            "mounts:filesystem/srv/cache",
            "mounts.uuid",
            "0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b",
        ),
        (
            "mounts:filesystem/var/lib/builds",
            "mounts.label",
            "scratch",
        ),
        (
            "mounts:subvolume/var/lib/builds",
            "mounts.subvolume",
            "/data/builds",
        ),
        ("mounts:confined/srv/cache", "mounts.path", "nosuid"),
    ] {
        let found = claim(id);
        assert_eq!(found.origin.field, field, "{id}");
        assert!(
            format!("{:?}", found.check).contains(says),
            "{id}: {:?}",
            found.check
        );
    }
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "mounts:subvolume/srv/cache"),
        "a filesystem's top is no subvolume"
    );
    // Each the whole of what `findmnt` answers, at both ends.
    let label = &claim("mounts:filesystem/var/lib/builds").check;
    assert!(decides(label, "findmnt", "scratch"));
    assert!(!decides(label, "findmnt", "myscratch"));
    assert!(!decides(label, "findmnt", "scratch2"));
    let subvolume = &claim("mounts:subvolume/var/lib/builds").check;
    assert!(decides(subvolume, "findmnt", "/data/builds"));
    assert!(!decides(subvolume, "findmnt", "/old/data/builds"));
}

#[test]
fn an_application_is_found_by_its_program_behind_an_interpreter_and_with_a_space() {
    // A script is run by its interpreter, so its path is the command line's
    // second word; and a path may hold a space, which is not split at.
    let account = std::process::Command::new("id")
        .arg("-un")
        .output()
        .expect("id runs");
    let account = String::from_utf8(account.stdout)
        .expect("text")
        .trim()
        .to_owned();
    let temporary = tempfile::Builder::new()
        .prefix("atomos kiosk app ")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let script = at.join("run.sh");
    std::fs::write(&script, "sleep 30\n").expect("a script");
    let script = script.to_str().expect("text").to_owned();
    let mut running = std::process::Command::new("/bin/sh")
        .arg(&script)
        .spawn()
        .expect("it runs");
    std::thread::sleep(std::time::Duration::from_millis(200));

    let asked = |program: &str| {
        let claim = derive(&config(&format!(
            "name: lobby\nusers:\n  - name: {account}\n    service: true\nkiosk:\n  \
             user: {account}\n  command: [\"{program}\"]\n"
        )))
        .into_iter()
        .find(|expectation| expectation.id == "kiosk:shows")
        .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .status()
            .expect("sh runs")
            .success()
    };
    let found = asked(&script);
    let elsewhere = asked("/opt/nothing/run.sh");
    let _ = running.kill();
    let _ = running.wait();
    assert!(
        found,
        "the script, behind its interpreter, with a space in its path"
    );
    assert!(!elsewhere, "and not another program");
}

/// A machine with one secret in its vault, opened `unlock` on `target`.
fn vaulted(target: &str, unlock: &str) -> atomos_config::Config {
    config(&format!(
        "name: gw\ntarget: {target}\nnetworks:\n  - name: wan\n    role: consumer\n    \
         address: pppoe\n    pppoe:\n      username: u\n      password: vault:isp\n\
         vault:\n  unlock: {unlock}\n"
    ))
}

#[test]
fn a_vault_that_opens_at_boot_is_claimed_open_by_its_one_way() {
    for unlock in ["hypervisor", "passphrase"] {
        let derived = derive(&vaulted("vm", unlock));
        let vault: Vec<_> = derived
            .iter()
            .filter(|expectation| expectation.id.starts_with("vault:"))
            .collect();
        let ids: Vec<&str> = vault
            .iter()
            .map(|expectation| expectation.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                format!("vault:held_open/{unlock}"),
                format!("vault:opened_by/{unlock}"),
                format!("vault:not_opened_halts/{unlock}"),
                "vault:known_to_networkmanager".to_owned(),
                "vault:holds/isp".to_owned(),
            ],
            "{unlock}"
        );
        // The entry it refers to is in the vault the image carries, asked by
        // its name, which the file keeps in the clear; a single file's vault
        // is the configuration's whole, so nothing is claimed of what else.
        assert_eq!(vault[4].origin.field, "networks.pppoe.password");
        let Check::CommandSucceeds { argv } = &vault[4].check else {
            panic!("{:?}", vault[4].check);
        };
        assert_eq!(argv, &["grep", "-qP", "^isp\\t", "/usr/lib/atomos/vault"]);
        for expectation in &vault[..3] {
            assert_eq!(
                expectation.origin.field, "vault.unlock",
                "{}",
                expectation.id
            );
        }
        // NetworkManager took the keyring, which the keyring says once it did;
        // pointing at the secret it is there for.
        assert_eq!(vault[3].origin.field, "networks.pppoe.password");
        assert_eq!(vault[3].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[3].check else {
            panic!("{:?}", vault[3].check);
        };
        assert_eq!(needle, "NetworkManager asks it for its networks' secrets");
        // Held open is what the running keyring says, not what a file says.
        assert_eq!(vault[0].level, Level::Three);
        let Check::CommandOutputContains { needle, .. } = &vault[1].check else {
            panic!("{:?}", vault[1].check);
        };
        assert_eq!(
            needle,
            &format!("argv[]=/usr/lib/atomos/atomos-keyring {unlock} ;")
        );
    }
}

#[test]
fn a_vault_nothing_opens_at_boot_yet_makes_no_claim_it_could_not_keep() {
    // A TPM opens what the installer seals, and the installer is not built.
    let derived = derive(&vaulted("installation", "tpm"));
    assert!(
        derived
            .iter()
            .all(|expectation| !expectation.id.starts_with("vault:")),
        "{:?}",
        derived
            .iter()
            .map(|expectation| &expectation.id)
            .collect::<Vec<_>>()
    );
    let derived = derive(&config("name: gw\n"));
    assert!(
        derived
            .iter()
            .all(|expectation| !expectation.id.starts_with("vault:"))
    );
}

#[test]
fn a_network_s_secret_is_claimed_given_by_the_vault_where_it_opens_at_boot() {
    // What the keyring says each time it answers NetworkManager: the network
    // and the setting, never the secret.
    let derived = derive(&vaulted("vm", "hypervisor"));
    let claim = derived
        .iter()
        .find(|expectation| expectation.id == "networks:secret_from_vault/wan")
        .expect("the PPPoE password's claim");
    assert_eq!(claim.level, Level::Three, "what the running keyring did");
    assert_eq!(claim.origin.field, "networks.pppoe.password");
    let Check::CommandOutputContains { argv, needle } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(argv[0], "journalctl");
    assert!(
        argv.iter()
            .any(|word| word == "--unit=atomos-keyring.service"),
        "{argv:?}"
    );
    assert_eq!(
        needle,
        "NetworkManager was given the secret of wan, pppoe.password\n"
    );

    let wireless = derive(&config(indoc! {"
        name: laptop
        target: vm
        drivers: [wifi]
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: Office
              passphrase: vault:office-wifi
        vault:
          unlock: passphrase
    "}));
    let Check::CommandOutputContains { needle, .. } =
        check_of(&wireless, "networks:secret_from_vault/office")
    else {
        panic!("the passphrase's claim says what the keyring says");
    };
    assert_eq!(
        needle,
        "NetworkManager was given the secret of office, 802-11-wireless-security.psk\n"
    );

    // A vault nothing opens at boot gives nothing, and a network with no
    // secret is given none.
    let sealed = derive(&vaulted("installation", "tpm"));
    assert!(
        sealed
            .iter()
            .all(|expectation| !expectation.id.starts_with("networks:secret_from_vault/")),
        "a TPM's vault is opened by nothing yet"
    );
    let two = derive(&config(
        "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: dhcp\n  - \
         name: wan\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
         username: u\n      password: vault:isp\nvault:\n  unlock: passphrase\n",
    ));
    let given: Vec<&str> = two
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("networks:secret_from_vault/"))
        .collect();
    assert_eq!(given, ["networks:secret_from_vault/wan"]);
}

#[test]
fn sshd_answers_with_one_ed25519_host_key_where_the_machine_keeps_it() {
    // Q-128: Ed25519 alone; given by the keyring where the machine keeps it, made
    // at every boot where it has no pool to keep it on. Decided on what `sshd
    // -T` prints, every `hostkey` line of it.
    let machine = |rest: &str| {
        config(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: \
             dhcp\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
             ada\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n{rest}"
        ))
    };
    let made = "/etc/ssh/ssh_host_ed25519_key";
    let given = "/run/credentials/ssh.service/ssh_host_ed25519_key";
    for (machine, answered_with, other) in [
        (machine(""), made, given),
        (
            machine(
                "target: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\nstorage:\n  pools:\n    \
                 - name: data\n      disks: 1\n      enforce_integrity: false\n      \
                 subvolumes:\n        - name: home\n          path: /srv/home\n\
                 vault:\n  unlock: hypervisor\n",
            ),
            given,
            made,
        ),
    ] {
        let expectations = derive(&machine);
        let ed25519 = check_of(&expectations, "ssh:host_key_ed25519");
        assert!(decides(
            &ed25519,
            "sshd",
            &format!("port 22\nhostkey {answered_with}")
        ));
        assert!(!decides(&ed25519, "sshd", &format!("hostkey {other}")));
        assert!(!decides(
            &ed25519,
            "sshd",
            &format!("hostkey {answered_with}\nhostkey /etc/ssh/ssh_host_rsa_key")
        ));
        assert!(!decides(&ed25519, "sshd", "port 22"));
        assert_eq!(
            expectations
                .iter()
                .any(|claim| claim.id == "ssh:host_key_kept"),
            answered_with == given
        );
    }
}

#[test]
fn a_device_whose_pair_the_build_makes_is_claimed_joined_as_it_and_out_where_whole() {
    // Q-159: the prober joins as the device, with the file it was handed;
    // where the device sends everything through the tunnel (Q-197), it
    // reaches the world too. A device whose key is written has no file of
    // its own to join with, and nothing is claimed of it here.
    let mut config = config(indoc! {"
        name: gw
        domain: office.example.com
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        firewall:
          routes:
            - from: vpn
              to: uplink
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: generate
              - name: roaming
                address: 10.99.0.3
                key: generate
                tunnel: full
              - name: camera
                address: 10.99.0.4
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    // The key the build made, as the build puts it beside `generate`.
    config.wireguard[0].peers.value[0].made =
        Some("+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=".to_owned());
    let claims = derive(&config);
    let ids: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    for id in [
        "wireguard:joined/vpn/sensor-hall",
        "wireguard:joined/vpn/roaming",
        "wireguard:out/vpn/roaming",
    ] {
        assert!(ids.contains(id), "{id} in {ids:?}");
    }
    for id in [
        "wireguard:out/vpn/sensor-hall",
        "wireguard:joined/vpn/camera",
        // A tunnel carries no broadcast, and so no DHCP to answer or not.
        "services:dhcp_closed/vpn",
    ] {
        assert!(!ids.contains(id), "{id} in {ids:?}");
    }
    assert_eq!(
        check_of(&claims, "wireguard:out/vpn/roaming"),
        Check::JoinedAs {
            network: "vpn".to_owned(),
            peer: "roaming".to_owned(),
            out: true,
        }
    );
    let joined = claims
        .iter()
        .find(|claim| claim.id == "wireguard:joined/vpn/sensor-hall")
        .expect("claimed");
    assert_eq!(joined.level, Level::Four);
    // Broken by taking the device off the tunnel, by the key it was made.
    let Breaker::Commands { breaks, .. } = &joined.breaker else {
        panic!("{joined:?}");
    };
    assert!(
        breaks.contains("peer '+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=' remove"),
        "{breaks}"
    );
    // And the machine lets it in by that key.
    let Check::CommandOutputContains { needle, .. } =
        check_of(&claims, "wireguard:peer/vpn/sensor-hall")
    else {
        panic!("a command");
    };
    assert_eq!(
        needle,
        "+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\t10.99.0.2/32\n"
    );
}

#[test]
fn a_tunnel_network_with_no_free_address_asks_nobody_s_unanswered() {
    // Beside a wire, the machine and its one peer fill a /30: no address
    // is left that nobody holds, and so nothing is asked of one.
    let claims = derive(&config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            vlan: 10
            address: 10.99.0.1/30
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: phone
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "}));
    let ids: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert!(ids.contains("wireguard:answered_for/vpn/phone"), "{ids:?}");
    assert!(
        !ids.contains("wireguard:answers_for_peers_alone/vpn"),
        "{ids:?}"
    );
}

#[test]
fn wireguard_under_a_vault_a_tpm_opens_is_said_to_be_not_built() {
    // An installation whose vault the installer seals to its TPM: nothing
    // gives the interface its key until the installer is built.
    let source = indoc! {"
        name: gw
        target: installation
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
          - name: lan
            role: provider
            vlan: 10
            address: 192.168.10.1/24
            dhcp:
              range: 192.168.10.100-192.168.10.200
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: tpm
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "};
    let claims = derive(&config(source));
    let unbuilt = |id: &str| {
        matches!(
            claims
                .iter()
                .find(|claim| claim.id == id)
                .map(|claim| &claim.check),
            Some(Check::Unbuilt { .. })
        )
    };
    let named = |id: &str| claims.iter().any(|claim| claim.id == id);
    // Its own claims, and those about the network it makes -- asked from
    // it, of what crosses to it and from it.
    for id in [
        "wireguard:listens/vpn",
        "wireguard:peer/vpn/sensor-hall",
        "services:resolver/vpn",
        "firewall:answers/vpn",
        "firewall:closed/vpn->lan",
        "firewall:closed/lan->vpn",
    ] {
        assert!(
            named(id) && unbuilt(id),
            "{id} is asked as if it were built"
        );
    }
    // Every other network's, as built as it is.
    for id in [
        "services:resolver/lan",
        "firewall:answers/lan",
        "firewall:closed/lan->uplink",
    ] {
        assert!(named(id) && !unbuilt(id), "{id} is said to be not built");
    }
    // A vault opened at boot gives it its key.
    let opened = derive(&config(
        &source
            .replace("unlock: tpm", "unlock: passphrase")
            .replace("target: installation\n", ""),
    ));
    assert!(
        opened
            .iter()
            .filter(|claim| claim.id.contains("vpn"))
            .all(|claim| !matches!(claim.check, Check::Unbuilt { .. }))
    );
}

#[test]
fn a_wireguard_network_of_its_own_is_claimed_as_wg_shows_it() {
    let config = config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            port: 51821
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    let claims = derive(&config);
    assert_eq!(
        check_of(&claims, "wireguard:listens/vpn"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "vpn", "listen-port"]),
            needle: "51821\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:peer/vpn/sensor-hall"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "vpn", "allowed-ips"]),
            needle: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\t10.99.0.2/32\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:routed/vpn/sensor-hall"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "-4", "-o", "route", "get", "10.99.0.2"]),
            needle: " dev vpn ".to_owned(),
        }
    );
    // Up as every network is; the wire's questions are a wire's.
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "wireguard:up/vpn" || claim.id == "wireguard:proxied/vpn")
    );
    assert_eq!(
        check_of(&claims, "wireguard:loose/vpn"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/vpn/rp_filter".to_owned(),
            content: "2".to_owned(),
        }
    );
    // The key, asked of a `wg` that answers as the kernel would: one there,
    // and none -- `wg` prints `(none)` for an interface with no key.
    let Check::CommandSucceeds { argv: script } = check_of(&claims, "wireguard:keyed/vpn") else {
        panic!("a script")
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-wg-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    for (printed, holds) in [
        ("C+mfq2hz8HxBpf1a9YDn2LEYTRfUMSLJOBvzIEBXrHU=", true),
        ("(none)", false),
        ("", false),
    ] {
        let program = stand_in.join("wg");
        std::fs::write(&program, format!("#!/bin/sh\necho '{printed}'\n")).expect("a stand-in");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("runnable");
        let ran = std::process::Command::new(&script[0])
            .args(&script[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{printed:?}");
    }
    // And a network that is not one, nothing.
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.contains("uplink") && claim.id.starts_with("wireguard:"))
    );
}

#[test]
fn a_tunnel_is_broken_by_moving_it_to_a_port_no_other_tunnel_listens_on() {
    // The port after the vpn's is the office's: moved there, the vpn would
    // fail to listen at all rather than listen where nobody looks, and the
    // office's would be the tunnel the break took down.
    let config = config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
          - name: office
            role: provider
            address: 10.98.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            port: 51820
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
          - network: office
            port: 51821
            peers:
              - name: laptop
                address: 10.98.0.2
                key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    let claims = derive(&config);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "wireguard:listens/vpn")
        .expect("claimed");
    let Breaker::Commands { breaks, mends } = &listens.breaker else {
        panic!("commands");
    };
    assert_eq!(breaks, "wg set 'vpn' listen-port 51822");
    assert_eq!(mends, "wg set 'vpn' listen-port 51820");
}

#[test]
fn a_tunnel_of_a_single_file_is_claimed_of_that_file_s_own_fields() {
    // The near miss of a project's tunnel, which is its network's in the
    // project file: here every claim is said of `wireguard` and the
    // network's `name`, at the file's own lines.
    let claims = derive(&config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "}));
    for (id, field, line) in [
        ("wireguard:listens/vpn", "wireguard.port", None),
        ("wireguard:keyed/vpn", "wireguard.network", Some(15)),
        (
            "wireguard:peer/vpn/sensor-hall",
            "wireguard.peers.key",
            Some(19),
        ),
        (
            "wireguard:routed/vpn/sensor-hall",
            "wireguard.peers.address",
            Some(18),
        ),
        ("wireguard:loose/vpn", "wireguard", None),
        ("networks:configured/vpn", "networks.name", Some(7)),
    ] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        assert_eq!(
            (
                claim.origin.file(),
                claim.origin.field.as_str(),
                claim.origin.line
            ),
            (String::new(), field, line),
            "{id}"
        );
    }
}

#[test]
fn the_address_nobody_holds_is_nobody_s_the_configuration_knows() {
    // Not the machine's, not a peer's, not a firewall client's, and not one
    // the pool hands out: the lowest left.
    let config = config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: office
            role: provider
            vlan: 10
            address: 192.168.10.2/24
            dhcp:
              range: 192.168.10.5-192.168.10.200
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        firewall:
          groups:
            - name: admins
              network: office
              clients:
                - address: 192.168.10.1
        wireguard:
          - network: office
            peers:
              - name: branch-office
                address: 192.168.10.3
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    let claims = derive(&config);
    let Check::AnswersFor {
        address, answered, ..
    } = check_of(&claims, "wireguard:answers_for_peers_alone/office")
    else {
        panic!("a neighbour asked for");
    };
    assert_eq!((address.as_str(), answered), ("192.168.10.4", false));
}

#[test]
fn a_network_with_a_wire_is_joined_by_a_tunnel_beside_it() {
    let config = config(indoc! {"
        name: gw
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: headquarters
            role: provider
            vlan: 10
            address: 192.168.10.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: headquarters
            peers:
              - name: branch-office
                address: 192.168.10.201
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    let claims = derive(&config);
    // Every question is the tunnel's, beside the wire, of the name the
    // kernel takes.
    assert_eq!(
        check_of(&claims, "wireguard:listens/headquarters"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "headquarters-wg", "listen-port"]),
            needle: "51820\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:routed/headquarters/branch-office"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "-4", "-o", "route", "get", "192.168.10.201"]),
            needle: " dev headquarters-wg ".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:loose/headquarters"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/headquarters-wg/rp_filter".to_owned(),
            content: "2".to_owned(),
        }
    );
    // The wire answers for the peers.
    assert_eq!(
        check_of(&claims, "wireguard:proxied/headquarters"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/headquarters/proxy_arp".to_owned(),
            content: "1".to_owned(),
        }
    );
    // Up, with the machine's address on the network and not the network's
    // prefix, which is the wire's.
    let Check::CommandSucceeds { argv: script } = check_of(&claims, "wireguard:up/headquarters")
    else {
        panic!("a script")
    };
    assert!(
        script[2].contains("show dev 'headquarters-wg' | grep -qF ' inet 192.168.10.1/32 '"),
        "{script:?}"
    );
    // Asked on the wire, as a host there asks: the machine answers for the
    // peer, and for an address nobody holds it does not.
    assert_eq!(
        check_of(&claims, "wireguard:answered_for/headquarters/branch-office"),
        Check::AnswersFor {
            network: "headquarters".to_owned(),
            address: "192.168.10.201".to_owned(),
            answered: true,
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:answers_for_peers_alone/headquarters"),
        Check::AnswersFor {
            network: "headquarters".to_owned(),
            address: "192.168.10.2".to_owned(),
            answered: false,
        }
    );
    // The wire is claimed as a network is, and nothing claims it a tunnel.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "networks:up/headquarters")
    );
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.contains("headquarters-wg"))
    );
}

#[test]
fn each_network_this_machine_runs_claims_whether_its_clients_reach_each_other() {
    // Q-199: together by default, the ruleset's accept from the network back
    // into it there; isolated, claimed absent -- the negative counterpart of
    // the same claim, from the same line.
    let source = "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                  address: 192.168.10.1/24\n  - name: uplink\n    role: consumer\n    \
                  address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let together = derive(&config(source));
    let rule = "iifname \"lan\" oifname \"lan\" accept".to_owned();
    assert_eq!(
        check_of(&together, "networks:clients/lan"),
        Check::CommandOutputContains {
            argv: argv(&["nft", "list", "ruleset"]),
            needle: rule.clone(),
        }
    );
    // A network somebody else runs claims nothing of its clients.
    assert!(
        !together
            .iter()
            .any(|expectation| expectation.id == "networks:clients/uplink")
    );

    let isolated = derive(&config(&source.replace(
        "address: 192.168.10.1/24\n",
        "address: 192.168.10.1/24\n    clients: isolated\n",
    )));
    assert_eq!(
        check_of(&isolated, "networks:clients/lan"),
        Check::CommandOutputExcludes {
            argv: argv(&["nft", "list", "ruleset"]),
            needle: rule,
        }
    );
}

#[test]
fn a_network_s_address_is_broken_by_another_one_whatever_it_is() {
    // The address a breaker lays over a profile's (Q-230) is never the one
    // the profile has: the one it takes otherwise is taken already here.
    let breaks = |address: &str| {
        let expectations = derive(&config(&format!(
            "name: gw\nnetworks:\n  - name: lab\n    role: consumer\n    address: {address}\n"
        )));
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == "networks:address/lab")
            .expect("the address claim");
        match &claim.breaker {
            atomos_config::expectations::Breaker::Commands { breaks, .. } => breaks.clone(),
            other => panic!("a breaker of its module's: {other:?}"),
        }
    };
    assert!(
        breaks("10.1.2.3/24").contains("ipv4.addresses 198.51.100.254/32"),
        "{}",
        breaks("10.1.2.3/24")
    );
    assert!(
        breaks("198.51.100.254/32").contains("ipv4.addresses 198.51.100.253/32"),
        "{}",
        breaks("198.51.100.254/32")
    );
}

/// The claim the operator's test `name` derives, from `block` under `tests:`.
fn test_claim(block: &str, name: &str) -> atomos_config::expectations::Expectation {
    derive(&config(&format!("name: gw\ntests:\n{block}")))
        .into_iter()
        .find(|claim| claim.id == format!("tests:{name}"))
        .unwrap_or_else(|| panic!("tests:{name} is claimed"))
}

/// Whether a command claim's words hold, run here.
fn holds_here(check: &Check) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("{check:?}")
    };
    std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .status()
        .expect("it runs")
        .success()
}

#[test]
fn an_operators_test_is_a_claim_of_its_kind_and_not_turns_it_round() {
    // Q-186: each kind a check the daemon asks already, by its own id.
    let backup = test_claim(
        "  - name: backup\n    file: /srv/backup/last\n    contains: ok\n",
        "backup",
    );
    assert_eq!(
        backup.check,
        Check::FileContains {
            path: "/srv/backup/last".to_owned(),
            needle: "ok".to_owned()
        }
    );
    assert_eq!(backup.origin.field, "tests.file");
    assert_eq!(backup.breaker, Breaker::OfItsKind);
    let not_there = test_claim(
        "  - name: gone\n    file: /usr/sbin/telnetd\n    not: true\n",
        "gone",
    );
    assert_eq!(
        not_there.check,
        Check::CommandSucceeds {
            argv: ["test", "!", "-e", "/usr/sbin/telnetd"]
                .map(str::to_owned)
                .to_vec()
        }
    );
    // Turned round, it is broken by making it true for a moment.
    assert_eq!(
        not_there.breaker,
        Breaker::Commands {
            breaks: "touch '/usr/sbin/telnetd'".to_owned(),
            mends: "rm '/usr/sbin/telnetd'".to_owned()
        }
    );
    let quiet = test_claim(
        "  - name: quiet\n    file: /etc/motd\n    contains: Debian\n    not: true\n",
        "quiet",
    );
    let Breaker::Commands { breaks, .. } = &quiet.breaker else {
        panic!("{quiet:?}");
    };
    assert!(
        breaks.ends_with("printf '%s\\n' 'Debian' >> '/etc/motd'"),
        "{breaks}"
    );
    let running = test_claim(
        "  - name: running\n    unit: telnet.socket\n    not: true\n",
        "running",
    );
    assert!(
        matches!(&running.breaker, Breaker::Commands { breaks, .. } if breaks.starts_with("systemctl start")),
        "{running:?}"
    );
    let wiki = test_claim("  - name: wiki\n    unit: wiki.service\n", "wiki");
    assert_eq!(wiki.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &wiki.breaker else {
        panic!("{wiki:?}");
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "systemctl stop 'wiki.service'",
            "systemctl start 'wiki.service'"
        )
    );
    let stopped = test_claim(
        "  - name: wiki\n    unit: wiki.service\n    not: true\n",
        "wiki",
    );
    assert!(
        matches!(stopped.check, Check::CommandOutputExcludes { .. }),
        "{stopped:?}"
    );
    let forwarding = test_claim(
        "  - name: forwarding\n    sysctl: net.ipv4.ip_forward\n    value: \"1\"\n",
        "forwarding",
    );
    assert_eq!(
        forwarding.check,
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/ip_forward".to_owned(),
            content: "1".to_owned()
        }
    );
}

/// The claim the operator's test `name` derives on a machine with an uplink
/// and two networks of its own, from `block` under `tests:`.
fn outside_claim(block: &str, name: &str) -> atomos_config::expectations::Expectation {
    test_claim(
        &format!(
            "{block}networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
             internet: exposed\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
             192.168.10.1/24\n  - name: dmz\n    role: provider\n    vlan: 20\n    address: \
             172.16.20.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        ),
        name,
    )
}

#[test]
fn an_operators_test_from_outside_is_the_prober_s_claim_of_its_kind() {
    // Q-186: a port, a route and an echo, asked from the network `from`
    // names -- each a claim the prober asks already, broken as its kind is.
    let ssh = outside_claim("  - name: ssh\n    port: tcp/22\n    from: lan\n", "ssh");
    assert_eq!(
        ssh.check,
        Check::PortReachableFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::Port::tcp(22)
        }
    );
    assert_eq!(
        (ssh.origin.field.as_str(), ssh.level, &ssh.breaker),
        ("tests.port", Level::Three, &Breaker::OfItsKind)
    );
    let elsewhere = outside_claim(
        "  - name: ssh\n    port: tcp/22\n    network: lan\n    from: dmz\n    not: true\n",
        "ssh",
    );
    assert_eq!(
        elsewhere.check,
        Check::PortNotReachableFrom {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::Port::tcp(22)
        }
    );
    let route = |block: &str| outside_claim(block, "r").check;
    assert_eq!(
        route("  - name: r\n    route: uplink\n    from: lan\n"),
        Check::RoutesFrom {
            from: "lan".to_owned(),
            to: "uplink".to_owned(),
            member: None
        }
    );
    assert_eq!(
        route("  - name: r\n    route: dmz\n    port: tcp/443\n    from: lan\n"),
        Check::ForwardsPort {
            from: "lan".to_owned(),
            to: "dmz".to_owned(),
            port: atomos_config::schema::Port::tcp(443),
            member: None
        }
    );
    assert_eq!(
        route("  - name: r\n    route: lan\n    port: udp/53\n    from: dmz\n    not: true\n"),
        Check::DoesNotRouteFrom {
            from: "dmz".to_owned(),
            to: "lan".to_owned(),
            port: Some(atomos_config::schema::Port::udp(53))
        }
    );
    assert_eq!(
        route("  - name: r\n    route: lan\n    from: dmz\n    not: true\n"),
        Check::DoesNotRouteFrom {
            from: "dmz".to_owned(),
            to: "lan".to_owned(),
            port: None
        }
    );
    for (not, answered) in [("", true), ("    not: true\n", false)] {
        let echo = outside_claim(
            &format!("  - name: e\n    ping: uplink\n    from: lan\n{not}"),
            "e",
        );
        assert_eq!(
            echo.check,
            Check::Echoed {
                from: "lan".to_owned(),
                to: "uplink".to_owned(),
                answered
            }
        );
        assert_eq!(echo.origin.field, "tests.ping");
    }
}

#[test]
fn an_operators_name_is_asked_of_the_resolver_and_broken_by_telling_it_otherwise() {
    let found = outside_claim(
        "  - name: n\n    resolves: wiki.example.org\n    dnssec: true\n    network: lan\n    \
         from: dmz\n",
        "n",
    );
    assert_eq!(
        found.check,
        Check::Resolves(atomos_config::expectations::NameFrom {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            name: "wiki.example.org".to_owned(),
            address: None,
            dnssec: true,
            answered: true
        })
    );
    assert_eq!(found.origin.field, "tests.resolves");
    // Broken by the resolver told the name is nowhere -- or, turned round,
    // that it is at the address the test says it is not at.
    let Breaker::Commands { breaks, mends } = &found.breaker else {
        panic!("{found:?}");
    };
    assert!(
        breaks.starts_with("printf '%s\\n' 'address=/wiki.example.org/' > ")
            && mends.starts_with("rm "),
        "{breaks}"
    );
    let refused = outside_claim(
        "  - name: n\n    resolves: intranet.example.org\n    address: 192.168.50.5\n    \
         from: lan\n    not: true\n",
        "n",
    );
    assert!(
        matches!(&refused.check, Check::Resolves(asked)
            if asked.address.as_deref() == Some("192.168.50.5") && !asked.answered),
        "{refused:?}"
    );
    let Breaker::Commands { breaks, .. } = &refused.breaker else {
        panic!("{refused:?}");
    };
    assert!(
        breaks.contains("'address=/intranet.example.org/192.168.50.5'"),
        "{breaks}"
    );
}

#[test]
fn an_operators_page_is_asked_as_a_browser_asks_it() {
    let page = outside_claim(
        "  - name: p\n    http: https://wiki.example.org/health\n    contains: ok\n    \
         timeout: 30s\n    network: lan\n    from: dmz\n",
        "p",
    );
    assert_eq!(
        page.check,
        Check::Page(atomos_config::expectations::PageFrom {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            url: "https://wiki.example.org/health".to_owned(),
            status: 200,
            contains: Some("ok".to_owned()),
            seconds: 30,
            answered: true
        })
    );
    assert_eq!(
        (page.origin.field.as_str(), &page.breaker),
        ("tests.http", &Breaker::OfItsKind)
    );
    // Turned round, nothing here can make the machine answer it so.
    let otherwise = outside_claim(
        "  - name: p\n    http: http://wiki.example.org/admin\n    status: 200\n    \
         from: lan\n    not: true\n",
        "p",
    );
    assert!(
        matches!(&otherwise.check, Check::Page(asked) if !asked.answered && asked.seconds == 10),
        "{otherwise:?}"
    );
    assert!(matches!(otherwise.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn an_operators_certificate_clock_and_address_are_the_prober_s_claims() {
    let claim = |block: &str| outside_claim(block, "t");
    let site =
        claim("  - name: t\n    tls: wiki.example.org:8443\n    network: lan\n    from: dmz\n");
    assert_eq!(
        site.check,
        Check::Certified(atomos_config::expectations::CertFrom {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            name: "wiki.example.org".to_owned(),
            port: 8443,
            answered: true
        })
    );
    assert_eq!(
        (site.origin.field.as_str(), &site.breaker),
        ("tests.tls", &Breaker::OfItsKind)
    );
    assert!(matches!(
        claim("  - name: t\n    tls: wiki.example.org\n    from: lan\n").check,
        Check::Certified(atomos_config::expectations::CertFrom { port: 443, .. })
    ));
    let clock = claim("  - name: t\n    ntp: lan\n    from: dmz\n    not: true\n");
    assert_eq!(
        clock.check,
        Check::Clocked {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            answered: false
        }
    );
    // Turned round, nothing here makes a clock answer that is not to.
    assert!(matches!(clock.breaker, Breaker::Unbreakable(..)));
    let leased = claim("  - name: t\n    dhcp: 192.168.10.100-192.168.10.200\n    from: lan\n");
    assert_eq!(
        leased.check,
        Check::Leased {
            network: "lan".to_owned(),
            within: "192.168.10.100-192.168.10.200".to_owned(),
            answered: true
        }
    );
    assert_eq!(
        (leased.origin.field.as_str(), leased.level),
        ("tests.dhcp", Level::Three)
    );
}

#[test]
fn an_operators_security_tests_are_asked_as_a_stranger_asks() {
    use atomos_config::schema::Port;
    let claim = |block: &str| outside_claim(block, "t");
    let exposed = claim("  - name: t\n    exposed: [tcp/443, udp/51820]\n    from: uplink\n");
    assert_eq!(
        exposed.check,
        Check::Exposed {
            network: "uplink".to_owned(),
            on: "uplink".to_owned(),
            ports: vec![Port::tcp(443), Port::udp(51820)],
            answered: true
        }
    );
    assert_eq!(
        (exposed.origin.field.as_str(), &exposed.breaker),
        ("tests.exposed", &Breaker::OfItsKind)
    );
    assert!(matches!(
        claim("  - name: t\n    exposed: []\n    from: uplink\n").check,
        Check::Exposed { ref ports, answered: true, .. } if ports.is_empty()
    ));
    let clear = claim("  - name: t\n    encrypted: tcp/8080\n    from: lan\n    not: true\n");
    assert_eq!(
        clear.check,
        Check::Encrypted {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: Port::tcp(8080),
            answered: false
        }
    );
    assert!(matches!(clear.breaker, Breaker::Unbreakable(..)));
    // An SSH server's audit broken as its own claim's is: a weak MAC
    // offered first; a TLS server this file does not describe, not at all.
    let ssh = claim("  - name: t\n    audit: ssh\n    network: lan\n    from: dmz\n");
    assert_eq!(
        ssh.check,
        Check::Audited {
            network: "dmz".to_owned(),
            on: "lan".to_owned(),
            target: "ssh".to_owned(),
            answered: true
        }
    );
    assert!(
        matches!(&ssh.breaker, Breaker::Commands { breaks, .. } if breaks.contains("hmac-sha1")),
        "{ssh:?}"
    );
    let elsewhere = claim("  - name: t\n    audit: shop.example.net\n    from: lan\n");
    assert!(matches!(elsewhere.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn an_operators_command_runs_as_written_and_runs_out_of_time_failing_either_way() {
    // No shell reads its words; turned round, it holds where the command
    // fails -- and not where it ran out of time, which is no answer.
    let ran = |block: &str| holds_here(&test_claim(block, "check").check);
    assert!(ran("  - name: check\n    command: [/bin/true]\n"));
    assert!(!ran("  - name: check\n    command: [/bin/false]\n"));
    assert!(ran(
        "  - name: check\n    command: [/bin/false]\n    not: true\n"
    ));
    assert!(!ran(
        "  - name: check\n    command: [/bin/true]\n    not: true\n"
    ));
    assert!(!ran(
        "  - name: check\n    command: [/bin/sleep, \"5\"]\n    timeout: 1s\n"
    ));
    assert!(
        !ran("  - name: check\n    command: [/bin/sleep, \"5\"]\n    timeout: 1s\n    not: true\n"),
        "out of time is no failure to turn round"
    );
    // A word a shell would read is handed over as it is.
    assert!(ran(
        "  - name: check\n    command: [/usr/bin/test, \"$HOME; false\", =, \"$HOME; false\"]\n"
    ));
    let check = test_claim("  - name: check\n    command: [/bin/true]\n", "check");
    assert_eq!(check.origin.field, "tests.command");
    assert!(matches!(check.breaker, Breaker::Unbreakable(..)));
}

#[test]
fn the_ready_kinds_of_q_254_and_q_256_hold_here_as_they_hold_on_the_machine() {
    // Q-254: a group, a package of Debian's -- of a version beginning so --
    // a link and where it points, a port something listens on; Q-256: memory
    // available and space free, at least. Each turned round by `not`.
    let ran = |block: &str| holds_here(&test_claim(block, "t").check);
    let both = |block: &str, holds: bool| {
        assert_eq!(ran(block), holds, "{block}");
        assert_eq!(
            ran(&format!("{block}    not: true\n")),
            !holds,
            "turned round: {block}"
        );
    };
    both("  - name: t\n    group: root\n", true);
    both("  - name: t\n    group: no-such-group\n", false);
    both("  - name: t\n    package: coreutils\n", true);
    both(
        "  - name: t\n    package: coreutils\n    version: \"9\"\n",
        true,
    );
    both(
        "  - name: t\n    package: coreutils\n    version: \"1.\"\n",
        false,
    );
    both("  - name: t\n    package: no-such-package\n", false);
    both("  - name: t\n    link: /bin\n    target: usr/bin\n", true);
    both("  - name: t\n    link: /bin\n    target: /usr/bin\n", false);
    both(
        "  - name: t\n    link: /etc/hostname\n    target: anything\n",
        false,
    );
    both("  - name: t\n    memory: 1MiB\n", true);
    both("  - name: t\n    memory: 1048576GiB\n", false);
    both("  - name: t\n    disk: /\n    free: 1KiB\n", true);
    both("  - name: t\n    disk: /\n    free: 1048576GiB\n", false);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = listener.local_addr().expect("its address").port();
    both(&format!("  - name: t\n    listening: tcp/{port}\n"), true);
    drop(listener);
    both(&format!("  - name: t\n    listening: tcp/{port}\n"), false);
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("a port");
    let port = socket.local_addr().expect("its address").port();
    both(&format!("  - name: t\n    listening: udp/{port}\n"), true);
    // A link broken by moving it aside, and put back.
    let link = test_claim(
        "  - name: t\n    link: /etc/alternatives/x\n    target: y\n",
        "t",
    );
    let Breaker::Commands { breaks, mends } = &link.breaker else {
        panic!("{link:?}");
    };
    assert_eq!(
        breaks,
        "mv -T -- '/etc/alternatives/x' '/etc/alternatives/x.atomos-broken'"
    );
    assert_eq!(
        mends,
        "mv -T -- '/etc/alternatives/x.atomos-broken' '/etc/alternatives/x'"
    );
    assert_eq!(link.origin.field, "tests.link");
}

#[test]
fn a_connection_is_timed_from_a_network_and_held_to_its_bound() {
    // Q-256: the bound beside the kind, at most; turned round, more.
    let source = |extra: &str| {
        format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\ntests:\n  - name: t\n    latency: tcp/22\n    \
             within: 5ms\n    from: lan\n{extra}"
        )
    };
    let claim = derive(&config(&source("")))
        .into_iter()
        .find(|claim| claim.id == "tests:t")
        .expect("claimed");
    assert_eq!(
        claim.check,
        Check::Latency {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            port: atomos_config::schema::Port::tcp(22),
            within: 5,
            answered: true,
        }
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
    assert_eq!(claim.origin.field, "tests.latency");
    let turned = derive(&config(&source("    not: true\n")))
        .into_iter()
        .find(|claim| claim.id == "tests:t")
        .expect("claimed");
    assert!(matches!(
        turned.check,
        Check::Latency {
            answered: false,
            ..
        }
    ));
    assert!(matches!(turned.breaker, Breaker::Unbreakable(..)));
    for (block, field) in [
        (
            "  - name: t\n    latency: tcp/22\n    from: lan\n",
            "tests.within",
        ),
        (
            "  - name: t\n    latency: udp/53\n    within: 5ms\n    from: lan\n",
            "tests.latency",
        ),
        (
            "  - name: t\n    latency: tcp/22\n    within: 5ms\n",
            "tests.from",
        ),
        (
            "  - name: t\n    port: tcp/22\n    within: 5ms\n    from: lan\n",
            "tests.within",
        ),
    ] {
        let parsed = atomos_config::parse(
            "gw.yaml",
            &format!(
                "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                 address: 192.168.10.1/24\ntests:\n{block}"
            ),
        );
        let Err(atomos_config::Error::Invalid(refused)) = &parsed else {
            panic!("{block}: {parsed:?}");
        };
        assert_eq!(refused.field, field, "{block}");
    }
}

#[test]
fn a_ready_kind_is_held_to_what_it_takes() {
    for (block, field) in [
        ("  - name: t\n    link: /bin\n", "tests.target"),
        ("  - name: t\n    disk: /srv\n", "tests.free"),
        ("  - name: t\n    disk: srv\n    free: 1GiB\n", "tests.disk"),
        ("  - name: t\n    listening: 22\n", "tests.listening"),
        ("  - name: t\n    package: Not_A_Package\n", "tests.package"),
        (
            "  - name: t\n    group: sudo\n    version: \"1\"\n",
            "tests.version",
        ),
        (
            "  - name: t\n    user: root\n    target: x\n",
            "tests.target",
        ),
        (
            "  - name: t\n    unit: a.service\n    free: 1GiB\n",
            "tests.free",
        ),
    ] {
        let parsed = atomos_config::parse("gw.yaml", &format!("name: gw\ntests:\n{block}"));
        let Err(atomos_config::Error::Invalid(refused)) = &parsed else {
            panic!("{block}: {parsed:?}");
        };
        assert_eq!(refused.field, field, "{block}");
    }
    // A bound of nothing is no size, as it is read.
    for block in [
        "  - name: t\n    memory: 0MiB\n",
        "  - name: t\n    disk: /\n    free: 0GiB\n",
    ] {
        let parsed = atomos_config::parse("gw.yaml", &format!("name: gw\ntests:\n{block}"));
        assert!(
            matches!(&parsed, Err(atomos_config::Error::Parse { message, .. })
                if message.starts_with("expected a size")),
            "{block}: {parsed:?}"
        );
    }
}

#[test]
fn an_operators_process_is_found_by_the_name_the_kernel_keeps() {
    let mut sleeping = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("sleep runs");
    let ran = |block: &str| holds_here(&test_claim(block, "p").check);
    assert!(ran("  - name: p\n    process: sleep\n"));
    assert!(!ran("  - name: p\n    process: sleep\n    not: true\n"));
    assert!(!ran("  - name: p\n    process: no-such-thing\n"));
    assert!(ran(
        "  - name: p\n    process: no-such-thing\n    not: true\n"
    ));
    // A name that is only part of another's is none.
    assert!(!ran("  - name: p\n    process: slee\n"));
    let _ = sleeping.kill();
    let _ = sleeping.wait();
}

#[test]
fn postgres_is_asked_of_its_socket_and_each_database_of_its_owner() {
    // Q-141, Q-257: what the server says over its socket, as its superuser.
    let declared = "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
                    postgres:\n  databases:\n    - name: wiki\n";
    let claims = derive(&config(declared));
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    let owned = claim("postgres:database/wiki");
    assert_eq!(owned.origin.field, "postgres.databases.name");
    let Check::CommandOutputContains { argv, needle } = &owned.check else {
        panic!("{owned:?}");
    };
    assert_eq!(needle, "wiki_owner\n");
    assert_eq!(&argv[..4], ["runuser", "-u", "postgres", "--"]);
    assert!(
        matches!(&owned.breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("RENAME TO wiki_broken") && mends.contains("RENAME TO wiki'")),
        "{owned:?}"
    );
    assert!(matches!(
        claim("postgres:no_port/lan").check,
        Check::PortNotReachableFrom { .. }
    ));
    // Kept on no pool: nothing claims the data is mounted.
    assert!(claims.iter().all(|claim| claim.id != "postgres:kept"));
    for id in [
        "postgres:installed",
        "postgres:socket_only",
        "postgres:peer_only",
        "postgres:answers",
        "postgres:closed/wiki",
    ] {
        claim(id);
    }
}

#[test]
fn a_network_two_postgresql_clients_reach_the_server_from_is_named_and_audited_once() {
    // Q-264: the certificate is for the machine's name on each network a
    // client reaches it from, once however many clients are there.
    let declared = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
                    provider\n    vlan: 10\n    address: 192.168.10.1/24\n    subdomain: lan\n  \
                    - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  \
                    upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n\
                    postgres:\n  databases:\n    - name: wiki\n  clients:\n    - name: \
                    reporting\n      reachable_from: [lan]\n      databases:\n        - database: \
                    wiki\n    - name: audit\n      reachable_from: [lan]\n      databases:\n        \
                    - database: wiki\n";
    let config = config(declared);
    assert_eq!(
        atomos_config::schema::postgres::served_names(&config),
        Some(vec![
            "gw.office.example.com".to_owned(),
            "gw.lan.office.example.com".to_owned()
        ])
    );
    // Each client reaches it, and the server is audited there once.
    let claims = derive(&config);
    let count = |id: &str| claims.iter().filter(|claim| claim.id == id).count();
    assert_eq!(count("postgres:reached/reporting/lan"), 1);
    assert_eq!(count("postgres:reached/audit/lan"), 1);
    assert_eq!(count("postgres:audited/lan"), 1);
    assert_eq!(count("postgres:strangers_refused/lan"), 1);
}

#[test]
fn a_postgresql_client_over_a_network_is_claimed_from_it_and_nowhere_else() {
    // Q-264: TLS 1.3 alone, by certificate alone, in its files; from the
    // client's network, the server audited over its direct TLS for the
    // machine's name there, and a stranger refused; its port shut on every
    // other network; and the client's role given what it uses.
    let declared = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
                    provider\n    vlan: 10\n    address: 192.168.10.1/24\n    subdomain: lan\n  \
                    - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  \
                    upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n\
                    postgres:\n  databases:\n    - name: wiki\n    - name: shop\n  clients:\n    \
                    - name: reporting\n      reachable_from: [lan]\n      databases:\n        - \
                    database: wiki\n          access: read\n        - database: shop\n";
    let claims = derive(&config(declared));
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    for gone in [
        "postgres:socket_only",
        "postgres:peer_only",
        "postgres:no_port/lan",
    ] {
        assert!(claims.iter().all(|claim| claim.id != gone), "{gone}");
    }
    claim("postgres:no_port/wan");
    let Check::FileContains { needle, .. } = &claim("postgres:tls_only").check else {
        panic!("a file's");
    };
    assert!(
        needle.contains("ssl_min_protocol_version = 'TLSv1.3'"),
        "{needle}"
    );
    let Check::CommandSucceeds { argv } = &claim("postgres:certificate_only").check else {
        panic!("a command's");
    };
    assert!(argv[2].contains("cert$)"), "{argv:?}");
    assert_eq!(
        claim("postgres:audited/lan").check,
        Check::TlsAudited(TlsFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            speaks: Speaks::Postgres,
        })
    );
    let refused = claim("postgres:strangers_refused/lan");
    assert_eq!(
        refused.check,
        Check::PostgresRefused {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            role: "reporting".to_owned(),
            database: "wiki".to_owned(),
        }
    );
    assert_eq!(refused.origin.field, "postgres.clients.databases.database");
    let Breaker::Commands { breaks, mends } = &refused.breaker else {
        panic!("{refused:?}");
    };
    assert!(
        breaks.contains("s/\\tcert$/\\ttrust/") && breaks.contains("--signal=HUP"),
        "{breaks}"
    );
    assert!(mends.contains("--signal=HUP"), "{mends}");
    // The client itself, with the certificate the test issues it.
    let reached = claim("postgres:reached/reporting/lan");
    assert_eq!(
        reached.check,
        Check::PostgresConnects {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            name: "gw.lan.office.example.com".to_owned(),
            port: 5432,
            role: "reporting".to_owned(),
            database: "wiki".to_owned(),
        }
    );
    assert!(
        matches!(&reached.breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("ALTER ROLE \"reporting\" NOLOGIN")
                && mends.contains("ALTER ROLE \"reporting\" LOGIN")),
        "{reached:?}"
    );
    // The role given what it uses, as every client's is.
    assert_eq!(
        claim("postgres:reads/reporting/wiki").origin.field,
        "postgres.clients.databases.access"
    );
    claim("postgres:writes/reporting/shop");
    assert!(
        claims
            .iter()
            .all(|claim| !claim.id.starts_with("postgres:connects/reporting")),
        "no account of the machine's connects as it"
    );
}

#[test]
fn postgresql_s_settings_are_asked_of_the_running_server() {
    // Q-258: each as the server holds it, by its line or as the default --
    // its share of the memory worked out as the server's start works it out.
    let declared = |settings: &str| {
        derive(&config(&format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\npostgres:\n  databases:\n    - name: wiki\n{settings}"
        )))
    };
    let shown = |claims: &[atomos_config::expectations::Expectation], id: &str| {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{claim:?}");
        };
        (
            argv[2].clone(),
            claim.origin.field.clone(),
            claim.origin.line,
        )
    };
    let defaults = declared("");
    let (memory, field, line) = shown(&defaults, "postgres:memory");
    assert!(memory.contains("name = $$shared_buffers$$"), "{memory}");
    assert!(
        memory.contains(
            "wanted=$(( $(getconf _PHYS_PAGES) * ($(getconf PAGESIZE) / 1024) * 12 / 100 / 8 ));"
        ),
        "{memory}"
    );
    assert_eq!((field.as_str(), line), ("postgres.memory", None));
    for (id, value) in [
        ("postgres:connections", "100"),
        ("postgres:timeout", "0"),
        ("postgres:slow", "-1"),
    ] {
        let (asked, _, line) = shown(&defaults, id);
        assert!(asked.contains(&format!("wanted={value};")), "{id}: {asked}");
        assert_eq!(line, None, "{id}");
    }
    let given = declared(
        "  memory: 512MiB\n  connections: {concurrent: 40}\n  timeout: 30s\n  slow: 500ms\n",
    );
    for (id, value, at) in [
        ("postgres:memory", "65536", 10),
        ("postgres:connections", "40", 11),
        ("postgres:timeout", "30000", 12),
        ("postgres:slow", "500", 13),
    ] {
        let (asked, _, line) = shown(&given, id);
        assert!(asked.contains(&format!("wanted={value};")), "{id}: {asked}");
        assert_eq!(line, Some(at), "{id}");
    }
    // Broken by another set where the server keeps its own: started anew for
    // what it reads only when it starts.
    let claim = |id: &str| {
        defaults
            .iter()
            .find(|claim| claim.id == id)
            .expect("claimed")
            .breaker
            .clone()
    };
    let Breaker::Commands { breaks, mends } = claim("postgres:connections") else {
        panic!("its own breaker");
    };
    assert!(
        breaks.contains("alter system set max_connections = 7"),
        "{breaks}"
    );
    assert!(
        mends.contains("alter system reset max_connections"),
        "{mends}"
    );
    assert!(
        breaks.ends_with("systemctl restart atomos-postgresql.service"),
        "{breaks}"
    );
    let Breaker::Commands { breaks, .. } = claim("postgres:timeout") else {
        panic!("its own breaker");
    };
    assert!(breaks.contains("pg_reload_conf()"), "{breaks}");
}

#[test]
fn an_operators_query_is_asked_as_the_server_s_superuser_in_its_database() {
    let claim = |block: &str| {
        test_claim(
            &format!(
                "{block}postgres:\n  databases:\n    - name: notes\nacknowledge:\n  - warning: \
                 databases-in-memory\n    because: a test bench\n"
            ),
            "q",
        )
    };
    let truth = claim("  - name: q\n    postgres: select true\n    database: notes\n");
    let Check::CommandSucceeds { argv } = &truth.check else {
        panic!("{truth:?}");
    };
    assert_eq!(argv[2], "test \"$(\"$@\")\" = t");
    assert!(
        argv.contains(&"--dbname=notes".to_owned()) && argv.ends_with(&["select true".to_owned()])
    );
    assert_eq!(&argv[4..6], ["timeout", "10"]);
    assert!(matches!(truth.breaker, Breaker::Unbreakable(..)));
    let held = claim(
        "  - name: q\n    postgres: select current_database()\n    database: notes\n    \
         contains: notes\n    not: true\n",
    );
    assert!(
        matches!(&held.check, Check::CommandOutputExcludes { needle, .. } if needle == "notes"),
        "{held:?}"
    );
}

#[test]
fn how_the_machine_itself_resolves_follows_from_its_roles() {
    // Q-053: a machine that runs a network asks its own resolver; one that
    // only joins asks whoever the network it joined told it of -- decided by
    // the first network it runs, whichever is written first.
    let ids = |source: &str| -> BTreeSet<String> {
        derive(&config(source))
            .into_iter()
            .map(|claim| claim.id)
            .filter(|id| id.starts_with("dns:"))
            .collect()
    };
    let asks_itself = ["dns:the_machine_asks_itself", "dns:answers_on_the_loopback"];
    let told = [
        "dns:the_machine_is_told_where_to_ask",
        "dns:everybody_may_read_where_to_ask",
    ];
    let both = "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n  \
                - name: lan\n    role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
                dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let serving = ids(both);
    for id in asks_itself {
        assert!(serving.contains(id), "{id}: {serving:?}");
    }
    for id in told {
        assert!(!serving.contains(id), "{id}: {serving:?}");
    }

    let joining =
        ids("name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n");
    for id in told {
        assert!(joining.contains(id), "{id}: {joining:?}");
    }
    for id in asks_itself {
        assert!(!joining.contains(id), "{id}: {joining:?}");
    }

    // On no network, nothing to say of either.
    let alone = ids("name: gw\n");
    for id in asks_itself.iter().chain(&told) {
        assert!(!alone.contains(*id), "{id}: {alone:?}");
    }
}

#[test]
fn a_network_handed_no_addresses_is_broken_by_ten_at_the_top_of_it() {
    // The claim that nothing answers DHCP on a network without a pool is
    // broken by a pool after all: at most ten host addresses, the highest
    // the network has, never its own address or its broadcast address.
    let pool = |address: &str| -> String {
        let source = format!(
            "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: {address}\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        );
        let claim = derive(&config(&source))
            .into_iter()
            .find(|expectation| expectation.id == "services:dhcp_closed/lan")
            .expect("no pool, claimed");
        let Breaker::Commands { breaks, .. } = claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        let range = breaks
            .split("dhcp-range=")
            .nth(1)
            .and_then(|rest| rest.split(",1h").next())
            .unwrap_or_else(|| panic!("{breaks}"));
        range.to_owned()
    };
    assert_eq!(pool("192.168.10.1/24"), "192.168.10.245,192.168.10.254");
    assert_eq!(pool("192.168.20.1/28"), "192.168.20.5,192.168.20.14");
    assert_eq!(pool("192.168.30.1/29"), "192.168.30.2,192.168.30.6");
}

#[test]
fn a_running_service_is_broken_by_stopping_it_but_never_the_keyring() {
    // Q-230: stopped and started again -- but never the keyring holding the
    // vault open, which would want a passphrase nothing on the machine has.
    let expectations = derive(&config(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: provider\n    \
         vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    \
         internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
         passphrase\n",
    ));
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
        breaker("dnsmasq.service"),
        Breaker::Commands {
            breaks: "systemctl stop 'dnsmasq.service'".to_owned(),
            mends: "systemctl start 'dnsmasq.service'".to_owned(),
        }
    );
}

/// FNV-1a, 64 bits, as its authors publish it.
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

#[test]
fn a_limit_whose_name_nftables_would_refuse_keeps_its_beginning_and_a_digest() {
    use std::fmt::Write as _;
    // Names past 255 characters make nftables refuse the whole ruleset: a
    // route narrowed to a dozen groups of long names is named by the first
    // 238 characters and FNV-1a of the whole, and a client's limit by its
    // group and its address.
    assert_eq!(fnv1a("a"), 0xaf63_dc4c_8601_ec8c, "the published vector");
    let groups: Vec<String> = (10..22)
        .map(|number| format!("a-group-whose-name-is-long-{number}"))
        .collect();
    let mut source = "name: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: \
                      80\n    address: 192.168.10.1/24\n  - name: external\n    role: \
                      consumer\n    address: dhcp\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\nfirewall:\n  groups:\n"
        .to_owned();
    for (index, group) in groups.iter().enumerate() {
        let _ = write!(
            source,
            "    - name: {group}\n      network: private\n      clients:\n        - address: \
             192.168.10.{}\n",
            index + 10
        );
        if index == 0 {
            source.push_str("          rate: 5/s\n");
        }
    }
    let _ = write!(
        source,
        "  routes:\n    - from: private\n      to: external\n      only: [{}]\n      rate: \
         10/s\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        groups.join(", ")
    );
    let expectations = derive(&config(&source));
    let needle = |prefix: &str| -> String {
        let claim = expectations
            .iter()
            .find(|expectation| {
                expectation.id.starts_with(prefix) && expectation.id.ends_with("/egress")
            })
            .unwrap_or_else(|| panic!("{prefix}"));
        match &claim.check {
            Check::CommandOutputContains { needle, .. } => needle.clone(),
            other => panic!("{other:?}"),
        }
    };
    let whole = format!("route.private.external.for.{}.egress", groups.join("."));
    assert!(whole.len() > 255, "{}", whole.len());
    assert_eq!(
        needle("firewall:rate_counts/private->external/"),
        format!(
            "limit name \"{}.{:016x}\" drop",
            &whole[..238],
            fnv1a(&whole)
        )
    );
    assert_eq!(
        needle("firewall:member_rate_counts/"),
        "limit name \"client.a-group-whose-name-is-long-10.192.168.10.10.egress\" drop"
    );
}

#[test]
fn a_sensor_past_a_critical_mark_breaks_the_claim_and_one_past_a_high_mark_does_not() {
    // The claim's own script, over a tree laid out as the kernel's `hwmon`:
    // a memory module's latched high-mark alarm is the journal's warning and
    // holds; a fan's alarm, or a temperature at its critical mark, does not.
    let Check::CommandSucceeds { argv } = check_of(
        &derive(&config("name: plain\n")),
        "health:sensors_within_limits",
    ) else {
        panic!("a script");
    };
    let held = |tree: &[(&str, &str)]| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-claim-hwmon-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the call's own");
        let root = temporary.path().join("hwmon");
        for (path, value) in tree {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(&file, format!("{value}\n")).expect("written");
        }
        let script = argv[2].replace("/sys/class/hwmon", &root.display().to_string());
        let status = std::process::Command::new(&argv[0])
            .args([&argv[1], &script])
            .status()
            .expect("sh runs");
        status.success()
    };
    assert!(held(&[]), "no sensors, nothing past");
    assert!(held(&[
        ("hwmon0/temp1_input", "34750"),
        ("hwmon0/temp1_crit", "85000"),
        ("hwmon0/temp1_max_alarm", "1"),
    ]));
    assert!(!held(&[("hwmon1/fan1_alarm", "1")]));
    assert!(!held(&[
        ("hwmon2/temp1_input", "95000"),
        ("hwmon2/temp1_crit", "90000"),
    ]));
}
