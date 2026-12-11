// SPDX-License-Identifier: Apache-2.0

//! The clock: the servers a machine follows and the one it serves.

use std::os::unix::fs::PermissionsExt as _;

use atomos_config::expectations::{Breaker, Check, Level, derive};
use atomos_config::schema::time::HYPERVISOR_CLOCK;

use super::{COHERENT, argv, check_of, config};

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

/// chrony's list on a virtual machine whose hypervisor is KVM, as chronyd
/// 4.6.1 prints it: its hypervisor's clock followed, a reference clock that
/// proves nothing over NTS and is preferred, beside a server that proved who
/// it is.
const FOLLOWS_THE_HYPERVISOR: &str = "\
*,PHC0,N,-,P,-,-,-,-,P,-,-,-,0,1.0,-0.000000012,0.000000015,Normal
+,192.53.103.108,Y,-,-,-,-,-,-,-,-,-,-,18,1.0,-0.000125033,0.000132894,Normal
";

/// What `chronyc -c -n sources` prints of the hypervisor's clock: the
/// reference clock, selected, stratum nought, polled every four seconds,
/// every one of its last eight readings come.
const READ: &str = "#,*,PHC0,0,2,377,1,-0.000000012,-0.000000013,0.000000020\n\
                    ^,+,192.53.103.108,1,6,377,40,0.000125033,0.000124120,0.021434211\n";

/// Whether `argv` succeeds with a `chronyc` that prints `said` -- or, where
/// it is `None`, cannot talk to the daemon.
fn with_chronyc(argv: &[String], said: Option<&str>) -> bool {
    with_programs(argv, &[("chronyc", said)])
}

/// Whether `argv` succeeds with each of `programs` standing in for the one
/// of its name, printing what it is given -- or, where that is `None`,
/// failing as `chronyc` does when it cannot talk to the daemon.
fn with_programs(argv: &[String], programs: &[(&str, Option<&str>)]) -> bool {
    // A directory of each call's own: the tests that ask run side by side.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-chronyc-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let stand_in = temporary.path();
    for (name, said) in programs {
        let printed = stand_in.join(format!("{name}.said"));
        std::fs::write(&printed, said.unwrap_or_default()).expect("written");
        let program = stand_in.join(name);
        std::fs::write(
            &program,
            match said {
                Some(_) => format!("#!/bin/sh\ncat '{}'\n", printed.display()),
                None => "#!/bin/sh\necho 506 Cannot talk to daemon >&2\nexit 1\n".to_owned(),
            },
        )
        .expect("a stand-in");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("runnable");
    }
    let ran = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
        .status()
        .expect("sh runs");
    ran.success()
}

/// `argv`, asking for the line the unit hands chrony at `at` in place of
/// where the machine has it: a test cannot write under `/run`.
fn handed_at(argv: &[String], at: &std::path::Path) -> Vec<String> {
    argv.iter()
        .map(|word| word.replace(HYPERVISOR_CLOCK, &at.display().to_string()))
        .collect()
}

/// A file where the unit's link would be, in a directory of the test's own.
fn handed() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-hypervisor-clock-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let link = directory.path().join("refclock.conf");
    std::fs::write(&link, "refclock PHC /dev/ptp_kvm\n").expect("written");
    (directory, link)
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
        "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
         networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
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
        "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
         networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    )));
    let synchronised = named
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("servers it names are on a network it has");
    assert_eq!(synchronised.origin.line, Some(17));
    // A name, though, is asked of the world's resolvers, which only the
    // network marked public reaches: on a machine with none, the clock it
    // names is claimed of nobody.
    let by_name = derive(&config(&format!(
        "{}time:\n  servers: [clock.example.net]\n",
        "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\n\
         networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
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
fn a_virtual_machine_may_follow_its_hypervisor_s_clock_and_nothing_else_unproven() {
    // Round 16, M5.7: the hypervisor's clock is a reference clock, which
    // proves nothing over NTS and stays selectable under `authselectmode
    // require`; where the unit handed it to chrony, it alone is spared.
    let guest = derive(&config("name: guest\ntarget: vm\n"));
    let Check::CommandSucceeds { argv } = check_of(&guest, "time:authenticated") else {
        panic!("a script");
    };
    let (_directory, link) = handed();
    let asked = handed_at(&argv, &link);
    assert!(with_chronyc(&asked, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&asked, Some(SELECTED)));
    // A plain server chrony would select is not spared beside it: the line
    // the breaker makes.
    let unproven = format!(
        "{FOLLOWS_THE_HYPERVISOR}?,192.0.2.1,N,-,-,-,-,-,-,-,-,-,-,0,1.0,0.0,0.0,Not synchronised\n"
    );
    assert!(!with_chronyc(&asked, Some(&unproven)));
    // Where the unit handed chrony nothing, nothing is spared.
    let missing = handed_at(&argv, &link.with_file_name("none.conf"));
    assert!(!with_chronyc(&missing, Some(FOLLOWS_THE_HYPERVISOR)));
    // Nor on a machine that is not a virtual one, whatever it has under /run.
    let Check::CommandSucceeds { argv } =
        check_of(&derive(&config("name: minimal\n")), "time:authenticated")
    else {
        panic!("a script");
    };
    assert!(!with_chronyc(
        &handed_at(&argv, &link),
        Some(FOLLOWS_THE_HYPERVISOR)
    ));

    // The clock it follows may be the hypervisor's, where it was handed it.
    let joined = derive(&config(&format!("{COHERENT}target: vm\n")));
    let synchronised = joined
        .iter()
        .find(|claim| claim.id == "time:synchronised")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &synchronised.check else {
        panic!("a script");
    };
    let asked = handed_at(argv, &link);
    assert!(with_chronyc(&asked, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&asked, Some(SELECTED)));
    let missing = handed_at(argv, &link.with_file_name("none.conf"));
    assert!(!with_chronyc(&missing, Some(FOLLOWS_THE_HYPERVISOR)));
    assert!(with_chronyc(&missing, Some(SELECTED)));
    // Another reference clock that proves nothing is not it.
    let another = FOLLOWS_THE_HYPERVISOR.replace("*,PHC0,", "*,GPS0,");
    assert!(!with_chronyc(&asked, Some(&another)));
    // Broken with the servers, the hypervisor's clock taken out of the
    // selection beside them, where it was handed to chrony; mended in
    // reverse.
    let Breaker::Commands { breaks, mends } = &synchronised.breaker else {
        panic!("commands");
    };
    assert_eq!(
        breaks,
        &format!(
            "chronyc offline && {{ [ ! -e {HYPERVISOR_CLOCK} ] || chronyc selectopts PHC0 \
             +noselect; }} && chronyc reselect"
        )
    );
    assert_eq!(
        mends,
        &format!(
            "{{ [ ! -e {HYPERVISOR_CLOCK} ] || chronyc selectopts PHC0 -noselect; }} && \
             chronyc online"
        )
    );
}

#[test]
fn a_virtual_machine_reads_its_hypervisor_s_clock_where_that_is_kvm() {
    // Round 16, M5.7: claimed of a virtual machine alone, from its target.
    assert!(
        !derive(&config("name: minimal\n"))
            .iter()
            .any(|claim| claim.id == "time:hypervisor_clock")
    );
    let guest = derive(&config("name: guest\ntarget: vm\n"));
    let claim = guest
        .iter()
        .find(|claim| claim.id == "time:hypervisor_clock")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    assert_eq!(claim.origin.line, Some(2), "the target's line");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script");
    };
    let on_kvm = |sources: Option<&str>| {
        with_programs(
            argv,
            &[
                ("systemd-detect-virt", Some("kvm")),
                ("systemctl", Some("yes")),
                ("chronyc", sources),
            ],
        )
    };
    assert!(on_kvm(Some(READ)));
    // Not one of its last eight readings come.
    assert!(!on_kvm(Some(&READ.replace("PHC0,0,2,377,", "PHC0,0,2,0,"))));
    // No clock of the hypervisor's at all, or nothing chrony says.
    assert!(!on_kvm(Some(&READ.replace("PHC0", "GPS0"))));
    assert!(!on_kvm(None));
    // Elsewhere, the unit skipped by its condition -- and the same unit
    // started where it would not have been, the breaker's state, reads none.
    let elsewhere = |condition: &str| {
        with_programs(
            argv,
            &[
                ("systemd-detect-virt", Some("vmware")),
                ("systemctl", Some(condition)),
                ("chronyc", Some("")),
            ],
        )
    };
    assert!(elsewhere("no"));
    assert!(!elsewhere("yes"));
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("commands");
    };
    assert!(breaks.contains("ConditionVirtualization=\n"), "{breaks}");
    assert!(breaks.contains("ExecStart=/bin/false"), "{breaks}");
    assert!(
        breaks.ends_with(
            "{ systemctl restart atomos-ptp-kvm.service || true; } && systemctl reset-failed \
             chrony.service && systemctl restart chrony.service"
        ),
        "{breaks}"
    );
    assert!(
        mends.ends_with(
            "systemctl reset-failed atomos-ptp-kvm.service && systemctl restart \
             atomos-ptp-kvm.service && systemctl reset-failed chrony.service && systemctl \
             restart chrony.service"
        ),
        "{mends}"
    );
}
