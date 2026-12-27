// SPDX-License-Identifier: Apache-2.0

//! `reflect` (roadmap M5.68): what the build writes for `atomos-reflect`,
//! run against an in-memory image with a stand-in for the sandbox -- its
//! table read back by the program's own reader, so that what the build
//! writes is what the program reads; its two units as systemd reads them;
//! nothing at all where nothing is reflected; and, as an oracle,
//! `systemd-analyze` scoring each unit under its ceiling.

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_config::openings::REFLECTOR_SEARCH_PORT;
use atomos_config::reflection::{MDNS_UNIT, PROGRAM, SSDP_UNIT, TABLE};
use atomos_reflect::table::{self, Port, Ports, Transport};

use common::files::{rules, text};
use common::oracle::{laid_out, scratch};
use common::reflected::{ROUTED_PROJECT, ROUTER, isolated_router};
use common::sandboxes::Nothing;
use common::units::directives;

/// The table the build wrote in `image`, as the program reads it.
fn read_back(image: &atomos_modulekit::rootfs::Rootfs) -> table::Table {
    table::read(text(image, TABLE).as_bytes())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A port of TCP's.
fn tcp(number: u16) -> Port {
    Port {
        transport: Transport::Tcp,
        number,
    }
}

#[test]
fn what_the_build_writes_is_the_table_the_reflector_reads() {
    // Technique: equivalence partitioning over what makes a pair -- a
    // route between two provided networks with no internet behind them,
    // narrowed to ports, beside a route to the internet, which makes none.
    // Oracle: the specification (roadmap M5.68): the pair's announcer is
    // the route's destination, its listener the route's source, its reach
    // the route's ports on any address of the announcer; the networks are
    // the two with the router's own address and prefix; the search port is
    // the firewall's.
    let image = common::build_on(ROUTED_PROJECT, ROUTER, &Nothing);
    let read = read_back(&image);
    assert_eq!(read.search_port, REFLECTOR_SEARCH_PORT);
    let networks: Vec<(&str, Ipv4Addr, u8)> = read
        .networks
        .iter()
        .map(|network| (network.name.as_str(), network.address, network.prefix))
        .collect();
    assert_eq!(
        networks,
        [
            ("lan", Ipv4Addr::new(192, 168, 10, 1), 24),
            ("printers", Ipv4Addr::new(192, 168, 20, 1), 24),
        ]
    );
    assert_eq!(read.pairs.len(), 1, "{:?}", read.pairs);
    let pair = &read.pairs[0];
    assert_eq!(
        (pair.announcer.as_str(), pair.listener.as_str()),
        ("printers", "lan")
    );
    assert_eq!(pair.reach.len(), 1);
    assert_eq!(pair.reach[0].host, None);
    assert_eq!(
        pair.reach[0].ports,
        Ports::Listed(BTreeSet::from([tcp(631), tcp(9100)]))
    );
    // Its file is everyone's to read, the program's own user of the moment
    // among them, and nobody's to write but root's.
    let entry = image.entries().get(&TABLE[1..]).expect("the table");
    assert_eq!(entry.mode, 0o644);
    assert_eq!((entry.owner.uid, entry.owner.gid), (0, 0));
}

#[test]
fn within_a_network_kept_apart_the_table_reaches_the_server_s_openings_alone() {
    // Technique: a second equivalence class of what makes a pair -- a
    // machine of the project's opening a port on a network whose clients
    // are kept apart. Oracle: the specification (Q-492, section 5.1 of the
    // network-isolation research): the pair is the network with itself, and
    // its one reach is the server's own address and the port its file
    // opens there, never the whole network.
    let built = common::built_assembled(isolated_router());
    let read = read_back(&built.image);
    assert_eq!(read.pairs.len(), 1, "{:?}", read.pairs);
    let pair = &read.pairs[0];
    assert_eq!(
        (pair.announcer.as_str(), pair.listener.as_str()),
        ("lan", "lan")
    );
    assert_eq!(pair.reach.len(), 1, "{:?}", pair.reach);
    assert_eq!(pair.reach[0].host, Some(Ipv4Addr::new(192, 168, 10, 5)));
    assert_eq!(
        pair.reach[0].ports,
        Ports::Listed(BTreeSet::from([tcp(7000)]))
    );
}

#[test]
fn each_protocol_runs_as_a_user_of_the_moment_with_no_capability_and_comes_back() {
    // Technique: a decision table of the unit's directives, one row each.
    // Oracle: the design (roadmap M5.68) and systemd.service(5): a notifying
    // service watched every minute, started again after every failure --
    // the program's exit 75 for a card changed among them -- two seconds
    // after the first, never given up; no capability and no device; local
    // sockets and IPv4's; 64 MiB and four tasks; its table required.
    let image = common::build_on(ROUTED_PROJECT, ROUTER, &Nothing);
    for (word, unit) in [("mdns", MDNS_UNIT), ("ssdp", SSDP_UNIT)] {
        let said = directives(&text(&image, &format!("/etc/systemd/system/{unit}")));
        let directive = |name: &str| said.get(name).map(String::as_str);
        assert_eq!(
            directive("ExecStart"),
            Some(format!("{PROGRAM} {word} {TABLE}").as_str()),
            "{unit}"
        );
        for (name, value) in [
            ("Type", "notify"),
            ("WatchdogSec", "1min"),
            ("Restart", "on-failure"),
            ("RestartSec", "2s"),
            ("StartLimitIntervalSec", "0"),
            ("DynamicUser", "yes"),
            ("CapabilityBoundingSet", ""),
            ("PrivateDevices", "yes"),
            ("RestrictAddressFamilies", "AF_UNIX AF_INET"),
            ("MemoryMax", "64M"),
            ("TasksMax", "4"),
            ("ReadOnlyPaths", TABLE),
            ("NoNewPrivileges", "yes"),
        ] {
            assert_eq!(directive(name), Some(value), "{unit}: {name}");
        }
        assert_eq!(directive("AmbientCapabilities"), None, "{unit}");
        assert!(
            image.exists(&format!(
                "/etc/systemd/system/multi-user.target.wants/{unit}"
            )),
            "{unit} is started at boot"
        );
    }
}

#[test]
fn nothing_is_written_where_nothing_is_reflected() {
    // Technique: boundary values of what makes a pair -- one provided
    // network and a route to the internet alone; and two provided
    // networks with no route between them. Oracle: the specification (R4):
    // no pair, so no table, no unit, and no port of the reflector's opened.
    let alone = (
        "domain: office.example.com\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
         consumer\nfirewall:\n  routes:\n    - from: lan\n      to: uplink\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    );
    let unrouted = (
        ROUTED_PROJECT,
        "networks:\n  - network: lan\n    role: provider\n  - network: printers\n    role: \
         provider\n  - network: uplink\n    role: consumer\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\n",
    );
    for (blocks, source) in [alone, unrouted] {
        let built = common::built_on(blocks, source);
        assert!(!built.writers().contains(&"reflect"), "{source}");
        assert!(!built.image.exists(TABLE), "{source}");
        for unit in [MDNS_UNIT, SSDP_UNIT] {
            assert!(
                !built.image.exists(&format!("/etc/systemd/system/{unit}")),
                "{source}"
            );
        }
        let ruleset = rules(&built.image);
        for port in ["5353", "1900", &REFLECTOR_SEARCH_PORT.to_string()] {
            assert!(
                !ruleset.contains(&format!("udp dport {port} ")),
                "{source}: {port}"
            );
        }
    }
}

#[test]
fn the_firewall_opens_what_the_reflector_hears_and_its_search_port_where_it_searches() {
    // Technique: decision table over the two networks' roles in the pair.
    // Oracle: the specification (roadmap M5.68, the firewall's declared
    // ports): multicast DNS and SSDP on each network of a pair, the search
    // port on the announcer alone -- the listener is never searched.
    let ruleset = rules(&common::build_on(ROUTED_PROJECT, ROUTER, &Nothing));
    let opened = |network: &str, port: u16| {
        ruleset.contains(&format!(
            "iifname \"{network}\" udp dport {port} update @reflect.udp{port}.{network}"
        ))
    };
    for network in ["lan", "printers"] {
        assert!(opened(network, 5353), "{network}: mDNS\n{ruleset}");
        assert!(opened(network, 1900), "{network}: SSDP\n{ruleset}");
    }
    assert!(opened("printers", REFLECTOR_SEARCH_PORT), "{ruleset}");
    assert!(!opened("lan", REFLECTOR_SEARCH_PORT), "{ruleset}");
    assert!(
        !ruleset.contains("iifname \"uplink\" udp dport 5353"),
        "{ruleset}"
    );
}

#[test]
fn a_step_that_carries_no_table_is_refused() {
    // Technique: error guessing -- a step the planner never makes. Oracle:
    // the module's contract: it writes what its step carries, and says what
    // is missing rather than writing an empty table.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    let sandbox = Nothing;
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let step = Step::new(
        atomos_modules::reflect::ID,
        "Reflect",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    let refused = atomos_modules::reflect::Reflect
        .run(&step, &mut build)
        .expect_err("no table");
    assert!(
        refused.to_string().contains("no table"),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!image.exists(TABLE));
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_reflector_s_units_under_their_ceilings() {
    // Technique: an independent oracle -- systemd's own scoring of the
    // units as the build writes them. Oracle: the ceilings the booted
    // machine is held to (`hardening:confined/<unit>`).
    use atomos_config::expectations::{REFLECT_MDNS_EXPOSURE, REFLECT_SSDP_EXPOSURE};
    let image = common::build_on(ROUTED_PROJECT, ROUTER, &Nothing);
    let temporary = scratch("atomos-reflect-unit-");
    let root = temporary.path();
    laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    for path in [PROGRAM, TABLE] {
        let laid = root.join(&path[1..]);
        std::fs::create_dir_all(laid.parent().expect("a directory")).expect("made");
        std::fs::write(&laid, b"").expect("laid");
    }
    for (unit, ceiling) in [
        (MDNS_UNIT, REFLECT_MDNS_EXPOSURE),
        (SSDP_UNIT, REFLECT_SSDP_EXPOSURE),
    ] {
        let out = atomos_testkit::run::Run::new("systemd-analyze")
            .args([
                "security".to_owned(),
                "--offline=true".to_owned(),
                format!("--root={}", root.display()),
                format!("--threshold={ceiling}"),
                unit.to_owned(),
            ])
            .env("LANG", "C")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level for {unit} in:\n{said}"));
        assert!(
            out.status.success(),
            "{unit} over {ceiling}: {score}\n{said}"
        );
        eprintln!("{unit}: {score}");
    }
}
