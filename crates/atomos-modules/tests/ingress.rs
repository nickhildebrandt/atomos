// SPDX-License-Identifier: Apache-2.0

//! The XDP program in front of the network stack (decision 0086): what the
//! build writes for it -- the object where the loader reads it, and the
//! unit that loads it with two capabilities and no socket, each card of a
//! bond judged by a unit of its own that udev's name for the card upholds
//! -- and, as oracles, the compiler atomos-ingress-definition's record
//! names compiling the program as the facility does, and `systemd-analyze`
//! scoring the units under their ceilings.

mod common;

use atomos_ingress_definition::layout::OBJECT;
use atomos_modules::ingress::VLAN_OFFLOADS;

use common::files::text;
use common::oracle::{laid_out, scratch};
use common::sandboxes::Nothing;
use common::{build_config, on};

/// A project of three networks: one served by DHCP, one of servers, and an
/// uplink.
const PROJECT: &str = "\
domain: home.arpa
networks:
  - name: lan
    vlan: 10
    range: 192.168.10.0/24
    dhcp: 192.168.10.100-192.168.10.200
  - name: servers
    vlan: 20
    range: 192.168.20.0/24
  - name: uplink
    internet: exposed
";

/// The router of [`PROJECT`], on all three.
const ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: servers
    role: provider
  - network: uplink
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// The unit that loads the program, where the unit module writes it.
const UNIT: &str = "/etc/systemd/system/atomos-ingress.service";

/// The unit of the network `network` that attaches it.
fn attaching(network: &str) -> String {
    format!("/etc/systemd/system/atomos-ingress@{network}.service")
}

/// The router of [`PROJECT`] with `servers` and `lan` on the bond `trunk`
/// of a card by its address and one by its slot.
fn bonded() -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER);
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec!["lan".to_owned(), "servers".to_owned(), "uplink".to_owned()],
        tagged: vec!["lan".to_owned()],
        bonds: vec![atomos_config::machine::Bonded {
            network: "servers".to_owned(),
            mode: "802.3ad".to_owned(),
            sockets: vec![
                "52:54:00:00:30:01".to_owned(),
                "pci-0000:00:10.0".to_owned(),
            ],
        }],
        sockets: vec![
            ("servers".to_owned(), "trunk".to_owned()),
            ("lan".to_owned(), "trunk".to_owned()),
            ("uplink".to_owned(), "52:54:00:00:30:09".to_owned()),
        ],
    });
    config
}

/// The unit that tells it the clients that hold a lease.
const CLIENTS: &str = "/etc/systemd/system/atomos-ingress-clients.service";

/// Every line of `unit` that begins with `directive=`, the directive's own
/// name taken away.
fn values(unit: &str, directive: &str) -> Vec<String> {
    let start = format!("{directive}=");
    unit.lines()
        .filter_map(|line| line.strip_prefix(&start))
        .map(str::to_owned)
        .collect()
}

/// Verifies: REQ-FIREWALL-138, REQ-FIREWALL-141, REQ-PERM-59, REQ-FIREWALL-134.
/// Technique: scenario. Oracle: specification.
#[test]
fn a_router_loads_and_attaches_with_two_capabilities_in_oneshots_and_no_socket() {
    let image = build_config(&on(PROJECT, ROUTER), &Nothing);
    // The stand-in facility's object, where the loader reads it.
    assert_eq!(image.read(OBJECT), Some(&b"\x7fELF ingress"[..]));
    let loader = text(&image, UNIT);
    assert_eq!(
        values(&loader, "ExecStart"),
        ["/usr/lib/atomos/atomos-ingress load"]
    );
    assert_eq!(
        values(&loader, "Wants"),
        ["atomos-ingress@lan.service atomos-ingress@servers.service \
          atomos-ingress@uplink.service atomos-ingress-clients.service"]
    );
    // Loading reaches no interface: a network namespace of its own.
    assert_eq!(values(&loader, "PrivateNetwork"), ["yes"]);
    let lan = text(&image, &attaching("lan"));
    assert_eq!(
        values(&lan, "ExecStart"),
        ["/usr/lib/atomos/atomos-ingress attach 1:lan/10=early,dhcp,storm@192.168.10.0"]
    );
    assert_eq!(
        values(&text(&image, &attaching("uplink")), "ExecStart"),
        ["/usr/lib/atomos/atomos-ingress attach 3:uplink=early"]
    );
    // The machine's interfaces, and no socket of any family: the links are
    // the bpf call's, and netlink's way, which outlives the process, is
    // closed.
    assert_eq!(values(&lan, "RestrictAddressFamilies"), ["none"]);
    assert!(values(&lan, "PrivateNetwork").is_empty(), "{lan}");
    for unit in [&loader, &lan] {
        // Oneshots, the account that owns the pins, with the two
        // capabilities and the one call.
        assert_eq!(values(unit, "Type"), ["oneshot"]);
        assert_eq!(values(unit, "RemainAfterExit"), ["yes"]);
        assert_eq!(values(unit, "User"), ["atomos-ingress"]);
        assert_eq!(
            values(unit, "CapabilityBoundingSet"),
            ["CAP_NET_ADMIN CAP_BPF"]
        );
        assert_eq!(
            values(unit, "AmbientCapabilities"),
            ["CAP_NET_ADMIN CAP_BPF"]
        );
        assert_eq!(
            values(unit, "SystemCallFilter"),
            ["@system-service memfd_secret", "bpf"]
        );
        assert_eq!(values(unit, "NoNewPrivileges"), ["yes"]);
        assert_eq!(values(unit, "ReadWritePaths"), ["/run/atomos-ingress/bpf"]);
    }
    // The clients that hold a lease told by a user of the moment with no
    // capability at all, reading Kea's leases as a member of its group.
    let clients = text(&image, CLIENTS);
    assert_eq!(
        values(&clients, "ExecStart"),
        ["/usr/lib/atomos/atomos-ingress clients 1:lan/10=early,dhcp,storm@192.168.10.0"]
    );
    assert_eq!(values(&clients, "DynamicUser"), ["yes"]);
    // After the program alone: the directory of the leases is watched from
    // above until a Kea makes it.
    assert_eq!(values(&clients, "After"), ["atomos-ingress.service"]);
    assert_eq!(
        values(&clients, "SupplementaryGroups"),
        ["atomos-ingress _kea"]
    );
    assert_eq!(values(&clients, "CapabilityBoundingSet"), [""]);
    assert_eq!(values(&clients, "PrivateNetwork"), ["yes"]);
    assert_eq!(
        values(&clients, "SystemCallFilter"),
        ["@system-service memfd_secret", "bpf"]
    );
    // Every card leaves a VLAN tag in the frame, where the program reads
    // it: a USB card, which udev's own link file names, and any other.
    let links: Vec<&str> = VLAN_OFFLOADS
        .iter()
        .map(|path| {
            path.trim_start_matches("/etc/systemd/network/")
                .trim_end_matches(".d/atomos-ingress.conf")
        })
        .collect();
    assert_eq!(links, ["73-usb-net-by-mac.link", "99-default.link"]);
    for path in VLAN_OFFLOADS {
        assert_eq!(
            text(&image, path),
            "# Written by atomos: the XDP ingress program reads a frame's VLAN tag in the\n\
             # frame (decision 0086), which a card that takes it off in hardware hides.\n\
             [Link]\nReceiveVLANCTAGHardwareAcceleration=false\n"
        );
    }
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-ingress.service"));
}

/// The rules the build writes for [`bonded`]'s cards, without their
/// comments.
fn naming_rules(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<String> {
    text(image, atomos_ingress_definition::units::RULES)
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn each_card_of_a_bond_is_judged_by_a_unit_its_name_upholds_and_the_rules_only_name_it() {
    // Decision 0086, amended 2026-12-25: a unit for each card of the bond,
    // named by the bond's first network -- the VLAN `lan` -- and the card's
    // number there, upheld by the device udev finds by the card's socket
    // and names by the card's name; the rules name and run nothing.
    let image = build_config(&bonded(), &Nothing);
    for name in ["lan-1", "lan-2"] {
        let card = text(
            &image,
            &format!("/etc/systemd/system/atomos-ingress-card@{name}.service"),
        );
        assert_eq!(
            values(&card, "BindsTo"),
            [atomos_ingress_definition::units::card_device(name).expect("a name")]
        );
        // The program given the card's name, which it looks the socket up
        // by among the attachments it is given.
        let started = values(&card, "ExecStart");
        assert!(
            !started.is_empty()
                && started
                    .iter()
                    .all(|line| line.contains(&format!(" attach-card {name} "))),
            "{card}"
        );
        // The network units' two capabilities and no socket of any family:
        // the card is found in sysfs and linked by the bpf call, and no unit
        // holds netlink beside `CAP_NET_ADMIN` (decision 0086).
        assert_eq!(values(&card, "RestrictAddressFamilies"), ["none"]);
        assert_eq!(
            values(&card, "CapabilityBoundingSet"),
            ["CAP_NET_ADMIN CAP_BPF"]
        );
        let upholding = text(
            &image,
            &atomos_ingress_definition::units::card_upholding(name).expect("a name"),
        );
        assert!(
            upholding.contains(&format!("\nUpholds=atomos-ingress-card@{name}.service\n")),
            "{upholding}"
        );
    }
    // The card by its address, while no bond holds it and once one does;
    // the card by its slot: each named by its name.
    let alias =
        |name: &str| format!("ENV{{SYSTEMD_ALIAS}}+=\"/sys/subsystem/net/atomos-cards/{name}\"");
    let event = r#"SUBSYSTEM=="net", ACTION!="remove", TEST=="device""#;
    assert_eq!(
        naming_rules(&image),
        [
            format!(
                r#"{event}, TEST!="bonding_slave", ATTR{{address}}=="52:54:00:00:30:01", {}"#,
                alias("lan-1")
            ),
            format!(
                r#"{event}, ATTR{{bonding_slave/perm_hwaddr}}=="52:54:00:00:30:01", {}"#,
                alias("lan-1")
            ),
            format!(r#"{event}, KERNELS=="0000:00:10.0", {}"#, alias("lan-2")),
        ]
    );
    // A machine with no bond has no card to name.
    assert!(
        build_config(&on(PROJECT, ROUTER), &Nothing)
            .read(atomos_ingress_definition::units::RULES)
            .is_none()
    );
}

/// Verifies: REQ-FIREWALL-219. Technique: syntax. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned udevadm, and the mechanism stage runs it"]
fn udev_reads_the_rules_that_name_a_bond_s_cards_whole() {
    let image = build_config(&bonded(), &Nothing);
    let directory = scratch("atomos-udev-");
    let name = std::path::Path::new(atomos_ingress_definition::units::RULES)
        .file_name()
        .expect("a file name");
    let file = directory.path().join(name);
    std::fs::write(&file, text(&image, atomos_ingress_definition::units::RULES))
        .expect("the rules for udev to read");
    let verified = atomos_testkit::run::pinned("udevadm")
        .args(["verify", "--resolve-names=never"])
        .arg(&file)
        .output()
        .expect("udevadm runs");
    assert!(
        verified.status.success(),
        "{}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_client_drops_early_alone_and_a_machine_on_no_network_gets_nothing() {
    let client = build_config(
        &on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\n",
        ),
        &Nothing,
    );
    assert_eq!(
        values(&text(&client, &attaching("uplink")), "ExecStart"),
        ["/usr/lib/atomos/atomos-ingress attach 1:uplink=early"]
    );
    // No DHCP limited: nobody told the clients that hold a lease.
    assert!(client.read(CLIENTS).is_none());
    let alone = build_config(&common::alone(""), &Nothing);
    assert!(alone.read(OBJECT).is_none());
    assert!(alone.read(UNIT).is_none());
}

/// The object the record's compiler makes of the sources laid in
/// `directory`, by the module's own command, its build and output
/// directories moved there.
fn compiled(directory: &std::path::Path) -> Vec<u8> {
    for (name, bytes) in atomos_ingress_definition::layout::SOURCES {
        std::fs::write(directory.join(name), bytes).expect("a source");
    }
    let recipe = atomos_modulekit::recipes::Recipe::XdpIngress(atomos_modules::ingress::recipe());
    let mut command = recipe.commands().expect("the compile").remove(0);
    assert_eq!(command[..2], ["env", "-C"]);
    command[2] = directory.display().to_string();
    let object = command.len() - 1;
    assert_eq!(command[object - 1], "-o");
    command[object] = directory.join("ingress.o").display().to_string();
    let out = atomos_testkit::run::cleared(&command[0])
        .args(&command[1..])
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("the compiler runs");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(directory.join("ingress.o")).expect("the object")
}

/// Verifies: REQ-FIREWALL-134. Technique: exhaustive. Oracle: reference (every link file
/// Debian's udev ships, read itself).
#[test]
#[ignore = "an oracle: needs the pinned udev, and the mechanism stage runs it"]
fn every_link_file_a_card_matches_has_the_vlan_offload_s_drop_in() {
    // udev applies the first link file that matches an interface and no
    // other, so the drop-in must stand beside every one a card can match:
    // each that asks no virtual kind (`Kind=`) of the interface -- of the
    // image's udev, Debian's pinned (decision 0077).
    let shipped = atomos_testkit::oracle::path("/usr/lib/systemd/network");
    let mut matching: Vec<String> = std::fs::read_dir(&shipped)
        .expect("udev's link files")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        // udev reads a file whose extension is `link`, as it is spelled.
        .filter(|name| std::path::Path::new(name).extension() == Some("link".as_ref()))
        .filter(|name| {
            let text = std::fs::read_to_string(shipped.join(name)).expect("a link file");
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("Kind="))
        })
        .collect();
    matching.sort();
    let dropped: Vec<String> = VLAN_OFFLOADS
        .iter()
        .map(|path| {
            path.trim_start_matches("/etc/systemd/network/")
                .trim_end_matches(".d/atomos-ingress.conf")
                .to_owned()
        })
        .collect();
    assert_eq!(matching, dropped);
}

/// Verifies: REQ-FIREWALL-136. Technique: metamorphic. Oracle: relation (two compiles in
/// two directories give the same bytes, naming neither directory).
/// Verifies: REQ-SEC-23. Technique: metamorphic. Oracle: reference (the
/// record's compiler, by the module's own command, twice).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress-definition's record names, and the mechanism stage runs it"]
fn clang_compiles_the_program_the_module_builds_to_the_same_bytes_twice() {
    // Two directories, so that the object depends on neither: the module
    // compiles in its sources' directory, and names the source alone.
    let (one, two) = (scratch("atomos-xdp-one-"), scratch("atomos-xdp-two-"));
    let first = compiled(one.path());
    assert_eq!(first, compiled(two.path()), "reproducible");
    // An ELF object, little-endian 64-bit, for BPF's machine, 247.
    assert_eq!(first[..6], [0x7f, b'E', b'L', b'F', 2, 1]);
    assert_eq!(u16::from_le_bytes([first[18], first[19]]), 247);
    for directory in [one.path(), two.path()] {
        let path = directory.display().to_string();
        assert!(
            !first
                .windows(path.len())
                .any(|window| window == path.as_bytes()),
            "the object names {path}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_packet_filter_s_units_under_their_ceilings() {
    // The ceilings the booted machine is held to
    // (`hardening:confined/<unit>`), asked of the units as the build writes
    // them.
    use atomos_config::expectations::{
        INGRESS_ATTACH_EXPOSURE, INGRESS_CLIENTS_EXPOSURE, INGRESS_EXPOSURE,
    };
    let image = build_config(&bonded(), &Nothing);
    let temporary = scratch("atomos-ingress-unit-");
    let root = temporary.path();
    laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    let program = root.join("usr/lib/atomos/atomos-ingress");
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    for (unit, ceiling) in [
        ("atomos-ingress.service", INGRESS_EXPOSURE),
        ("atomos-ingress@lan.service", INGRESS_ATTACH_EXPOSURE),
        ("atomos-ingress-card@lan-2.service", INGRESS_ATTACH_EXPOSURE),
        ("atomos-ingress-clients.service", INGRESS_CLIENTS_EXPOSURE),
    ] {
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={ceiling}"))
            .arg(unit)
            .env("LANG", "C")
            .output()
            .expect("unshare runs");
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
