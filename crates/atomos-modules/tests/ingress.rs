// SPDX-License-Identifier: Apache-2.0

//! The XDP program in front of the network stack (decision 0086): what the
//! build writes for it -- the object where the loader reads it, and the
//! unit that loads it with two capabilities and no socket -- and, as
//! oracles, Debian's clang compiling the program as the facility does, and
//! `systemd-analyze` scoring the unit under its ceiling.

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
        assert_eq!(values(unit, "SystemCallFilter"), ["@system-service", "bpf"]);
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
        ["@system-service", "bpf"]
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

/// [`PROJECT`]'s router bound to its machine: `lan` on the card in the
/// PCI slot `0000:00:03.0`.
fn router_on_its_card() -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER);
    config
        .bind(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: Vec::new(),
            bound: vec!["lan".to_owned()],
            tagged: vec!["lan".to_owned()],
            bonds: Vec::new(),
            sockets: vec![("lan".to_owned(), "pci-0000:00:03.0".to_owned())],
        })
        .expect("bound");
    config
}

/// Verifies: REQ-FIREWALL-214. Technique: decision table. Oracle: the
/// units as the build writes them, against systemd.exec(5)'s
/// `RestrictAddressFamilies=` and `CapabilityBoundingSet=`.
#[test]
fn a_network_the_machine_s_binding_gives_a_card_waits_for_it_with_no_capability() {
    let image = build_config(&router_on_its_card(), &Nothing);
    let lan = text(&image, &attaching("lan"));
    assert_eq!(
        values(&lan, "ExecStart"),
        [
            "/usr/lib/atomos/atomos-ingress attach 1:lan/10+pci-0000:00:03.0=early,dhcp,storm@192.168.10.0"
        ]
    );
    // The attaching unit: the two capabilities and no socket, after the
    // wait, which it wants.
    assert_eq!(values(&lan, "RestrictAddressFamilies"), ["none"]);
    assert_eq!(values(&lan, "Wants"), ["atomos-ingress-cards@lan.service"]);
    assert!(
        values(&lan, "After")
            .iter()
            .any(|after| after.ends_with(" atomos-ingress-cards@lan.service")),
        "{lan}"
    );
    // The wait: netlink alone, and no capability at all.
    let cards = text(
        &image,
        "/etc/systemd/system/atomos-ingress-cards@lan.service",
    );
    assert_eq!(
        values(&cards, "ExecStart"),
        [
            "/usr/lib/atomos/atomos-ingress join 1:lan/10+pci-0000:00:03.0=early,dhcp,storm@192.168.10.0"
        ]
    );
    assert_eq!(values(&cards, "RestrictAddressFamilies"), ["AF_NETLINK"]);
    assert_eq!(values(&cards, "CapabilityBoundingSet"), [""]);
    // Restarted with the network's unit -- a card plugged in again, a
    // claim's breaker -- so that the attach after it waits for the bond
    // again: a `Wants=` of a oneshot that stays active runs nothing.
    assert_eq!(values(&cards, "PartOf"), ["atomos-ingress@lan.service"]);
    assert!(
        values(&cards, "AmbientCapabilities")
            .iter()
            .all(String::is_empty),
        "{cards}"
    );
    // A network the binding gives no card: no wait.
    assert!(!image.exists("/etc/systemd/system/atomos-ingress-cards@servers.service"));
    assert_eq!(
        values(&text(&image, &attaching("servers")), "Wants"),
        Vec::<String>::new()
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

/// The object Debian's clang makes of the sources laid in `directory`, by
/// the module's own command, its build and output directories moved there.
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
#[test]
#[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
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
fn systemd_analyze_scores_the_packet_filter_s_units_under_their_ceilings() {
    // The ceilings the booted machine is held to
    // (`hardening:confined/<unit>`), asked of the units as the build writes
    // them.
    use atomos_config::expectations::{
        INGRESS_ATTACH_EXPOSURE, INGRESS_CARDS_EXPOSURE, INGRESS_CLIENTS_EXPOSURE, INGRESS_EXPOSURE,
    };
    // Bound, so that a network has its wait for its bond's cards.
    let image = build_config(&router_on_its_card(), &Nothing);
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
        ("atomos-ingress-cards@lan.service", INGRESS_CARDS_EXPOSURE),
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
