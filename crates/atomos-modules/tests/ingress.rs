// SPDX-License-Identifier: Apache-2.0

//! The XDP program in front of the network stack (decision 0086): what the
//! build writes for it -- the object where the loader reads it, and the
//! unit that loads it with two capabilities and no socket -- and, as
//! oracles, Debian's clang compiling the program as the facility does, and
//! `systemd-analyze` scoring the unit under its ceiling.

mod common;

use atomos_modules::ingress::VLAN_OFFLOADS;
use atomos_node::xdp::layout::OBJECT;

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

/// The unit, where the unit module writes it.
const UNIT: &str = "/etc/systemd/system/atomos-node.service";

/// Every line of `unit` that begins with `directive=`, the directive's own
/// name taken away.
fn values(unit: &str, directive: &str) -> Vec<String> {
    let start = format!("{directive}=");
    unit.lines()
        .filter_map(|line| line.strip_prefix(&start))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_router_loads_the_object_with_two_capabilities_and_no_socket() {
    let image = build_config(&on(PROJECT, ROUTER), &Nothing);
    // The stand-in facility's object, where the loader reads it.
    assert_eq!(image.read(OBJECT), Some(&b"\x7fELF ingress"[..]));
    let unit = text(&image, UNIT);
    assert_eq!(
        values(&unit, "ExecStart"),
        [
            "/usr/lib/atomos/atomos-node xdp lan/10=early,dhcp,storm@192.168.10.0 \
             servers/20=early,storm uplink=early"
        ]
    );
    assert_eq!(values(&unit, "DynamicUser"), ["yes"]);
    // Kea's leases, which make a client known, read as a member of its
    // group.
    assert_eq!(values(&unit, "SupplementaryGroups"), ["_kea"]);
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
    assert_eq!(
        values(&unit, "CapabilityBoundingSet"),
        ["CAP_NET_ADMIN CAP_BPF"]
    );
    assert_eq!(
        values(&unit, "AmbientCapabilities"),
        ["CAP_NET_ADMIN CAP_BPF"]
    );
    // The machine's interfaces, and no socket of any family: the links are
    // the bpf call's, and netlink's way, which outlives the process, is
    // closed.
    assert_eq!(values(&unit, "RestrictAddressFamilies"), ["none"]);
    assert!(values(&unit, "PrivateNetwork").is_empty(), "{unit}");
    assert_eq!(
        values(&unit, "SystemCallFilter"),
        ["@system-service", "bpf"]
    );
    assert_eq!(values(&unit, "NoNewPrivileges"), ["yes"]);
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-node.service"));
}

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
        values(&text(&client, UNIT), "ExecStart"),
        ["/usr/lib/atomos/atomos-node xdp uplink=early"]
    );
    assert_eq!(
        values(&text(&client, UNIT), "SupplementaryGroups"),
        Vec::<String>::new()
    );
    let alone = build_config(&common::alone(""), &Nothing);
    assert!(alone.read(OBJECT).is_none());
    assert!(alone.read(UNIT).is_none());
}

/// The object Debian's clang makes of the sources laid in `directory`, by
/// the module's own command, its directory moved there.
fn compiled(directory: &std::path::Path) -> Vec<u8> {
    for (name, bytes) in atomos_node::xdp::layout::SOURCES {
        std::fs::write(directory.join(name), bytes).expect("a source");
    }
    let mut command = atomos_modules::ingress::commands().remove(0);
    assert_eq!(command[..2], ["env", "-C"]);
    command[2] = directory.display().to_string();
    let out = std::process::Command::new(&command[0])
        .args(&command[1..])
        .env_clear()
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

#[test]
#[ignore = "an oracle: needs Debian 13's udev, and the mechanism stage runs it"]
fn every_link_file_a_card_matches_has_the_vlan_offload_s_drop_in() {
    // udev applies the first link file that matches an interface and no
    // other, so the drop-in must stand beside every one a card can match:
    // each that asks no virtual kind (`Kind=`) of the interface.
    let shipped = std::path::Path::new("/usr/lib/systemd/network");
    let mut matching: Vec<String> = std::fs::read_dir(shipped)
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
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_packet_filter_s_unit_under_its_ceiling() {
    // The ceiling the booted machine is held to
    // (`hardening:confined/atomos-node.service`), asked of the unit as the
    // build writes it.
    use atomos_config::expectations::NODE_EXPOSURE;
    let image = build_config(&on(PROJECT, ROUTER), &Nothing);
    let temporary = scratch("atomos-node-unit-");
    let root = temporary.path();
    laid_out(&image, &["etc/systemd/system/"], root);
    let program = root.join("usr/lib/atomos/atomos-node");
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={NODE_EXPOSURE}"))
        .arg("atomos-node.service")
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(
        out.status.success(),
        "over {NODE_EXPOSURE}: {score}\n{said}"
    );
    eprintln!("atomos-node.service: {score}");
}
