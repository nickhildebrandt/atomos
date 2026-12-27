// SPDX-License-Identifier: Apache-2.0

//! The printing module (roadmap M12.72, decision 0249): the print service
//! laid -- its account, its unit and its socket -- where a person's
//! programs print, and nowhere else; the program, its socket and its unit
//! where the configuration claims them; and its unit scored under the
//! ceiling the booted machine is held to.

mod common;

use atomos_config::printing::{PRINTD_ACCOUNT, PRINTD_SOCKET, PRINTD_UNIT};
use atomos_modulekit::module::Module as _;

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// A desktop session for Ada.
const DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// Requirement: a desktop session's image lays the print service -- its
/// account, its unit and its socket, and its package, OpenSSL -- and the
/// module names the program it runs there; a machine without a desktop
/// session has none of it (decision 0249, roadmap M12.72). Technique:
/// equivalence partitioning, a desktop machine and one without a desktop.
/// Oracle: the configuration's one fact, `atomos_config::printing::prints`.
#[test]
fn a_desktop_session_lays_the_print_service_and_a_machine_without_one_does_not() {
    for (source, prints) in [(DESKTOP, true), ("", false)] {
        let config = common::alone(source);
        assert_eq!(
            atomos_config::printing::prints(&config).is_some(),
            prints,
            "{source:?}"
        );
        assert_eq!(
            atomos_modules::printing::Printing.runs(&config, &atomos_programs::PRINTD),
            prints
        );
        let sandbox = Recording::default();
        let image = build(source, &sandbox);
        assert_eq!(
            atomos_modules::account::uid(&image, PRINTD_ACCOUNT).is_some(),
            prints
        );
        for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
            assert_eq!(
                image.exists(&format!("/etc/systemd/system/{unit}")),
                prints,
                "{unit}"
            );
        }
        if prints {
            assert!(
                sandbox
                    .installed()
                    .iter()
                    .any(|package| package == "libssl3t64"),
                "OpenSSL, which it links"
            );
        }
    }
}

/// Requirement: the print service runs as an account of its own, with no
/// home and no login (CONTRIBUTING section 12b); its unit is started by its
/// socket alone, a notifying service handed the socket, its threads bounded
/// by the program's own count, reaching the local networks alone over IP,
/// with no capability, no device and no netlink; its socket a stream
/// everyone may connect to, where the program serves (decision 0249).
/// Technique: one case, the unit as the module writes it. Oracle:
/// systemd.service(5), systemd.socket(5) and systemd.resource-control(5);
/// the print service's interface (`atomos_printd_interface`) and the
/// local networks' list.
#[test]
fn the_print_service_s_unit_is_its_account_s_on_its_socket_and_the_local_networks() {
    let sandbox = Recording::default();
    let image = build(DESKTOP, &sandbox);
    let uid = atomos_modules::account::uid(&image, PRINTD_ACCOUNT).expect("its account");
    let passwd = text(&image, "/etc/passwd");
    let account = passwd
        .lines()
        .find(|line| line.starts_with(&format!("{PRINTD_ACCOUNT}:x:{uid}:")))
        .unwrap_or_else(|| panic!("{passwd}"));
    assert!(
        account.ends_with(":/nonexistent:/usr/sbin/nologin"),
        "{account}"
    );
    let unit = text(&image, "/etc/systemd/system/atomos-printd.service");
    for line in [
        "Requires=atomos-printd.socket\n".to_owned(),
        "After=atomos-printd.socket\n".to_owned(),
        format!("ExecStart={}\n", atomos_programs::PRINTD.path),
        "Type=notify\n".to_owned(),
        "StandardInput=socket\n".to_owned(),
        format!("User={PRINTD_ACCOUNT}\n"),
        format!("StateDirectory={PRINTD_ACCOUNT}\n"),
        "StateDirectoryMode=0700\n".to_owned(),
        format!("ConfigurationDirectory={PRINTD_ACCOUNT}\n"),
        format!("TasksMax={}\n", atomos_printd_interface::MOST_THREADS),
        "IPAddressDeny=any\n".to_owned(),
        "IPAddressAllow=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 \
         fc00::/7\n"
            .to_owned(),
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n".to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "PrivateDevices=yes\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("DynamicUser="), "{unit}");
    // No link-local IPv6 neighbour is reached: no printer is at one.
    assert!(!unit.contains("fe80"), "{unit}");
    // Nothing of the service's own state is where root hands it files.
    assert!(!unit.contains("ReadOnlyPaths="), "{unit}");
    let socket = text(&image, "/etc/systemd/system/atomos-printd.socket");
    for line in [
        format!("ListenStream={PRINTD_SOCKET}\n"),
        "SocketMode=0666\n".to_owned(),
    ] {
        assert!(socket.contains(&line), "{line:?} in:\n{socket}");
    }
}

/// Requirement: the program, its socket and its unit are where the
/// configuration claims them and the build lays the program (decision
/// 0249). Technique: the one value each, from each side. Oracle: the
/// table of programs.
#[test]
fn the_print_service_is_where_the_configuration_claims_it() {
    assert_eq!(PRINTD_UNIT, format!("{PRINTD_ACCOUNT}.service"));
    assert_eq!(PRINTD_ACCOUNT, atomos_modules::printing::ACCOUNT);
    let service = atomos_modules::printing::service();
    assert_eq!(service.program.argv(), [atomos_programs::PRINTD.path]);
    assert_eq!(service.program.directories.state, [PRINTD_ACCOUNT]);
    // Root's directory of the two files, as the program reads them.
    assert_eq!(service.program.directories.configuration, [PRINTD_ACCOUNT]);
    assert_eq!(
        std::path::Path::new("/etc").join(PRINTD_ACCOUNT),
        std::path::Path::new(atomos_printd_interface::DIRECTORY)
    );
    assert_eq!(
        service.listening.map(|listening| listening.path),
        Some(PRINTD_SOCKET.to_owned())
    );
    assert_eq!(
        atomos_modules::printing::Printing
            .programs()
            .iter()
            .map(|runs| (runs.program.name, runs.mode))
            .collect::<Vec<_>>(),
        [("atomos-printd", 0o755)]
    );
}

/// Requirement: the print service's unit scores under the ceiling the
/// booted machine is held to (`hardening:confined/atomos-printd.service`).
/// Technique: the unit as the module writes it, scored offline in a tree of
/// its own. Oracle: `systemd-analyze security`'s own `--threshold`, which
/// fails a unit over it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_print_service_under_its_ceiling() {
    use atomos_config::expectations::PRINT_EXPOSURE;

    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::systemd::install(
        &mut image,
        atomos_modules::printing::ID,
        &atomos_modules::printing::service(),
    )
    .expect("its unit and its socket");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-printd-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
        std::fs::write(
            units.join(unit),
            text(&image, &format!("/etc/systemd/system/{unit}")),
        )
        .expect("the unit");
    }
    let program = root.join(&atomos_programs::PRINTD.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = atomos_testkit::run::command("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={PRINT_EXPOSURE}"))
        .arg(PRINTD_UNIT)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {PRINT_EXPOSURE}: {score}");
    eprintln!("{score}");
}

/// Requirement: every word of the print service's unit and of its socket
/// is one systemd reads (decision 0249: the units from the unit builder,
/// in place of the crate's hand-written ones). Technique: the two units as
/// the module writes them, verified together, the program stood in for by
/// the build machine's `env`, as verify asks that it is there. Oracle:
/// `systemd-analyze verify`, and none of its complaints.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_verifies_the_print_service_s_unit_and_its_socket() {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::systemd::install(
        &mut image,
        atomos_modules::printing::ID,
        &atomos_modules::printing::service(),
    )
    .expect("its unit and its socket");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-printd-verify-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut paths = Vec::new();
    for unit in [PRINTD_UNIT, "atomos-printd.socket"] {
        let path = directory.join(unit);
        std::fs::write(
            &path,
            text(&image, &format!("/etc/systemd/system/{unit}")).replace(
                &format!("ExecStart={}\n", atomos_programs::PRINTD.path),
                "ExecStart=/usr/bin/env\n",
            ),
        )
        .expect("the unit");
        paths.push(path);
    }
    let argv = atomos_testkit::systemd::verify(&paths);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("systemd-analyze verify:\n{said}");
    let complaints: Vec<&str> = said
        .lines()
        .filter(|line| {
            [
                "ignoring",
                "bad unit file setting",
                "fatal error",
                "unknown",
            ]
            .iter()
            .any(|complaint| line.to_ascii_lowercase().contains(complaint))
        })
        .collect();
    assert!(
        out.status.success() && complaints.is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}

/// Requirement: the review of 2026-12-24 (finding 2): the print unit's
/// reach is the service's own admission's local networks and no wider --
/// not IPv6's link-local network, which no printer is reached at.
/// Technique: boundary values, the first and last address of each network
/// and the one past each end, and IPv6's link-local network. Oracle:
/// reference -- `atomos_mdns::admission::is_local`, less the addresses
/// reached only with their card named (`atomos_ip_address::zoned`), which
/// no printer is reached at.
#[test]
fn the_print_unit_reaches_exactly_the_networks_its_admission_takes() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_mdns::admission::is_local;
    use atomos_modules::printing::NETWORKS;

    let listed = |address: IpAddr| NETWORKS.iter().any(|network| network.contains(address));
    for (first, last) in [
        ("10.0.0.0", "10.255.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("169.254.0.0", "169.254.255.255"),
    ] {
        let first: Ipv4Addr = first.parse().expect("an address");
        let last: Ipv4Addr = last.parse().expect("an address");
        for address in [first, last] {
            assert!(
                listed(address.into()) && is_local(address.into()),
                "{address}"
            );
        }
        for outside in [
            Ipv4Addr::from(u32::from(first) - 1),
            Ipv4Addr::from(u32::from(last) + 1),
        ] {
            assert_eq!(
                listed(outside.into()),
                is_local(outside.into()),
                "{outside}"
            );
            assert!(!listed(outside.into()), "{outside}");
        }
    }
    for (address, local) in [
        ("fc00::", true),
        ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
        ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        ("fe00::", false),
        ("fe80::1", false),
        ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
        ("::1", false),
        ("2001:db8::1", false),
    ] {
        let address: Ipv6Addr = address.parse().expect("an address");
        assert_eq!(listed(address.into()), local, "{address}");
        assert_eq!(
            is_local(address.into()) && !atomos_ip_address::zoned(address.into()),
            local,
            "{address}"
        );
    }
}

/// Requirement: the print unit's reach is made from the one source of the
/// local network's scopes and leaves out IPv6's link-local network alone,
/// so that the two cannot drift apart unseen. Technique: exhaustive over
/// the scopes' blocks. Oracle: specification -- RFC 1918 section 3, RFC
/// 6598 section 7, RFC 3927 section 2.1 and RFC 4193 section 3.1 for the
/// networks, RFC 4291 section 2.5.6 for the one left out.
#[test]
fn the_print_unit_reaches_every_local_block_but_ipv6_s_link_local() {
    use atomos_ip_address::{Family, LOCAL_NETWORK};
    use atomos_modules::printing::NETWORKS;

    assert_eq!(
        NETWORKS.iter().map(ToString::to_string).collect::<Vec<_>>(),
        [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
        ]
    );
    let every: Vec<_> = [Family::Ipv4, Family::Ipv6]
        .into_iter()
        .flat_map(|family| {
            atomos_ip_address::blocks(family, |scope, _| LOCAL_NETWORK.contains(&scope))
        })
        .collect();
    assert!(
        every.iter().any(|block| block.to_string() == "fe80::/10"),
        "{every:?}"
    );
    for block in &every {
        assert_eq!(
            NETWORKS.contains(block),
            block.to_string() != "fe80::/10",
            "{block}"
        );
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: as above, over every address of both families.
    /// Technique: property. Oracle: `atomos_mdns::admission::is_local`,
    /// less `atomos_ip_address::zoned`.
    #[test]
    fn the_print_unit_s_networks_are_those_the_admission_takes(v4 in proptest::prelude::any::<u32>(), v6 in proptest::prelude::any::<u128>()) {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        for address in [IpAddr::V4(Ipv4Addr::from(v4)), IpAddr::V6(Ipv6Addr::from(v6))] {
            let listed = atomos_modules::printing::NETWORKS
                .iter()
                .any(|network| network.contains(address));
            proptest::prop_assert_eq!(
                listed,
                atomos_mdns::admission::is_local(address) && !atomos_ip_address::zoned(address)
            );
        }
    }
}
