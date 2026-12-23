// SPDX-License-Identifier: Apache-2.0

//! Debian's own daemons, run under the baseline every unit of atomos's
//! carries (Q-091): a drop-in over the package's unit, and systemd's own
//! measure of what the unit may then do held under a ceiling.

mod common;

use atomos_config::layers::Layer;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::{Capability, Daemon, harden, run_as};

use common::files::text;
use common::sandboxes::Nothing;

/// A machine that runs a network, and so a resolver and a DHCP server --
/// with a radio, and so a supplicant.
const GATEWAY: &str = "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
hardware: [wifi]
";

/// The project [`GATEWAY`] is of: its domain, the network it runs, and its
/// site, whose zone one country keeps -- the radio's.
const PROJECT: &str = "\
domain: home.arpa
sites:
  - name: here
    timezone: Europe/Vienna
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
";

const DROP_IN: &str = "/etc/systemd/system/unbound.service.d/90-atomos-hardening.conf";

/// The unit of the network's Kea, atomos's own.
const DHCP_UNIT: &str = "/etc/systemd/system/atomos-kea@private.service";

#[test]
fn the_resolver_runs_under_the_baseline_and_keeps_only_what_answering_needs() {
    let written = text(&common::build_on(PROJECT, GATEWAY, &Nothing), DROP_IN);
    for line in [
        "[Service]\n",
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "MemoryDenyWriteExecute=yes\n",
        "SystemCallFilter=@system-service\n",
        "PrivateDevices=yes\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_CHOWN CAP_SETUID CAP_SETGID\n",
        "RuntimeDirectory=unbound\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    // It writes nothing that outlives its start.
    assert!(!written.contains("ReadWritePaths=/"), "{written}");
    assert!(
        written.contains("# Unbound answers DNS"),
        "why, in the drop-in:\n{written}"
    );
}

#[test]
fn the_resolver_and_its_control_program_list_the_machine_s_addresses_where_their_sockets_are_named()
{
    // Unbound resolves the `interface:` lines of its configuration, and
    // `unbound-control` its `control-interface:`, through getifaddrs(3) --
    // netlink -- and refuses to start where it cannot (stage 3 at 0637d332:
    // "getifaddrs: Address family not supported by protocol"). Wherever a
    // file of the resolver's names one, the units that read it may open
    // netlink.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let said: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/unbound/"))
        .filter_map(|path| image.read(&format!("/{path}")))
        .flat_map(|content| {
            String::from_utf8_lossy(content)
                .lines()
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let families = |path: &str| {
        text(&image, path)
            .lines()
            .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
            .next_back()
            .expect("a list of families")
            .split(' ')
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    for (directive, unit) in [
        ("interface:", DROP_IN),
        (
            "control-interface:",
            "/etc/systemd/system/atomos-lease-names.service",
        ),
    ] {
        assert!(
            said.iter().any(|line| line.starts_with(directive)),
            "a served network's resolver names its sockets by {directive}"
        );
        let families = families(unit);
        assert!(
            families.iter().any(|family| family == "AF_NETLINK"),
            "{unit} reads {directive} but may not open netlink: {families:?}"
        );
    }
}

#[test]
fn the_dhcp_server_runs_under_the_baseline_and_keeps_only_what_handing_out_needs() {
    let written = text(&common::build_on(PROJECT, GATEWAY, &Nothing), DHCP_UNIT);
    for line in [
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_PACKET AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    // Its leases, in Kea's state directory, and nothing else: what they are
    // named is another service's to read (decision 0076).
    assert!(!written.contains("ReadWritePaths=/"), "{written}");
    // And written so that its group reads them: the reader of their names
    // is a member of it (stage 3 found the baseline's 0077 refusing it).
    // Its group, and nobody else, whatever the state directory's mode.
    assert!(written.contains("\nUMask=0027\n"), "{written}");
    assert_eq!(written.matches("UMask=").count(), 1, "{written}");
    assert!(!written.contains("Excepted from the baseline"), "{written}");
    // Its configuration directory as its package makes it: no unit of
    // atomos's makes it again.
    assert!(!written.contains("ConfigurationDirectory"), "{written}");
    assert!(
        written.contains("\nReadOnlyPaths=/etc/kea/kea-dhcp4-private.conf\n"),
        "{written}"
    );
}

#[test]
fn a_machine_that_runs_no_resolver_hardens_none() {
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(image.read(DROP_IN).is_none());
    assert!(image.read(DHCP_UNIT).is_none());
}

/// Debian's unit and the drop-in the build wrote, in a tree of their own, the
/// way systemd finds them on the machine.
fn tree(unit: &str, drop_in: Option<&str>) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-hardened-{unit}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/units/{unit}")),
        units.join(unit),
    )
    .expect("Debian's unit");
    if let Some(drop_in) = drop_in {
        let path = root.join(format!(
            "etc/systemd/system/{unit}.d/90-atomos-hardening.conf"
        ));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, drop_in).expect("written");
    }
    temporary
}

/// What `systemd-analyze security` says of a unit in this tree: whether it is
/// under the ceiling, the line with the score, and everything it said.
fn analysed(root: &std::path::Path, unit: &str, ceiling: u32) -> (bool, String, String) {
    let out = atomos_testkit::run::command("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score, said)
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_every_hardened_daemon_under_its_ceiling() {
    use atomos_config::expectations::{
        BACKEND_EXPOSURE, BLUETOOTH_EXPOSURE, DHCP_EXPOSURE, RESOLVER_EXPOSURE, SMART_EXPOSURE,
        SUPPLICANT_EXPOSURE, ZED_EXPOSURE,
    };
    // And a pool, for ZFS's event daemon, and Bluetooth, for BlueZ.
    let image = common::build_on(
        PROJECT,
        &format!(
            "{}pools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
            GATEWAY.replace("hardware: [wifi]", "hardware: [wifi, bluetooth]")
        ),
        &Nothing,
    );
    let written = |unit: &str| {
        String::from_utf8(
            image
                .read(&format!(
                    "/etc/systemd/system/{unit}.d/90-atomos-hardening.conf"
                ))
                .unwrap_or_else(|| panic!("no drop-in for {unit}"))
                .to_vec(),
        )
        .expect("text")
    };
    for (unit, ceiling) in [
        ("unbound.service", RESOLVER_EXPOSURE),
        ("NetworkManager.service", BACKEND_EXPOSURE),
        ("wpa_supplicant.service", SUPPLICANT_EXPOSURE),
        ("bluetooth.service", BLUETOOTH_EXPOSURE),
        ("smartmontools.service", SMART_EXPOSURE),
        ("zfs-zed.service", ZED_EXPOSURE),
    ] {
        let (bare, hardened) = (tree(unit, None), tree(unit, Some(&written(unit))));
        let (bare_passes, bare_score, _) = analysed(bare.path(), unit, ceiling);
        let (passes, score, said) = analysed(hardened.path(), unit, ceiling);
        // An allow list, whatever the package's unit said first: a deny list
        // left in force lets through everything it does not name.
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(
            !bare_passes,
            "Debian's {unit} alone is under {ceiling}, or the ceiling proves nothing: {bare_score}"
        );
        assert!(passes, "{unit} is over its ceiling of {ceiling}: {score}");
        eprintln!("{unit}: {bare_score} / {score}");
    }
    // Each network's Kea, in a unit of atomos's own, beside Debian's, which
    // is far over the ceiling.
    let debian = "kea-dhcp4-server.service";
    let own = tree(debian, None);
    let (bare_passes, bare_score, _) = analysed(own.path(), debian, DHCP_EXPOSURE);
    assert!(
        !bare_passes,
        "Debian's {debian} alone is under the ceiling: {bare_score}"
    );
    let unit = "atomos-kea@private.service";
    let path = own.path().join(format!("etc/systemd/system/{unit}"));
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
    std::fs::write(&path, text(&image, &format!("/etc/systemd/system/{unit}"))).expect("written");
    let (passes, score, said) = analysed(own.path(), unit, DHCP_EXPOSURE);
    assert!(
        !said.contains("System call deny list defined"),
        "{unit} runs on a deny list:\n{said}"
    );
    assert!(
        passes,
        "{unit} is over its ceiling of {DHCP_EXPOSURE}: {score}"
    );
    eprintln!("{unit}: {bare_score} / {score}");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings() {
    // Decision 0220, measurement 0157: PipeWire's three user units under
    // their drop-ins -- each over its ceiling as Debian ships it, so that a
    // drop-in that did not apply fails. A user unit is scored as its file
    // merged with the drop-in, which is how systemd reads the two: `--root`
    // reads no user units.
    use atomos_config::media::{SOUND_EXPOSURE, SOUND_UNITS};

    let image = common::build("hardware: [audio]\n", &Nothing);
    for unit in SOUND_UNITS {
        let shipped = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/units/{unit}")),
        )
        .expect("Debian's unit");
        let drop_in = text(
            &image,
            &format!("/usr/lib/systemd/user/{unit}.d/90-atomos-hardening.conf"),
        );
        let scored = |text: &str| {
            let directory = tempfile::Builder::new()
                .prefix(&format!("atomos-hardened-{unit}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
            let file = directory.path().join(unit);
            std::fs::write(&file, text).expect("written");
            let out = atomos_testkit::run::command("systemd-analyze")
                .args(["security", "--offline=true"])
                .arg(format!("--threshold={SOUND_EXPOSURE}"))
                .arg(&file)
                .output()
                .expect("systemd-analyze runs");
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            let score = said
                .lines()
                .find(|line| line.contains("Overall exposure level"))
                .unwrap_or_default()
                .to_owned();
            (out.status.success(), score, said)
        };
        let (bare_passes, bare_score, _) = scored(&shipped);
        let (passes, score, said) = scored(&format!("{shipped}\n{drop_in}"));
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(
            !bare_passes,
            "Debian's {unit} alone is under the ceiling: {bare_score}"
        );
        assert!(
            passes,
            "{unit} is over its ceiling of {SOUND_EXPOSURE}: {score}"
        );
        eprintln!("{unit}: {bare_score} / {score}");
    }
}

/// A daemon that needs nothing, for the writer's own tests.
const QUIET: Daemon = Daemon {
    unit: "quiet.service",
    layer: Layer::Workload,
    because: &["it answers nobody."],
    families: &["AF_UNIX"],
    capabilities: &[],
    writes: &[],
    runtime: None,
    state: None,
    configuration_mode: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// The drop-in written for [`QUIET`].
fn quiet_drop_in(image: &Rootfs) -> String {
    String::from_utf8(
        image
            .read("/etc/systemd/system/quiet.service.d/90-atomos-hardening.conf")
            .expect("the drop-in")
            .to_vec(),
    )
    .expect("text")
}

#[test]
fn a_daemon_is_hardened_as_it_is_described() {
    let mut image = common::image();
    harden(&mut image, &QUIET).expect("hardened");
    let written = quiet_drop_in(&image);
    // Every list reset before it is said: a package's wider grant merged with
    // this one would survive under it.
    for line in [
        "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n",
        // The first filter systemd reads decides allow or deny: a package's
        // deny list must not be what this one is merged into.
        "SystemCallFilter=\nSystemCallFilter=@system-service\n",
        "SystemCallArchitectures=\nSystemCallArchitectures=native\n",
        "CapabilityBoundingSet=\nCapabilityBoundingSet=\n",
        "ReadWritePaths=\n",
        "DeviceAllow=\nPrivateDevices=yes\n",
        "ProtectClock=yes\n",
        // In the slice of the layer it is described in (decision 0152).
        "\nSlice=workload.slice\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("RuntimeDirectory"), "{written}");
    assert!(!written.contains("ConfigurationDirectoryMode"), "{written}");

    let mut image = common::image();
    harden(
        &mut image,
        &Daemon {
            devices: &["char-rtc rw"],
            system_calls: &["@clock"],
            lifted: &[("ProtectClock", "it keeps the clock")],
            capabilities: &[Capability::SetClock],
            runtime: Some("quiet"),
            state: Some("quiet"),
            configuration_mode: Some(0o2750),
            ..QUIET
        },
    )
    .expect("hardened");
    let written = quiet_drop_in(&image);
    for line in [
        "DeviceAllow=\nDeviceAllow=char-rtc rw\n",
        "DevicePolicy=closed\n",
        "SystemCallFilter=@clock\n",
        "CapabilityBoundingSet=CAP_SYS_TIME\n",
        "# Lifted from the baseline: ProtectClock, because it keeps the clock.\n",
        // Kept when it stops, as the directory it made itself would be.
        "RuntimeDirectory=quiet\nRuntimeDirectoryPreserve=yes\n",
        // And one that outlives it, its account's.
        "StateDirectory=quiet\n",
        // Its configuration directory's mode as its package has it, in the
        // four digits systemd reads.
        "ConfigurationDirectoryMode=2750\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("ProtectClock=yes"), "{written}");
    assert!(!written.contains("PrivateDevices"), "{written}");
}

#[test]
fn a_daemon_is_refused_where_its_description_cannot_be_said() {
    for (refused, why) in [
        (
            Daemon {
                unit: "../escape",
                ..QUIET
            },
            "not a service's name",
        ),
        // A name of a service's characters that is no service, and a
        // service's that a unit's name cannot hold.
        (
            Daemon {
                unit: "quiet.socket",
                ..QUIET
            },
            "not a service's name",
        ),
        (
            Daemon {
                unit: "qui et.service",
                ..QUIET
            },
            "not a service's name",
        ),
        (
            Daemon {
                because: &["two\nlines"],
                ..QUIET
            },
            "is not one line",
        ),
        (
            Daemon {
                writes: &["/var/lib/with space"],
                ..QUIET
            },
            "is not a path a unit can list",
        ),
        (
            Daemon {
                writes: &["relative"],
                ..QUIET
            },
            "is not a path a unit can list",
        ),
        (
            Daemon {
                devices: &["/dev/sda"],
                ..QUIET
            },
            "is not a device and its access",
        ),
        (
            Daemon {
                state: Some("../elsewhere"),
                ..QUIET
            },
            "is not a directory's name",
        ),
        (
            Daemon {
                runtime: Some(""),
                ..QUIET
            },
            "is not a directory's name",
        ),
        (
            Daemon {
                configuration_mode: Some(0o10_000),
                ..QUIET
            },
            "10000 is not a directory's mode",
        ),
        (
            Daemon {
                lifted: &[("PrivateNetwork", "it wants to")],
                ..QUIET
            },
            "is not the baseline's to lift",
        ),
    ] {
        let said = atomos_error::said(&harden(&mut common::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_daemon_runs_as_its_user_with_the_capabilities_its_hardening_keeps() {
    let mut image = common::image();
    let networked = Daemon {
        capabilities: &[
            Capability::RawSocket,
            Capability::ManageNetwork,
            Capability::RawSocket,
        ],
        ..QUIET
    };
    run_as(&mut image, &networked, "quiet-daemon").expect("its user");
    let written = String::from_utf8(
        image
            .read("/etc/systemd/system/quiet.service.d/91-atomos-user.conf")
            .expect("the drop-in")
            .to_vec(),
    )
    .expect("text");
    assert!(
        written.ends_with(
            "[Service]\nUser=quiet-daemon\nAmbientCapabilities=\n\
             AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"
        ),
        "{written}"
    );
    // A name no account takes, and a unit that is none.
    for (user, daemon, why) in [
        ("", QUIET, "is not an account's name"),
        ("Quiet Daemon", QUIET, "is not an account's name"),
        (
            "quiet",
            Daemon {
                unit: "quiet",
                ..QUIET
            },
            "not a service's name",
        ),
    ] {
        let said = atomos_error::said(&run_as(&mut common::image(), &daemon, user).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_service_that_names_the_leases_under_its_ceiling() {
    // A unit of atomos's own, written through the unit module and so under
    // its baseline from the start: the ceiling the booted machine is held to
    // (`hardening:confined/atomos-lease-names.service`).
    use atomos_config::expectations::NAMING_EXPOSURE;
    use atomos_modules::kea::{NAMING, PROGRAM};
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let unit = format!("{NAMING}.service");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-naming-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(&unit),
        text(&image, &format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    let program = root.join(&PROGRAM[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let (passes, score, said) = analysed(root, &unit, NAMING_EXPOSURE);
    assert!(
        !said.contains("System call deny list defined"),
        "{unit} runs on a deny list:\n{said}"
    );
    assert!(
        passes,
        "{unit} is over its ceiling of {NAMING_EXPOSURE}: {score}"
    );
    eprintln!("{unit}: {score}");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_service_that_fills_the_firewall_s_sets_under_its_ceiling() {
    // The loader of the firewall's sets (decision 0092), a unit of atomos's
    // own under the baseline: the ceiling the booted machine is held to
    // (`hardening:confined/atomos-feeds-sets.service`).
    use atomos_config::expectations::THREATS_SETS_EXPOSURE;
    use atomos_config::threats::{PROGRAM, SETS};
    let image = common::build_on(
        &format!("{PROJECT}  - name: uplink\n    internet: exposed\n"),
        &format!(
            "{GATEWAY}  - network: uplink\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: uplink\n"
        )
        .replace("hardware: [wifi]\n", ""),
        &Nothing,
    );
    let unit = format!("{SETS}.service");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-sets-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(&unit),
        text(&image, &format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    for program in [PROGRAM, "/usr/sbin/nft"] {
        let at = root.join(&program[1..]);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(&at, b"").expect("the program");
    }
    let (passes, score, said) = analysed(root, &unit, THREATS_SETS_EXPOSURE);
    assert!(
        passes,
        "{unit} is over its ceiling of {THREATS_SETS_EXPOSURE}: {score}\n{said}"
    );
    eprintln!("{unit}: {score}");
}
