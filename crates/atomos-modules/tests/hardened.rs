// SPDX-License-Identifier: Apache-2.0

//! Debian's own daemons, run under the baseline every unit of atomos's
//! carries (Q-091): a drop-in over the package's unit, or a unit of
//! atomos's own in its place, and systemd's own measure of what the unit
//! may then do held under a ceiling.

mod common;

use atomos_config::expectations::resolver_unit_file;
use atomos_config::layers::Layer;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::{Daemon, DaemonUser, harden};
use atomos_program_manifest::{AddressFamily, Alone, Capability, Root};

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

/// The unit of the network's Kea, atomos's own.
const DHCP_UNIT: &str = "/etc/systemd/system/atomos-kea@private.service";

/// Verifies: REQ-MODULE-148. Requirement: Unbound's unit is held to an
/// exposure of 1.9 at most -- the bound its record holds it to, which the
/// unit started as root (2.0) would cross: the ceiling the unit says,
/// which the unit builder derives from its walls, and which the running
/// machine holds it to. Technique: boundary value, the requirement's bound
/// against the ceiling the unit says. Oracle: REQ-MODULE-148 (measurement
/// 0225); the derivation is held to `systemd-analyze security` by the unit
/// module's oracles.
#[test]
fn the_resolver_s_unit_says_a_ceiling_of_1_9_at_most() {
    use atomos_modules::systemd::exposure::{Exposure, said};
    let written = text(
        &common::build_on(PROJECT, GATEWAY, &Nothing),
        &resolver_unit_file(),
    );
    let ceiling = said(&written);
    assert!(
        ceiling.is_some_and(|ceiling| ceiling <= Exposure(19)),
        "{ceiling:?}\n{written}"
    );
}

/// Requirement: the resolver runs as its own account from its first
/// instruction, under the baseline, with binding port 53 and nothing more,
/// and is reloaded through its own control program (Q-091, the owner,
/// 2026-12-23 07:20). Technique: equivalence partitioning over what a unit
/// grants -- its account, its capabilities, its families, its devices and
/// its commands. Oracle: the unit as systemd reads it, the last value of
/// each directive winning, against the record the module declares.
#[test]
fn the_resolver_runs_as_its_own_account_and_keeps_only_what_answering_needs() {
    let written = text(
        &common::build_on(PROJECT, GATEWAY, &Nothing),
        &resolver_unit_file(),
    );
    let said = common::units::directives(&written);
    for (directive, value) in [
        ("Type", "notify"),
        ("User", "unbound"),
        ("Group", "unbound"),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("MemoryDenyWriteExecute", "yes"),
        // The last of its filters: what holds write-xor-execute, after the
        // calls it is allowed (below).
        ("SystemCallFilter", "~shmat shmget"),
        ("PrivateDevices", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_NETLINK"),
        ("CapabilityBoundingSet", "CAP_NET_BIND_SERVICE"),
        ("AmbientCapabilities", "CAP_NET_BIND_SERVICE"),
        ("RuntimeDirectory", "unbound"),
        ("RuntimeDirectoryMode", "0750"),
        ("UMask", "0077"),
        // Started again after every failure, for as long as it fails, a
        // second and then up to a minute apart, never given up: a passing
        // fault must not leave the machine's names unanswered for good.
        ("Restart", "on-failure"),
        ("RestartSec", "1s"),
        ("RestartSteps", "6"),
        ("RestartMaxDelaySec", "1min"),
        ("StartLimitIntervalSec", "0"),
        ("WantedBy", "multi-user.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{directive} in:\n{written}"
        );
    }
    assert!(
        written.contains("\nSystemCallFilter=@system-service memfd_secret\n"),
        "{written}"
    );
    // Its commands, exactly: the resolver in the foreground with no file of
    // its process's, and a reload by atomos's own program (decision 0313).
    let commands: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
        .collect();
    assert_eq!(
        commands,
        [
            "ExecStart=/usr/sbin/unbound -d -p",
            "ExecReload=/usr/lib/atomos/atomos-unbound-reload",
        ],
        "{written}"
    );
}

#[test]
fn the_resolver_lists_the_machine_s_addresses_where_its_sockets_are_named() {
    // Unbound resolves the `interface:` lines of its configuration through
    // getifaddrs(3) -- netlink -- and refuses to start where it cannot
    // (stage 3 at 0637d332: "getifaddrs: Address family not supported by
    // protocol"). Wherever a file of the resolver's names one, its unit may
    // open netlink. The lease names reach the control socket by its path
    // and read no file of Unbound's: theirs is `AF_UNIX` alone (networks'
    // tests).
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
    let unit_file = resolver_unit_file();
    let (directive, unit) = ("interface:", unit_file.as_str());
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
    assert!(image.read(&resolver_unit_file()).is_none());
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

/// What the image's `systemd-analyze security` -- Debian's, pinned
/// (decision 0077) -- says of a unit in this tree: whether it is under the
/// ceiling, the line with the score, and everything it said.
fn analysed(root: &std::path::Path, unit: &str, ceiling: u32) -> (bool, String, String) {
    let out = atomos_testkit::run::pinned("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score, said)
}

/// Requirement: STD-SEC-32 (Q-091) -- each daemon of a package's atomos
/// hardens scores at the ceiling its walls derive: Debian's unit and the
/// drop-in over it, as the build writes the drop-in where the package's
/// unit is unpacked, and Debian's unit alone above it, so that a drop-in
/// that did not apply fails; Kea and the resolver, in units of atomos's own
/// in place of Debian's, under the ceiling each says. Technique: each
/// daemon a router with a radio, Bluetooth and a pool runs. Oracle:
/// `systemd-analyze security --offline`, systemd 257's own score, at the
/// ceiling and one tenth under it.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive() {
    use atomos_modules::systemd::exposure::{Reading, exposure_read, said};
    // And a pool, for ZFS's event daemon, and Bluetooth, for BlueZ.
    let image = common::build_on(
        PROJECT,
        &format!(
            "{}pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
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
    for unit in [
        "NetworkManager.service",
        "wpa_supplicant.service",
        "bluetooth.service",
        "smartmontools.service",
        "zfs-zed.service",
    ] {
        // What Debian's unit and the drop-in over it derive, as `--offline`
        // reads them: the ceiling as the build writes it where the package's
        // unit is unpacked, which the running machine's reading leaves as it
        // is wherever the drop-in implies mounts of its own.
        let debian = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/units/{unit}")),
        )
        .expect("Debian's unit");
        let ceiling = exposure_read(&[&debian, &written(unit)], Reading::Offline).0;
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
        let (just_under, _, _) = analysed(hardened.path(), unit, ceiling.saturating_sub(1));
        assert!(
            ceiling == 0 || !just_under,
            "{unit} scores under the ceiling it derives, {ceiling}: {score}"
        );
        eprintln!("{unit}: {bare_score} / {score}");
    }
    // Each network's Kea, and the resolver, in a unit of atomos's own in
    // place of Debian's, which is far over the ceiling.
    for (debian, unit, file) in [
        (
            "kea-dhcp4-server.service",
            "atomos-kea@private.service",
            "atomos-kea@private.service",
        ),
        ("unbound.service", "unbound.service", "unbound.service"),
    ] {
        let own = text(&image, &format!("/etc/systemd/system/{file}"));
        let ceiling = said(&own).expect("a ceiling").0;
        let shipped = tree(debian, None);
        let (bare_passes, bare_score, _) = analysed(shipped.path(), debian, ceiling);
        assert!(
            !bare_passes,
            "Debian's {debian} alone is under the ceiling: {bare_score}"
        );
        let own_tree = tempfile::Builder::new()
            .prefix("atomos-hardened-own-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let path = own_tree.path().join(format!("etc/systemd/system/{file}"));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, &own).expect("written");
        let (passes, score, said) = analysed(own_tree.path(), unit, ceiling);
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(passes, "{unit} is over its ceiling of {ceiling}: {score}");
        eprintln!("{unit}: {bare_score} / {score}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings() {
    // Decision 0220, D-20261223-0822: PipeWire's three programs, each a
    // unit of the system's manager run as the person, scored as the
    // machine's manager reads it -- each at the ceiling its unit says, where
    // upstream's unit of the same program, read as a unit of the system's,
    // is over it, so that a unit written without its confinement fails. And
    // the realtime limit of 0 in place of `RestrictRealtime=yes` (the
    // coordinator's ruling of 2026-12-30) moves the score by that one check
    // and no other: scored again with the filter in the limit's place, every
    // line of the assessment is the same but that check's and the sum's.
    use atomos_config::media::SOUND_UNITS;
    use atomos_modules::systemd::exposure::said;

    let source = "hardware: [audio]\nusers:\n  - name: ada\n    service: false\n";
    let image = common::build(source, &Nothing);
    let config = common::on("", source);
    let uid = atomos_config::accounts::id(
        config
            .users
            .iter()
            .find(|user| user.name.value == "ada")
            .expect("ada is a person of the machine"),
    );
    for (service, unit) in SOUND_UNITS
        .map(atomos_peer::unit::SessionService::word)
        .into_iter()
        .zip(atomos_config::media::sound_units(uid))
    {
        let written = text(&image, &format!("/etc/systemd/system/{unit}"));
        let ceiling = said(&written).expect("a ceiling").0;
        let shipped = tree(service, None);
        let (bare_passes, bare_score, _) = analysed(shipped.path(), service, ceiling);
        let scored = |text: &str| {
            let own = tempfile::Builder::new()
                .prefix("atomos-hardened-sound-")
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
            let path = own.path().join(format!("etc/systemd/system/{unit}"));
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(&path, text).expect("written");
            analysed(own.path(), &unit, ceiling)
        };
        let (passes, score, said) = scored(&written);
        eprintln!("{unit}: {bare_score} / {score}");
        assert!(written.contains("\nLimitRTPRIO=0\n"), "{written}");
        let filtered = written.replace("\nLimitRTPRIO=0\n", "\nRestrictRealtime=yes\n");
        let (_, filtered_score, filtered_said) = scored(&filtered);
        // The assessment's lines are sorted by what each check adds, so
        // they are compared as sets: the lines of the one not in the other.
        let lines = |text: &str| -> std::collections::BTreeSet<String> {
            text.lines().map(str::to_owned).collect()
        };
        let (limited, with_filter) = (lines(&said), lines(&filtered_said));
        // The check's line of each, and the sum's where its tenth moved.
        let moved: Vec<&String> = limited.symmetric_difference(&with_filter).collect();
        assert!(
            matches!(moved.len(), 2 | 4)
                && moved
                    .iter()
                    .filter(|line| line.contains("RestrictRealtime="))
                    .count()
                    == 2
                && moved.iter().all(|line| {
                    line.contains("RestrictRealtime=") || line.contains("Overall exposure level")
                }),
            "{unit}: the limit in the filter's place moved more than its check: {moved:?}"
        );
        eprintln!("{unit}: with RestrictRealtime=yes {filtered_score}; with LimitRTPRIO=0 {score}");
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(
            !bare_passes,
            "upstream's {service} alone is under the ceiling: {bare_score}"
        );
        assert!(
            passes,
            "{unit} is over its ceiling of {ceiling}: {score}\n{said}"
        );
    }
}

/// A daemon that needs nothing, for the writer's own tests.
const QUIET: Daemon = Daemon {
    unit: "quiet.service",
    layer: Layer::Workload,
    tasks: None,
    because: &["it answers nobody."],
    families: &[AddressFamily::Unix],
    capabilities: &[],
    user: DaemonUser::Root(Root::HostKeyMaking),
    writes: &[],
    runtime: None,
    alone: Alone {
        runtime: false,
        state: false,
        withheld: false,
    },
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
        "SystemCallFilter=\nSystemCallFilter=@system-service memfd_secret\n",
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
    // A daemon that declares no ceiling of tasks is given none of its own.
    assert!(!written.contains("TasksMax"), "{written}");

    let mut image = common::image();
    harden(
        &mut image,
        &Daemon {
            devices: &["char-rtc rw"],
            system_calls: &["@clock"],
            lifted: &[("ProtectClock", "it keeps the clock")],
            capabilities: &[Capability::SetClock],
            runtime: Some("quiet"),
            alone: Alone {
                runtime: true,
                state: true,
                withheld: false,
            },
            state: Some("quiet"),
            configuration_mode: Some(0o2750),
            tasks: Some(1),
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
        // Its own alone to enter, where it holds a secret.
        "RuntimeDirectoryPreserve=yes\nRuntimeDirectoryMode=0700\n",
        // And one that outlives it, its account's, and its own alone to
        // enter as well.
        "StateDirectory=quiet\nStateDirectoryMode=0700\n",
        // Its configuration directory's mode as its package has it, in the
        // four digits systemd reads.
        "ConfigurationDirectoryMode=2750\n",
        // The ceiling of tasks it declares -- bluetoothd's one -- with room
        // for the helper systemd's executor forks beside itself while it
        // sets up the state directory (measured 2026-12-27: at one, every
        // start failed with EAGAIN before bluetoothd ran); the build sums
        // it over the workload's units against its bound.
        "TasksMax=2\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("ProtectClock=yes"), "{written}");
    assert!(!written.contains("PrivateDevices"), "{written}");
    assert!(
        written.contains(
            "SystemCallFilter=@clock\nSystemCallFilter=~shmat shmget\n\
             NoExecPaths=/ /dev /tmp /var/tmp\nExecPaths=/usr\n"
        ),
        "{written}"
    );
    assert!(
        written.contains("\nNoExecPaths=%t/quiet %S/quiet\n"),
        "{written}"
    );

    // What holds write-xor-execute goes with the directive where a daemon
    // has it lifted (REQ-SEC-37).
    let mut image = common::image();
    harden(
        &mut image,
        &Daemon {
            lifted: &[("MemoryDenyWriteExecute", "it compiles while it runs")],
            ..QUIET
        },
    )
    .expect("hardened");
    let written = quiet_drop_in(&image);
    for closure in ["~shmat shmget", "ExecPaths=", "MemoryDenyWriteExecute="] {
        assert!(!written.contains(closure), "{closure} in:\n{written}");
    }
}

/// Verifies: REQ-BOOT-215. Technique: decision-table. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_daemon_s_ceiling_of_tasks_holds_what_its_start_holds() {
    // Its program's tasks where its start holds no more; the executor and
    // its helper for a state directory the drop-in gives it; and with PAM's
    // process beside them, as its package's unit says `PAMName=` -- the
    // drop-in's settings read over the package's.
    let ceiling = |packaged: Option<&str>, state: Option<&'static str>, tasks: u32| {
        let mut image = common::image();
        if let Some(unit) = packaged {
            image
                .undergo(
                    &[],
                    vec![(
                        "usr/lib/systemd/system/quiet.service".to_owned(),
                        atomos_modulekit::rootfs::Entry::file(unit, 0o644),
                    )],
                )
                .expect("the package's unit");
        }
        harden(
            &mut image,
            &Daemon {
                state,
                tasks: Some(tasks),
                ..QUIET
            },
        )
        .expect("hardened");
        let written = quiet_drop_in(&image);
        written
            .lines()
            .find_map(|line| line.strip_prefix("TasksMax="))
            .map_or_else(|| panic!("no TasksMax= in:\n{written}"), str::to_owned)
    };
    assert_eq!(ceiling(None, None, 1), "1");
    assert_eq!(ceiling(None, Some("quiet"), 1), "2");
    assert_eq!(ceiling(None, Some("quiet"), 5), "5");
    let session = "[Service]\nExecStart=/usr/bin/quiet\nPAMName=login\n";
    assert_eq!(ceiling(Some(session), Some("quiet"), 1), "3");
    let emptied = "[Service]\nExecStart=/usr/bin/quiet\nStateDirectory=quiet\n";
    assert_eq!(ceiling(Some(emptied), None, 1), "2");
    // The package's unit read as systemd and the build's check read it
    // (atomos_unit_file): spaces about the equals sign, a line
    // continued, and a setting of another section, which is none of the
    // service's.
    let spaced = "[Service]\nExecStart=/usr/bin/quiet\nStateDirectory = quiet\n";
    assert_eq!(ceiling(Some(spaced), None, 1), "2");
    let continued = "[Service]\nExecStart=/usr/bin/quiet \\\n  --quiet\nRuntimeDirectory=quiet\n";
    assert_eq!(ceiling(Some(continued), None, 1), "2");
    let elsewhere = "[Unit]\nStateDirectory=quiet\n[Service]\nExecStart=/usr/bin/quiet\n";
    assert_eq!(ceiling(Some(elsewhere), None, 1), "1");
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
                alone: Alone {
                    runtime: false,
                    state: false,
                    withheld: false,
                },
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

/// Verifies: M4.346 -- a daemon freed of `MemoryDenyWriteExecute` is
/// refused where it is not granted the memory protection key that guards
/// what it compiles, and where it is freed of the system-call filter too,
/// which is the container host's case and no package's daemon's.
/// Technique: equivalence partitioning over the key granted or not and the
/// filter kept or lifted. Oracle: specification -- roadmap M4.346's row:
/// a daemon that lifts `MemoryDenyWriteExecute` without `@pkey`, or lifts
/// `SystemCallFilter` with it, is refused. Escape: ESC-77.
#[test]
fn a_daemon_that_may_compile_is_refused_without_the_key_or_the_filter() {
    for (refused, why) in [
        (
            Daemon {
                lifted: &[("MemoryDenyWriteExecute", "it compiles")],
                ..QUIET
            },
            "without @pkey",
        ),
        (
            Daemon {
                lifted: &[
                    ("MemoryDenyWriteExecute", "it compiles"),
                    ("SystemCallFilter", "its own"),
                ],
                system_calls: &["@pkey"],
                ..QUIET
            },
            "lifts MemoryDenyWriteExecute and SystemCallFilter both",
        ),
    ] {
        let said = atomos_error::said(&harden(&mut common::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

/// Verifies: M4.346 -- a daemon freed of `MemoryDenyWriteExecute` is
/// granted the memory protection key that guards what it compiles: it is
/// hardened with `@pkey` beside the baseline's filter, and refused without
/// it, or freed of the filter too (the refusals above). Technique:
/// equivalence partitioning over the key granted or not. Oracle: systemd
/// 263's `@system-service`, which holds no call of `@pkey`, and
/// systemd.exec(5): the assignments of `SystemCallFilter=` after the first
/// add to its allow list. Escape: ESC-77.
#[test]
fn a_daemon_that_may_compile_keeps_the_key_its_code_is_guarded_by() {
    let mut image = common::image();
    harden(
        &mut image,
        &Daemon {
            lifted: &[("MemoryDenyWriteExecute", "it compiles")],
            system_calls: &["@pkey"],
            ..QUIET
        },
    )
    .expect("hardened");
    let written = quiet_drop_in(&image);
    assert!(!written.contains("MemoryDenyWriteExecute="), "{written}");
    let filters: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("SystemCallFilter="))
        .collect();
    assert_eq!(
        filters,
        [
            "SystemCallFilter=",
            "SystemCallFilter=@system-service memfd_secret",
            "SystemCallFilter=@pkey"
        ],
        "{written}"
    );
}

/// Requirement: a daemon runs as an account of its own, told it and
/// handed the capabilities its hardening keeps in the drop-in its ceiling
/// is derived from (decision 0243, point 9), or as root for one of the
/// closed list's cases of a package's daemon, said in the drop-in, whose
/// sockets its case says why it opens (section 12b). Technique: equivalence
/// partitioning -- an account, a case, and the cases whose sockets reach
/// netlink and the network. Oracle: systemd.exec(5)'s `User=` and
/// `AmbientCapabilities=`; CONTRIBUTING section 12b.
#[test]
fn a_directory_its_own_alone_is_refused_where_the_daemon_names_none() {
    for (refused, why) in [
        // A secret's directory asked of a daemon that has none.
        (
            Daemon {
                runtime: None,
                alone: Alone {
                    runtime: true,
                    state: false,
                    withheld: false,
                },
                ..QUIET
            },
            "root's alone, a directory under /run it names none of",
        ),
        // And a kept directory its own alone, of a daemon that keeps none.
        (
            Daemon {
                state: None,
                alone: Alone {
                    runtime: false,
                    state: true,
                    withheld: false,
                },
                ..QUIET
            },
            "its own alone, a directory it keeps it names none of",
        ),
    ] {
        let said = atomos_error::said(&harden(&mut common::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_daemon_runs_as_its_account_or_as_root_for_a_case_that_argues_its_sockets() {
    let drop_in = |image: &Rootfs| {
        String::from_utf8(
            image
                .read("/etc/systemd/system/quiet.service.d/90-atomos-hardening.conf")
                .expect("the drop-in")
                .to_vec(),
        )
        .expect("text")
    };
    let mut image = common::image();
    let networked = Daemon {
        capabilities: &[
            Capability::RawSocket,
            Capability::ManageNetwork,
            Capability::RawSocket,
        ],
        user: DaemonUser::Account("quiet-daemon"),
        ..QUIET
    };
    harden(&mut image, &networked).expect("its hardening");
    let written = drop_in(&image);
    // In the drop-in its ceiling is derived from: the user is what the
    // score's heaviest check reads.
    assert!(
        written.contains(
            "\nCapabilityBoundingSet=\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n\
             User=quiet-daemon\nAmbientCapabilities=\n\
             AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"
        ),
        "{written}"
    );
    // Root's, for its case: said why, its walls ending with what it may
    // write, no capability handed over.
    harden(&mut image, &QUIET).expect("its hardening");
    let root = drop_in(&image);
    assert!(
        root.contains(&format!(
            "\nCapabilityBoundingSet=\nCapabilityBoundingSet=\n# As root (\u{a7}12b): this daemon \
             {}.\nReadWritePaths=\n",
            Root::HostKeyMaking.because()
        )),
        "{root}"
    );
    // Each case's sockets as it argues them: netlink where it hears the
    // kernel, the network where it reaches it.
    for (case, families) in [
        (
            Root::PoolEvents,
            &[AddressFamily::Unix, AddressFamily::Netlink][..],
        ),
        (
            Root::NetworkManager,
            &[
                AddressFamily::Unix,
                AddressFamily::Netlink,
                AddressFamily::Inet,
                AddressFamily::Packet,
            ][..],
        ),
    ] {
        let daemon = Daemon {
            user: DaemonUser::Root(case),
            families,
            ..QUIET
        };
        harden(&mut common::image(), &daemon)
            .unwrap_or_else(|error| panic!("{case:?}: {}", atomos_error::said(&error)));
    }
}

/// Requirement: what a daemon cannot run as is refused, naming why: a name
/// no account of its own takes -- `root` among them, which is a case --, a
/// case of a unit atomos writes, and a case that does not argue a socket the
/// daemon may open (section 12b). Technique: equivalence partitioning over
/// each kind of refusal. Oracle: CONTRIBUTING section 12b.
#[test]
fn a_daemon_s_account_or_case_that_cannot_run_it_is_refused() {
    for (user, families, named) in [
        // Names no account of its own takes.
        (
            DaemonUser::Account(""),
            &[AddressFamily::Unix][..],
            "\"\" is not the name",
        ),
        (
            DaemonUser::Account("Quiet Daemon"),
            &[AddressFamily::Unix][..],
            "\"Quiet Daemon\" is not the name",
        ),
        (
            DaemonUser::Account("quiet\nUser=root"),
            &[AddressFamily::Unix][..],
            "is not the name",
        ),
        (
            DaemonUser::Account("root"),
            &[AddressFamily::Unix][..],
            "\"root\" is not the name of an account of its own",
        ),
        // A case of a unit atomos writes.
        (
            DaemonUser::Root(Root::Storage),
            &[AddressFamily::Unix][..],
            "Storage is a case of a unit atomos writes",
        ),
        // A case that argues no network, or no netlink.
        (
            DaemonUser::Root(Root::DiskHealth),
            &[AddressFamily::Unix, AddressFamily::Inet][..],
            "for DiskHealth and may open AF_INET",
        ),
        (
            DaemonUser::Root(Root::HostKeyMaking),
            &[AddressFamily::Unix, AddressFamily::Netlink][..],
            "for HostKeyMaking and may open AF_NETLINK",
        ),
    ] {
        let daemon = Daemon {
            user,
            families,
            ..QUIET
        };
        let said = atomos_error::said(&harden(&mut common::image(), &daemon).expect_err("refused"));
        assert!(said.contains(named), "{named}: {said}");
    }
}

/// The units of `image` whose supplementary groups name `group`, by their
/// paths: the services that reach what its members may.
fn members_of(image: &Rootfs, group: &str) -> Vec<String> {
    use atomos_modulekit::rootfs::Content;
    image
        .entries()
        .iter()
        .filter(|(path, _)| path.starts_with("etc/systemd/system/") && path.ends_with(".service"))
        // The units' files, not the links that enable them.
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(unit) => Some((path, String::from_utf8_lossy(unit))),
            _ => None,
        })
        .filter(|(_, unit)| {
            unit.lines()
                .filter_map(|line| line.strip_prefix("SupplementaryGroups="))
                .any(|groups| groups.split(' ').any(|named| named == group))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// The accounts of an oracle's namespace laid in `at`'s `etc`: `account`,
/// as Debian's package makes it, a member of its group and a stranger,
/// each beside the machine's own -- an entry of the machine's of the same
/// name or number left out, so that none shadows them; and `at` open to
/// each of them.
fn accounts_beside_the_machine_s(at: &std::path::Path, account: &str) {
    let ours = [account, "member", "stranger", "4101", "4102", "4103"];
    for (file, added) in [
        (
            "passwd",
            format!(
                "{account}:x:4101:4101::/nonexistent:/usr/sbin/nologin\n\
                 member:x:4102:4102::/nonexistent:/usr/sbin/nologin\n\
                 stranger:x:4103:4103::/nonexistent:/usr/sbin/nologin\n"
            ),
        ),
        (
            "group",
            format!("{account}:x:4101:\nmember:x:4102:\nstranger:x:4103:\n"),
        ),
    ] {
        let machine = std::fs::read_to_string(format!("/etc/{file}"))
            .expect("the machine's")
            .lines()
            .filter(|entry| {
                let mut fields = entry.split(':');
                let (name, number) = (fields.next(), fields.nth(1));
                ![name, number]
                    .into_iter()
                    .flatten()
                    .any(|field| ours.contains(&field))
            })
            .fold(String::new(), |mut kept, entry| {
                kept.push_str(entry);
                kept.push('\n');
                kept
            });
        std::fs::write(at.join("etc").join(file), format!("{machine}{added}")).expect("written");
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own scratch root to the oracle's accounts"
    )]
    std::fs::set_permissions(
        at,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .expect("its mode");
}

/// Requirement: the units that drive the resolver reach its control socket
/// as members of its group, and nobody else does, however often it is
/// reloaded -- with Unbound run as its unit says: its own account from its
/// first instruction, its capabilities, no new privileges, its address
/// families, its mask and its runtime directory (Q-091, the owner,
/// 2026-12-23 07:20). Technique: state transition -- started, asked, reloaded as its unit reloads it,
/// asked again -- with a stranger beside each member. Oracle: Unbound's
/// own control protocol answering, and the socket's owner and mode as
/// the kernel says them (measurement 0225).
#[test]
#[ignore = "an oracle: needs the pinned unbound and unbound-control, bwrap, setpriv and unshare with subordinate IDs, and the mechanism stage runs it"]
fn a_member_of_the_resolver_s_group_reaches_its_socket_as_its_unit_starts_and_reloads_it() {
    use common::oracle::{contained_with_accounts, laid_out, scratch};
    let built = common::built_assembled(common::router_of(false));
    let unit = text(&built.image, &resolver_unit_file());
    let said = common::units::directives(&unit);
    let directive = |name: &str| {
        said.get(name)
            .unwrap_or_else(|| panic!("{name} in:\n{unit}"))
            .clone()
    };
    // The members, as the units that drive it say them: each one's
    // supplementary groups name the resolver's account.
    let account = directive("User");
    assert_eq!(
        members_of(&built.image, &account),
        [format!(
            "etc/systemd/system/{}.service",
            atomos_modules::kea::NAMING
        )],
        "the units in the resolver's group"
    );
    let capabilities = |name: &str| {
        directive(name)
            .split(' ')
            .map(|capability| format!("+{}", capability.trim_start_matches("CAP_").to_lowercase()))
            .collect::<Vec<_>>()
            .join(",")
    };
    let (ambient, bounding) = (
        capabilities("AmbientCapabilities"),
        capabilities("CapabilityBoundingSet"),
    );
    assert_eq!(
        [ambient.as_str(), bounding.as_str()],
        ["+net_bind_service"; 2],
        "binding port 53, and nothing more"
    );
    assert_eq!(directive("NoNewPrivileges"), "yes", "{unit}");

    let temporary = scratch("atomos-resolver-group-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/"], at);
    accounts_beside_the_machine_s(at, &account);
    // Its reload, atomos's own program, where the image carries it: built
    // from this checkout as the oracle starts.
    let reload = directive("ExecReload");
    assert_eq!(reload, atomos_programs::UNBOUND_RELOAD.path, "{unit}");
    reload_laid(at, &reload);
    let confined =
        common::units::confined(&built.image, &resolver_unit_file(), &at.join("unbound.bpf"));
    // As its unit says: its account, its capabilities ambient and its
    // bounding set, no new privileges, its address families, its mask, and
    // its runtime directory made as systemd makes it. The rest of its
    // sandbox -- the file system read-only, its own /dev, no namespaces --
    // is the running machine's to show (stage 3).
    let as_its_unit = format!(
        "{confined} setpriv --reuid={account} --regid={account} --init-groups \
         --inh-caps={ambient} --ambient-caps={ambient} \
         --bounding-set=-all,{bounding} --no-new-privs"
    );
    let script = format!(
        "mount -t tmpfs tmpfs /run && ip link set lo up\n\
         install -d -o {account} -g {account} -m {mode} {runtime}\n\
         umask {umask}\n\
         {as_its_unit} {start} > /run/resolver.log 2>&1 & resolver=$!\n\
         i=0; until [ -S /run/unbound/control ]; do i=$((i + 1)); [ $i -lt 100 ] || \
         {{ cat /run/resolver.log; exit 1; }}; sleep 0.1; done\n\
         asked() {{ for who in 'member --groups={account}' 'stranger --clear-groups'; do set -- $who; \
         if setpriv --reuid=$1 --regid=$1 $2 unbound-control status > /dev/null 2>&1; then echo \
         \"$state $1=answered\"; else echo \"$state $1=refused\"; fi; done; echo \"$state \
         socket=$(stat -c '%a %U:%G' /run/unbound/control)\"; }}\n\
         state=started; asked\n\
         r=0; {as_its_unit} {reload} 2> /run/reload.log || r=$?; echo \"reload=$r\"\n\
         cat /run/reload.log\n\
         state=reloaded; asked\n\
         kill $resolver; wait $resolver || :\n\
         cat /run/resolver.log",
        mode = directive("RuntimeDirectoryMode"),
        // Each directory it names, beneath /run as systemd makes them.
        runtime = directive("RuntimeDirectory")
            .split_whitespace()
            .map(|directory| format!("/run/{directory}"))
            .collect::<Vec<_>>()
            .join(" "),
        umask = directive("UMask"),
        start = directive("ExecStart"),
    );
    let (ran, out) = contained_with_accounts(&[at], &script);
    assert!(ran, "{out}");
    let states: Vec<&str> = out
        .lines()
        .filter(|line| {
            line.starts_with("started ")
                || line.starts_with("reloaded ")
                || line.starts_with("reload=")
        })
        .collect();
    assert_eq!(
        states,
        [
            "started member=answered",
            "started stranger=refused",
            "started socket=660 unbound:unbound",
            // Done once Unbound answered again with the configuration read
            // anew, as its own account, reaching the socket as a member.
            "reload=0",
            "reloaded member=answered",
            "reloaded stranger=refused",
            "reloaded socket=660 unbound:unbound",
        ],
        "{out}"
    );
}

/// atomos's reload of the resolver, built from this checkout, laid in the
/// root `at` at `reload`, where its unit runs it.
fn reload_laid(at: &std::path::Path, reload: &str) {
    let built = atomos_testkit::workspace::program(
        atomos_programs::UNBOUND_RELOAD.package,
        atomos_programs::UNBOUND_RELOAD.name,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    let laid = at.join(reload.trim_start_matches('/'));
    std::fs::create_dir_all(laid.parent().expect("beneath the root")).expect("a directory");
    std::fs::copy(&built, &laid).expect("the program laid");
}

/// Requirement: the resolver's unit is one systemd reads whole -- every
/// directive known, every value read, its programs there (§7). Technique:
/// the one shape it has -- the same unit over TLS and in the clear, since
/// the TLS its OpenSSL speaks is the machine's file's and no unit's -- of a
/// resolver over TLS. Oracle: `systemd-analyze verify`, the programs the build machine's
/// `env`, as Unbound is not on it and verify asks that they are there.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_resolver_s_unit() {
    let image = common::build_on(
        &format!("{PROJECT}  - name: uplink\n    internet: exposed\n"),
        &format!(
            "{GATEWAY}  - network: uplink\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: uplink\n"
        )
        .replace("hardware: [wifi]\n", ""),
        &Nothing,
    );
    let unit = text(&image, &resolver_unit_file());
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-verify-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let file = temporary.path().join("unbound.service");
    std::fs::write(
        &file,
        unit.replace("=/usr/sbin/unbound -d", "=/usr/bin/env -d")
            .replace("=/usr/lib/atomos/atomos-unbound-reload", "=/usr/bin/env"),
    )
    .expect("the unit");
    let argv = atomos_testkit::systemd::verify(&[&file]);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.trim().is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}

/// Requirement: the resolver's service of DNS over TLS (Q-634) is one
/// systemd reads whole, its socket beside it, and scores at the ceiling the
/// unit says, which its walls derive, and it never makes
/// the resolver wait for the keyring (decision 0152 §7). Technique: the
/// gateway that serves its network over TLS, one representative. Oracle:
/// the pinned `systemd-analyze` -- `verify`, its program a program of the
/// build machine's, which it asks to be there, and `security --offline`.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_and_scores_the_resolver_s_service_of_dns_over_tls() {
    use atomos_modules::systemd::exposure::said;
    use atomos_modules::unbound::FRONT_UNIT;
    let image = common::build_on(
        PROJECT,
        &GATEWAY.replace("hardware: [wifi]\n", ""),
        &Nothing,
    );
    let resolver = text(&image, &resolver_unit_file());
    assert!(
        !resolver.contains("keyring") && !resolver.contains("LoadCredential="),
        "the resolver waits for nothing of the keyring's:\n{resolver}"
    );
    let unit = text(&image, &format!("/etc/systemd/system/{FRONT_UNIT}"));
    let socket_name = FRONT_UNIT.replace(".service", ".socket");
    let socket = text(&image, &format!("/etc/systemd/system/{socket_name}"));
    let ceiling = said(&unit).expect("a ceiling").0;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-tls-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(units.join(FRONT_UNIT), &unit).expect("the unit");
    let (passes, score, said) = analysed(root, FRONT_UNIT, ceiling);
    assert!(
        !said.contains("System call deny list defined"),
        "{FRONT_UNIT} runs on a deny list:\n{said}"
    );
    assert!(
        passes,
        "{FRONT_UNIT} is over its ceiling of {ceiling}: {score}"
    );
    let file = temporary.path().join(FRONT_UNIT);
    std::fs::write(
        &file,
        unit.replace(
            &format!("ExecStart={}", atomos_programs::RESOLVER_TLS.path),
            "ExecStart=/usr/bin/env",
        ),
    )
    .expect("the unit");
    let socket_file = temporary.path().join(&socket_name);
    std::fs::write(&socket_file, &socket).expect("the socket");
    // The keyring's unit it requires, a stand-in: what verify reads of it is
    // that it is there.
    let keyring = temporary
        .path()
        .join(atomos_config::schema::vault::KEYRING_UNIT);
    std::fs::write(&keyring, "[Service]\nExecStart=/usr/bin/env\n").expect("the stand-in");
    // And the one loader of the enforced profiles it wants and starts
    // after, its profile being enforced: a stand-in too.
    let loader = temporary
        .path()
        .join(atomos_config::expectations::profiles_loader_unit());
    std::fs::write(&loader, "[Service]\nExecStart=/usr/bin/env\n").expect("the stand-in");
    let argv = atomos_testkit::systemd::verify(&[&file, &socket_file, &keyring, &loader]);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.trim().is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}

/// Verifies: REQ-SEC-37. Technique: example, the claim's own program.
/// Oracle: the unit writer -- the places the write-xor-execute claim's
/// unit makes unexecutable are those the writer names for a program
/// granted the same directories, `%S` and `%t` as the system's manager
/// reads them, which a transient unit takes resolved.
#[test]
fn the_places_the_write_xor_execute_claim_closes_are_those_the_unit_writer_names() {
    use atomos_config::expectations::{self, Check};
    use atomos_modules::systemd::Service;
    use atomos_program_manifest::{Directories, Network, ProgramManifest};

    let name = "atomos-write-execute";
    let program = ProgramManifest {
        network: Network::Unix,
        directories: Directories {
            state: vec![name.to_owned()],
            runtime: vec![name.to_owned()],
            ..Directories::default()
        },
        ..ProgramManifest::new(name, "Writes code where it may").running(&["/usr/bin/true"])
    };
    let unit = common::units::unit_of(&Service::declared(program));
    let places = common::units::values_of(&unit, "NoExecPaths");
    let written = places
        .last()
        .expect("the places the unit writes")
        .replace("%S", "/var/lib")
        .replace("%t", "/run");
    // A machine of a network, as every image claims the rows.
    let claims = expectations::derive(&common::on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    ));
    for way in ["state", "runtime"] {
        let id = format!("hardening:write_xor_execute/{way}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .expect("the claim is derived");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{id} runs the act");
        };
        assert!(
            argv.contains(&format!("--property=NoExecPaths={written}")),
            "{id}: {argv:?} against {written}"
        );
    }
}

// Requirement: REQ-SEC-37 (amended): every place a unit is granted to
// write is mapped executable nowhere, and a program it runs outside `/usr`
// is executable as itself alone. Technique: one service with each grant
// systemd makes a mount of -- a state and a runtime directory, a writable
// path -- and a program at an operator's path, against one with none.
// Oracle: systemd.exec(5), `NoExecPaths=` and `ExecPaths=` nested, and the
// measurement on atomos-build10, 2026-12-31 (each place named stayed
// writable and refused a mapping executable).
#[test]
fn every_place_a_unit_writes_is_unexecutable_and_a_program_outside_usr_runs_as_itself() {
    use atomos_modules::systemd::Service;
    use atomos_program_manifest::{ProgramManifest, User};

    use common::units::{plain, plain_service, unit_of};

    let mut granted = ProgramManifest {
        writable: vec!["/srv/data".to_owned()],
        start: vec!["/srv/tools/serve".to_owned(), "--now".to_owned()],
        // Through Debian's link, inside `/usr`.
        reload: vec!["/bin/kill".to_owned()],
        // Said once, however often it runs.
        start_before: vec![vec!["/srv/tools/serve".to_owned(), "--check".to_owned()]],
        start_after: vec![vec!["/opt/check".to_owned()]],
        user: User::Fixed("keeper".to_owned()),
        ..plain()
    };
    granted.directories.state = vec!["keeper".to_owned()];
    granted.directories.runtime = vec!["keeper".to_owned()];
    let text = unit_of(&Service::declared(granted));
    assert!(
        text.contains(
            "\nExecPaths=/srv/tools/serve /opt/check\nNoExecPaths=%S/keeper %t/keeper /srv/data\n"
        ),
        "{text}"
    );
    let plain = unit_of(&plain_service());
    assert_eq!(plain.matches("NoExecPaths=").count(), 1, "{plain}");
    assert_eq!(plain.matches("ExecPaths=/usr\n").count(), 1, "{plain}");
}
