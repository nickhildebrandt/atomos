// SPDX-License-Identifier: Apache-2.0

//! The power service on every machine, whatever its image (decision 0202,
//! Q-631, roadmap M12.104): its two units as the build writes them, the
//! same bytes on a machine with nothing else, a kiosk, a router and a
//! desktop session's machine, the program carried on each, and systemd's
//! own reading and scoring of the units.

mod common;

use common::files::text;
use common::sandboxes::Recording;
use common::{build, built, built_example};

/// The power service's units and the links that enable them, as paths of
/// the image without their leading `/`.
const UNITS: [&str; 4] = [
    "etc/systemd/system/atomos-power.service",
    "etc/systemd/system/atomos-power.socket",
    "etc/systemd/system/multi-user.target.wants/atomos-power.service",
    "etc/systemd/system/sockets.target.wants/atomos-power.socket",
];

/// A build of one image, in process, as `common::built` builds one.
type Building = fn() -> common::Built;

/// A desktop session for Ada.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\n";

/// Requirement: decision 0202, roadmap M12.50 and M12.104 -- the power
/// service is laid on a machine of no declaration at all, socket-activated:
/// systemd listens on its Varlink socket, a stream socket everybody may
/// connect to, from `sockets.target` on, and hands it to the service as its
/// standard input; the service is started at boot all the same, watched by
/// systemd's watchdog, as root without a capability in a PID namespace of
/// its own, stopped by the `SIGTERM` its program handles, local sockets and
/// netlink alone, of `/sys` the knobs its rows
/// write alone writable, and named after no unit of a desktop's; and
/// decision 0327 -- it reaches systemd's manager over the system bus and
/// its unit says why, in a user namespace of its own, and of `/run` it sees
/// one of its own: the notify socket, the bus's directory and logind's
/// records, read-only, never the manager's private socket. Technique:
/// specification-based, each directive read from the unit the build
/// writes. Oracle: systemd.socket(5), systemd.exec(5), systemd.service(5),
/// decision 0202's list of knobs (`atomos_power::machine`), decision
/// 0327's table, and the places the program reads logind's records at
/// (`atomos_power::program::Places::machine`).
#[test]
fn a_machine_of_no_declaration_has_the_power_service_asking_the_manager_over_the_bus() {
    let image = build("", &Recording::default());
    let socket = text(&image, "/etc/systemd/system/atomos-power.socket");
    assert!(
        socket.ends_with(
            "[Socket]\nListenStream=/run/atomos-power/de.ts13.atomos.Power\nSocketMode=0666\n\
             DirectoryMode=0755\nAccept=no\n\n[Install]\nWantedBy=sockets.target\n"
        ),
        "{socket}"
    );
    // One place: the program's, the claim's, and what the Settings and the
    // settings daemon connect to.
    assert_eq!(
        atomos_power::program::SOCKET,
        atomos_config::expectations::POWER_SOCKET
    );
    assert!(image.exists("/etc/systemd/system/sockets.target.wants/atomos-power.socket"));
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-power.service"));
    let unit = text(&image, "/etc/systemd/system/atomos-power.service");
    assert!(
        unit.contains(
            "[Unit]\nDescription=The power profiles and the empty battery's power-off\n\
             StartLimitIntervalSec=235s\nStartLimitBurst=5\n\
             Requires=atomos-power.socket\nAfter=atomos-power.socket\n\n[Service]\n"
        ),
        "ordered after its socket alone, its tries' start limit before: {unit}"
    );
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-power\n",
        "Type=notify\n",
        "Restart=on-failure\n",
        // Hung, it is killed at once: as the first of its own PID
        // namespace it would be given no SIGABRT.
        "WatchdogSec=120s\nWatchdogSignal=SIGKILL\n",
        // A start that hangs is killed at its try's timeout, and tried
        // five times (the brief sessionhang, CONTRIBUTING §11d).
        "TimeoutStartSec=30s\nTimeoutStartFailureMode=kill\n",
        "TimeoutStopSec=5s\n",
        "StandardInput=socket\n",
        "User=root\nGroup=root\n\
         X-AtomosManagerByBus=it starts poweroff.target (StartUnit, replace-irreversibly) at an \
         empty battery, over the system bus\n\
         PrivateUsers=yes\nPrivatePIDs=yes\n",
        // A /run of its own, in which the manager's private socket is not.
        "TemporaryFileSystem=/run\n",
        "BindReadOnlyPaths=/run/systemd/notify\nBindReadOnlyPaths=/run/dbus\n\
         BindReadOnlyPaths=/run/systemd/sessions\nBindReadOnlyPaths=/run/systemd/users\n",
        "CapabilityBoundingSet=\n",
        "PrivateDevices=yes\n",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        "ProtectKernelTunables=yes\n",
        "StateDirectory=atomos-power\n",
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        // The empty battery's guard looks after the machine: in the
        // agent's layer, under the base's floor, never in the workload a
        // kiosk or k3s fills (decision 0152).
        "Slice=base-agent.slice\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(
        unit.contains("# As root (\u{a7}12b): this unit writes the power profiles"),
        "{unit}"
    );
    // Stopped by systemd's SIGTERM, which its program reads from a signal
    // descriptor and ends at with status 0 -- the first of its own PID
    // namespace is given it for that -- never by SIGKILL; and why, for the
    // build's audit.
    assert!(!unit.contains("\nKillSignal="), "{unit}");
    assert!(
        unit.contains("\nX-AtomosStopAnswered=atomos-power blocks SIGTERM"),
        "{unit}"
    );
    // Shown of systemd's directory: the notify socket and logind's
    // records, each directory itself, where the program reads them.
    let shown: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("BindReadOnlyPaths="))
        .map(|path| path.trim_start_matches('-'))
        .filter(|path| path.starts_with("/run/systemd"))
        .collect();
    let peers = atomos_power::program::Places::machine().peers;
    assert_eq!(
        shown,
        [
            std::path::Path::new("/run/systemd/notify"),
            peers.sessions.as_path(),
            peers.users.as_path(),
        ]
        .map(|path| path.to_str().expect("a path of text"))
    );
    assert!(!unit.contains("BindPaths="), "{unit}");
    // Stopped by systemd's SIGTERM, which its program reads from a signal
    // descriptor and ends at with status 0 -- the first of its own PID
    // namespace is given it for that -- never by SIGKILL; and why, for the
    // build's audit.
    assert!(!unit.contains("\nKillSignal="), "{unit}");
    assert!(
        unit.contains("\nX-AtomosStopAnswered=atomos-power blocks SIGTERM"),
        "{unit}"
    );
    let writable: Vec<&str> = unit
        .lines()
        .find_map(|line| line.strip_prefix("ReadWritePaths="))
        .unwrap_or_else(|| panic!("no ReadWritePaths in {unit}"))
        .split(' ')
        .collect();
    // The program's own list, as it is: its tests hold every place a row
    // writes below one of them.
    assert_eq!(
        writable,
        atomos_power::machine::writable().collect::<Vec<_>>()
    );
}

/// Requirement: Q-631 and roadmap M12.104 -- power is managed by what the
/// hardware has, never by a machine's role: a kiosk, a router and a desktop
/// session's machine carry the power service as a machine of no
/// declaration does, its units the same bytes, laid by the sleep module
/// alone, and its program among what each image carries. Technique:
/// equivalence classes of image -- none, the kiosk example, the office's
/// gateway, a desktop session -- against the golden case of the first.
/// Oracle: the golden file `sleep/every-image`, and the program table's
/// path.
#[test]
fn every_image_carries_the_power_service_as_the_same_bytes() {
    let bare = built("");
    bare.golden("sleep", "sleep/every-image");
    let laid = bare.entries_at(&UNITS);
    let images: [(&str, Building); 4] = [
        ("a machine of no declaration", || built("")),
        ("a kiosk", || built_example("lobby/kiosk01.atomos.yaml")),
        ("a router", || built_example("office/gw01.atomos.yaml")),
        ("a desktop session's machine", || built(DESKTOP)),
    ];
    for (image, build) in images {
        let built = build();
        assert_eq!(built.entries_at(&UNITS), laid, "{image}");
        // Each written by the sleep module, the power service's part of
        // it, and by it alone.
        for path in UNITS {
            assert_eq!(built.writers_of(path), ["sleep"], "{image}: /{path}");
        }
        let registry = atomos_modules::registry().expect("it registers");
        let carried: Vec<&str> = registry
            .runs(&built.config)
            .iter()
            .map(|runs| runs.program.name)
            .collect();
        assert!(
            carried.contains(&atomos_programs::POWER.name),
            "{image}: {carried:?}"
        );
    }
}

/// Requirement: a desktop's session starts after the power service, so
/// that the boot's row is written before its first frame (roadmap M5.27,
/// M12.50) -- an order the session's unit states, since the power service
/// knows no desktop. Technique: specification-based, the session's unit
/// as the build writes it. Oracle: systemd.unit(5)'s `After=`.
#[test]
fn a_desktop_s_session_starts_after_the_power_service() {
    let image = build(DESKTOP, &Recording::default());
    let session = text(
        &image,
        &format!(
            "/etc/systemd/system/{}.service",
            atomos_modules::desktop::SESSION
        ),
    );
    let after: Vec<&str> = session
        .lines()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(|units| units.split(' '))
        .collect();
    assert!(
        after.contains(&format!("{}.service", atomos_modules::sleep::power::SERVICE).as_str()),
        "{session}"
    );
}

/// Requirement: what every image carries of atomos's own programs
/// (`atomos_programs::every_image`) is what the modules run on a machine of
/// no declaration, but the init the engine lays into every initramfs and
/// but the service that holds the way to sleep, which such a machine -- an
/// installation that may sleep -- runs beside them.
/// Technique: equivalence of the program table's base and the registry's
/// programs for the bare configuration. Oracle: the modules' own
/// declarations of the programs they run (`Module::runs`).
#[test]
fn the_programs_every_image_carries_are_what_the_modules_run_on_every_machine() {
    let registry = atomos_modules::registry().expect("it registers");
    let undeclared = common::alone("");
    let mut run: Vec<&str> = registry
        .runs(&undeclared)
        .iter()
        .map(|runs| runs.program.name)
        .collect();
    run.sort_unstable();
    let mut base: Vec<&str> = atomos_programs::every_image()
        .iter()
        .filter(|program| **program != &atomos_programs::INIT)
        .map(|program| program.name)
        .collect();
    // And the service that holds the way to sleep, which a machine of
    // hardware that may sleep runs beside them, as the bare configuration
    // is one (decision 0400).
    assert!(undeclared.holds_the_way_to_sleep());
    base.push(atomos_programs::RESIDENT.name);
    base.sort_unstable();
    assert_eq!(run, base);
}

/// The power service's two units as the build writes them, laid out under
/// a scratch directory's `etc/systemd/system` with the accounts, and the
/// program each starts: an empty executable file where the image has it.
fn power_units_laid_out() -> tempfile::TempDir {
    let image = build("", &Recording::default());
    let temporary = common::oracle::scratch("atomos-power-unit-");
    let root = temporary.path();
    common::oracle::laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    let program = root.join(&atomos_programs::POWER.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    atomos_testkit::executable::write(&program, b"", 0o755);
    temporary
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_power_service_s_unit_under_its_ceiling() {
    // Technique: an independent oracle -- systemd's own scoring of the unit
    // as the build writes it. Oracle: the ceiling the booted machine is
    // held to (`hardening:confined/atomos-power.service`).
    use atomos_config::expectations::{POWER_EXPOSURE, POWER_UNIT};
    let temporary = power_units_laid_out();
    let out = atomos_testkit::run::Run::new("systemd-analyze")
        .args([
            "security".to_owned(),
            "--offline=true".to_owned(),
            format!("--root={}", temporary.path().display()),
            format!("--threshold={POWER_EXPOSURE}"),
            POWER_UNIT.to_owned(),
        ])
        .env("LANG", "C")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(
        out.status.success(),
        "{POWER_UNIT} over {POWER_EXPOSURE}: {score}\n{said}"
    );
    eprintln!("{POWER_UNIT}: {score}");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_power_service_s_units() {
    // Technique: an independent oracle -- systemd's own verifier of the
    // two units as the build writes them, the socket's service found
    // beside it. Oracle: systemd-analyze verify, which says every flaw.
    let temporary = power_units_laid_out();
    let units = temporary.path().join("etc/systemd/system");
    // The verifier asks that the program the unit starts is there and runs:
    // the one laid in the scratch directory, by its path there.
    let service = units.join("atomos-power.service");
    let laid = temporary.path().join(&atomos_programs::POWER.path[1..]);
    let written = std::fs::read_to_string(&service).expect("read");
    std::fs::write(
        &service,
        written.replace(
            &format!("ExecStart={}", atomos_programs::POWER.path),
            &format!("ExecStart={}", laid.display()),
        ),
    )
    .expect("written");
    let argv = atomos_testkit::systemd::verify(&[units.join("atomos-power.socket"), service]);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
}
