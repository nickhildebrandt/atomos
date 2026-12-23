// SPDX-License-Identifier: Apache-2.0

//! A desktop session's image: the person's session, the compositor in it
//! under the baseline, the kit's apps in the person's service manager, their
//! libraries, and the browser as what a page opens in (Q-465, M12.1,
//! M12.16).
//!
//! What is written for it, run against an in-memory image with a stand-in
//! for the sandbox. Whether a page opens in it on a running machine, and
//! whether the manual is there whole, are the claims' to ask of a booted one.

mod common;

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// The distribution's defaults of what a type opens in.
const DEFAULTS: &str = "/usr/share/applications/mimeapps.list";

/// A desktop session for Ada, with whatever else the machine is.
fn desktop(rest: &str) -> String {
    format!(
        "{rest}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n"
    )
}

#[test]
fn a_machine_without_a_desktop_session_carries_no_browser_and_no_defaults() {
    let sandbox = Recording::default();
    let image = build("", &sandbox);
    assert!(!image.exists(DEFAULTS));
    let asked = sandbox.installed();
    assert!(!asked.iter().any(|word| word == "chromium"), "{asked:?}");
}

#[test]
fn a_desktop_session_s_pages_open_in_the_browser() {
    let defaults = text(&build(&desktop(""), &Recording::default()), DEFAULTS);
    assert!(
        defaults.starts_with("# Written by atomos: what a page opens in on the desktop session"),
        "{defaults}"
    );
    assert!(
        defaults.ends_with(
            "[Default Applications]\ntext/html=chromium.desktop\napplication/xhtml+xml=\
             chromium.desktop\nx-scheme-handler/http=chromium.desktop\nx-scheme-handler/\
             https=chromium.desktop\n"
        ),
        "{defaults}"
    );
    // And by the claim's own entry: the one the image is held to.
    assert!(
        defaults.contains(&format!(
            "text/html={}\n",
            atomos_config::schema::desktop::BROWSER
        )),
        "{defaults}"
    );
}

#[test]
fn the_browser_comes_with_its_languages_whatever_the_locale() {
    // The owner, 2026-12-20: Chromium's languages always beside it.
    for system in ["locale: de_DE.UTF-8\n", "locale: en_US.UTF-8\n", ""] {
        let sandbox = Recording::default();
        let _ = build(&desktop(system), &sandbox);
        let asked = sandbox.installed();
        for package in ["chromium", "chromium-l10n"] {
            assert!(
                asked.iter().any(|word| word == package),
                "{system:?}: {asked:?}"
            );
        }
    }
}

#[test]
fn a_desktop_session_carries_the_alarm_service_and_the_broker_that_wakes_the_machine() {
    use atomos_modules::desktop::{
        ALARMS_BUS_FILE, ALARMS_ENTRY, ALARMS_PACKAGES, CLOCKS_BUS_FILE, alarms_unit,
    };

    assert_eq!(alarms_unit().file(), "atomos-clocks-alarms.service");
    let unit_file = "/etc/systemd/user/atomos-clocks-alarms.service";
    let wanted = "/etc/systemd/user/graphical-session.target.wants/atomos-clocks-alarms.service";

    let sandbox = Recording::default();
    let image = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in ALARMS_PACKAGES {
        assert!(asked.iter().any(|word| word == package), "{asked:?}");
    }
    let unit = text(&image, unit_file);
    for line in [
        "Type=dbus\n",
        "BusName=de.ts13.atomos.Clocks.Alarms\n",
        // Every service manager reads /etc/systemd/user -- root's at an SSH
        // login, nobody's for a probe -- and the service is ada's alone.
        "ConditionUser=ada\n",
        "ExecStart=/usr/lib/atomos/atomos-clocks-alarms\n",
        "Slice=session.slice\n",
        // All an unprivileged service manager can lay on it.
        "NoNewPrivileges=yes\n",
        "SystemCallArchitectures=native\n",
        "WantedBy=graphical-session.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(image.exists(wanted));
    assert!(text(&image, ALARMS_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=de.ts13.atomos.Clocks.Alarms\nExec=/bin/false\n\
             SystemdService=atomos-clocks-alarms.service\n"
    ));
    // The Clocks, which the alarm service opens for a ringing alarm where no
    // notification server runs, started for their name by the unit the
    // session starts them by.
    assert!(text(&image, CLOCKS_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=de.ts13.atomos.Clocks\nExec=/bin/false\n\
             SystemdService=app-de.ts13.atomos.Clocks.service\n"
    ));
    assert!(image.exists("/etc/systemd/user/app-de.ts13.atomos.Clocks.service"));
    let entry = text(&image, ALARMS_ENTRY);
    for line in [
        "Name=Clocks\n",
        "Icon=de.ts13.atomos.Clocks\n",
        "NoDisplay=true\n",
        // The shell's provider of the timers' and the alarms' live items
        // (decision 0262).
        "Implements=de.ts13.atomos.Shell.LiveItems1;\n",
    ] {
        assert!(entry.contains(line), "{line:?} in {entry}");
    }
    let broker = text(&image, "/etc/systemd/system/atomos-wake.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-wake\n",
        "StandardInput=socket\n",
        "DynamicUser=yes\n",
        "CapabilityBoundingSet=CAP_WAKE_ALARM\n",
        "AmbientCapabilities=CAP_WAKE_ALARM\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProtectProc=invisible\n",
        "ProcSubset=pid\n",
    ] {
        assert!(broker.contains(line), "{line:?} in {broker}");
    }
    // ProtectClock= would take CAP_WAKE_ALARM away again (found in QEMU:
    // the broker's timer refused with EPERM); the clock stays closed by the
    // calls and devices it is given.
    assert!(!broker.contains("ProtectClock=yes"), "{broker}");
    for line in [
        "SystemCallFilter=@system-service\n",
        "DevicePolicy=closed\n",
    ] {
        assert!(broker.contains(line), "{line:?} in {broker}");
    }
    // The same service without the capability keeps it.
    let kept = common::units::unit_of(&atomos_modules::systemd::Service {
        capabilities: Vec::new(),
        ..atomos_modules::desktop::broker()
    });
    assert!(kept.contains("ProtectClock=yes\n"), "{kept}");
    let socket = text(&image, "/etc/systemd/system/atomos-wake.socket");
    assert!(
        socket.contains("ListenSequentialPacket=/run/atomos-wake/socket\nSocketMode=0666\n"),
        "{socket}"
    );
    assert!(image.exists("/etc/systemd/system/sockets.target.wants/atomos-wake.socket"));
    // Without a desktop session, none of it.
    let bare = build("", &Recording::default());
    assert!(!bare.exists(unit_file));
    assert!(!bare.exists(CLOCKS_BUS_FILE));
    assert!(!bare.exists("/etc/systemd/system/atomos-wake.socket"));
}

#[test]
fn the_unit_the_broker_answers_is_the_one_the_desktop_writes() {
    // The broker's own name of the unit and of its socket, the module's.
    assert_eq!(
        atomos_config::schema::desktop::ALARMS_UNIT,
        atomos_wake::peer::SERVICE
    );
    let broker = atomos_modules::desktop::broker();
    assert_eq!(
        broker.listening.map(|listening| listening.path),
        Some(atomos_wake::serving::SOCKET.to_owned())
    );
}

#[test]
fn a_desktop_session_opens_at_boot_for_its_person_with_the_compositor_under_the_baseline() {
    use atomos_config::schema::desktop::COMPOSITOR;

    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-desktop.service");
    let uid = atomos_modules::account::uid(&image, "ada").expect("ada's account");
    for line in [
        "Description=The atomos Desktop, ada's session\n",
        "User=ada\n",
        "PAMName=atomos-desktop\n",
        "TTYPath=/dev/tty1\n",
        // The bus's address too, the socket bound in where PAM's is hidden.
        &format!(
            "ExecStart=/usr/bin/env XDG_RUNTIME_DIR=/run/atomos-desktop \
             DBUS_SESSION_BUS_ADDRESS=unix:path=/run/atomos-desktop/bus {COMPOSITOR}\n"
        ),
        // Of ada's runtime directory, the socket of her bus alone, by her
        // account's id: what the compositor's privileged interfaces are
        // served on (decision 0219).
        &format!("BindReadOnlyPaths=-/run/user/{uid}/bus:/run/atomos-desktop/bus\n"),
        "RuntimeDirectory=atomos-desktop\n",
        "RuntimeDirectoryMode=0700\n",
        "Restart=always\n",
        // The DMA-BUF planes of 256 clients at their quota of 256, and
        // systemd's own 1024 besides.
        "LimitNOFILE=66560\n",
        "Environment=XDG_SESSION_CLASS=user\n",
        "Environment=XDG_SESSION_DESKTOP=atomos\n",
        "Environment=XDG_SESSION_TYPE=wayland\n",
        // Mesa's software path that compiles nothing while it runs, so that
        // MemoryDenyWriteExecute stays.
        "Environment=GALLIUM_DRIVER=softpipe\n",
        // Under the baseline, every line of it: nothing excepted.
        "NoNewPrivileges=yes\n",
        "ProtectHome=yes\n",
        "SystemCallFilter=@system-service\n",
        "MemoryDenyWriteExecute=yes\n",
        // Its devices from logind alone: a /dev of its own with the console
        // and the render nodes in it, and no card or input device.
        "PrivateDevices=yes\n",
        "BindPaths=/dev/tty1\n",
        // Its clients by its socket, and udev's word over netlink, in the
        // machine's own network namespace, where udev says it.
        "RestrictAddressFamilies=AF_NETLINK AF_UNIX\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    // The GPUs' render nodes, which it draws on, and no card and no input
    // device: those are logind's to hand over.
    assert!(
        unit.contains("BindPaths=-/dev/dri/renderD128 -/dev/dri/renderD129 "),
        "{unit}"
    );
    for absent in [
        "/dev/dri/card",
        "-/dev/dri ",
        "/dev/input",
        "Excepted from the baseline",
        "PrivateNetwork",
    ] {
        assert!(!unit.contains(absent), "{absent:?} in {unit}");
    }
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-desktop.service"));
    let pam = text(&image, "/etc/pam.d/atomos-desktop");
    assert!(
        pam.ends_with(
            "account  required  pam_unix.so\nsession  required  pam_unix.so\nsession  required  \
             pam_systemd.so\n"
        ),
        "{pam}"
    );
}

#[test]
fn every_app_of_the_kit_starts_in_the_person_s_service_manager_once_the_compositor_serves() {
    use atomos_config::schema::desktop::{APPS, SCHEMAS};

    let image = build(&desktop(""), &Recording::default());
    let environment = text(&image, "/etc/environment.d/60-atomos-desktop.conf");
    assert!(
        environment.ends_with(&format!(
            "WAYLAND_DISPLAY=/run/atomos-desktop/wayland-1\nXDG_SESSION_TYPE=wayland\n\
             GSETTINGS_SCHEMA_DIR={SCHEMAS}\n"
        )),
        "{environment}"
    );
    let serving = text(&image, "/etc/systemd/user/atomos-desktop.path");
    assert!(
        serving.contains("PathExists=/run/atomos-desktop/wayland-1\nUnit=atomos-desktop.target\n"),
        "{serving}"
    );
    // Every service manager reads /etc/systemd/user -- root's at an SSH
    // login, nobody's for a probe -- and each unit is ada's alone.
    assert!(serving.contains("ConditionUser=ada\n"), "{serving}");
    assert!(image.exists("/etc/systemd/user/default.target.wants/atomos-desktop.path"));
    let target = text(&image, "/etc/systemd/user/atomos-desktop.target");
    assert!(
        target.contains("BindsTo=graphical-session.target\n"),
        "{target}"
    );
    assert!(target.contains("ConditionUser=ada\n"), "{target}");
    // No order to the graphical session, on either side: the target is
    // ordered after the apps it wants, and with an order to the graphical
    // session as well, systemd breaks the cycle by dropping the apps.
    assert!(!target.contains("Before="), "{target}");
    for app in APPS {
        let unit = format!("app-{}.service", app.identifier);
        assert!(target.contains(&unit), "{unit} in {target}");
        let service = text(&image, &format!("/etc/systemd/user/{unit}"));
        for line in [
            format!("ExecStart=/usr/bin/{}\n", app.program),
            "ConditionUser=ada\n".to_owned(),
            "PartOf=graphical-session.target\n".to_owned(),
            "Slice=app.slice\n".to_owned(),
            "Restart=always\nRestartSec=2s\n".to_owned(),
        ] {
            assert!(service.contains(&line), "{line:?} in {service}");
        }
        assert!(!service.contains("After="), "{service}");
    }
}

#[test]
fn a_desktop_session_installs_what_its_programs_link_and_load_and_its_person_s_bus() {
    let sandbox = Recording::default();
    let _ = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in atomos_modules::desktop::PACKAGES.iter().chain(&[
        "dbus-user-session",
        "libgtk-4-1",
        "libgl1-mesa-dri",
        "pipewire",
    ]) {
        assert!(
            asked.iter().any(|word| word == package),
            "{package}: {asked:?}"
        );
    }
    // Wayland only: nothing of it is an X server, nor the GNOME session it
    // takes the place of.
    for absent in [
        "xserver-xorg-core",
        "xwayland",
        "gnome-shell",
        "mutter",
        "gdm3",
        "weston",
    ] {
        assert!(
            !asked.iter().any(|word| word == absent),
            "{absent}: {asked:?}"
        );
    }
}

#[test]
fn a_session_whose_start_cannot_be_linked_is_refused_saying_so() {
    use atomos_modulekit::module::Module as _;

    // Where the link that starts the session with the person's service
    // manager goes, a directory: the step says what it could not do.
    let mut image = common::image();
    image
        .directory(
            "/etc/systemd/user/default.target.wants/atomos-desktop.path",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let step = atomos_modulekit::step::Step::new(
        "desktop",
        "a desktop for ada",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("person", "ada")
    .with("packages", "");
    let error = atomos_modules::desktop::Desktop
        .run(
            &step,
            &mut atomos_modulekit::build::Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .expect_err("the link's place is taken");
    let said = atomos_error::said(&error);
    assert!(
        said.contains("starting atomos-desktop.path with default.target"),
        "{said}"
    );
}

#[test]
fn the_session_s_unit_waits_for_its_person_s_account_and_without_one_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;

    let config = common::alone(&desktop(""));
    let steps = atomos_modules::desktop::Desktop
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    let opened = steps
        .iter()
        .find(|step| step.summary == "Open ada's session of the atomos Desktop at boot")
        .expect("the session's step");
    // After every install, with the account's bound: each reads the account
    // database, which the account's step writes once the installs are done.
    let summaries: Vec<&str> = steps.iter().map(|step| step.summary.as_str()).collect();
    assert_eq!(
        summaries[summaries.len() - 2..],
        [
            "Open ada's session of the atomos Desktop at boot",
            "Hold ada's account to what the logins of a desktop session may hold",
        ],
        "{summaries:?}"
    );
    // An image with no account of ada's: the session is refused, not
    // written with no bus.
    let mut image = common::image();
    let refused = atomos_modules::desktop::Desktop
        .run(
            opened,
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &atomos_modulekit::sandbox::Refusing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .expect_err("no account");
    assert_eq!(
        atomos_error::said(&refused),
        "desktop: a session for \"ada\", and the image has no such account: the account is \
         made before its session"
    );
    assert!(!image.exists("/etc/systemd/system/atomos-desktop.service"));
}

#[test]
fn a_desktop_session_carries_the_person_s_secret_service() {
    use atomos_modules::desktop::{
        SECRETS_BUS_FILE, SECRETS_BUS_NAME, SECRETS_PACKAGES, secrets_unit,
    };

    assert_eq!(secrets_unit().file(), "atomos-secret-service.service");
    // The specification's name, which the program takes.
    assert_eq!(SECRETS_BUS_NAME, "org.freedesktop.secrets");
    let sandbox = Recording::default();
    let image = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in SECRETS_PACKAGES {
        assert!(asked.iter().any(|word| word == package), "{asked:?}");
    }
    let unit = text(&image, "/etc/systemd/user/atomos-secret-service.service");
    for line in [
        "Type=dbus\n",
        "BusName=org.freedesktop.secrets\n",
        "ConditionUser=ada\n",
        "ExecStart=/usr/lib/atomos/atomos-secret-service\n",
        // Beside the portal's front end, the one unit its back end answers.
        "Slice=session.slice\n",
        "NoNewPrivileges=yes\n",
        "WantedBy=graphical-session.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(
        image.exists(
            "/etc/systemd/user/graphical-session.target.wants/atomos-secret-service.service"
        )
    );
    assert!(text(&image, SECRETS_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/false\n\
             SystemdService=atomos-secret-service.service\n"
    ));
}

/// Requirement: a desktop session carries the scan service (decision 0224,
/// roadmap M22.96, SC-18): a system service of an account of its own, with
/// no capability, started by its stream socket and by nothing else, which
/// reaches the local networks and the multicast DNS groups alone over IP,
/// netlink beside them, and no device. Technique: one representative
/// configuration, a desktop for one person, against one without a desktop.
/// Oracle: decision 0224's and the roadmap row's directives, the service's
/// own lists of what it reaches (`atomos_scand::found`), and
/// systemd.socket(5) and systemd.unit(5) -- a unit no `.wants` link names
/// is started by its socket alone.
#[test]
fn a_desktop_session_carries_the_scan_service_started_by_its_socket_alone() {
    use atomos_modules::desktop::{SCAN_PACKAGES, SCAN_SERVICE};

    let sandbox = Recording::default();
    let image = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in SCAN_PACKAGES {
        assert!(asked.iter().any(|word| word == package), "{asked:?}");
    }
    // Its account, which owns the keys a person confirmed.
    let uid = atomos_modules::account::uid(&image, SCAN_SERVICE).expect("its account");
    let passwd = text(&image, "/etc/passwd");
    let account = passwd
        .lines()
        .find(|line| line.starts_with(&format!("{SCAN_SERVICE}:x:{uid}:")))
        .unwrap_or_else(|| panic!("{passwd}"));
    // No home and no login: a service's account (section 12b).
    assert!(
        account.ends_with(":/nonexistent:/usr/sbin/nologin"),
        "{account}"
    );
    let unit = text(&image, "/etc/systemd/system/atomos-scand.service");
    let allowed = atomos_scand::found::LOCAL_NETWORKS
        .iter()
        .map(ToString::to_string)
        .chain(
            atomos_scand::found::MDNS_GROUPS
                .iter()
                .map(ToString::to_string),
        )
        .collect::<Vec<_>>()
        .join(" ");
    for line in [
        "Requires=atomos-scand.socket\n".to_owned(),
        "After=atomos-scand.socket\n".to_owned(),
        "Type=notify\nStandardInput=socket\nStandardOutput=journal\nStandardError=journal\n"
            .to_owned(),
        "ExecStart=/usr/lib/atomos/atomos-scand\n".to_owned(),
        "Restart=on-failure\n".to_owned(),
        "User=atomos-scand\nGroup=atomos-scand\n".to_owned(),
        "StateDirectory=atomos-scand\n".to_owned(),
        // SC-5's 48 MiB and room above it; the service's own count of its
        // threads, `serving::MOST_THREADS = 1 + 2 * MOST_CONNECTIONS +
        // INSTANCES_KEPT`: one that accepts, two for each of its sixteen
        // connections at most, and one that stops a job for each of the
        // 64 scanners a browse keeps at most -- twice that, for the threads
        // counted out whose exit the kernel has not seen yet.
        "MemoryMax=64M\nTasksMax=194\n".to_owned(),
        format!("IPAddressDeny=any\nIPAddressAllow={allowed}\n"),
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n".to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "PrivateDevices=yes\n".to_owned(),
        "NoNewPrivileges=yes\n".to_owned(),
        "SystemCallFilter=@system-service\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} in {unit}");
    }
    // The machine's own network namespace, whose cards the networks are on;
    // no ambient capability; nothing that wants it.
    for absent in ["PrivateNetwork=", "AmbientCapabilities=", "[Install]"] {
        assert!(!unit.contains(absent), "{absent:?} in {unit}");
    }
    let socket = text(&image, "/etc/systemd/system/atomos-scand.socket");
    assert!(
        socket.contains(
            "[Socket]\nListenStream=/run/atomos-scand/org.atomos.Scanner\nSocketMode=0666\n\
             DirectoryMode=0755\nAccept=no\n\n[Install]\nWantedBy=sockets.target\n"
        ),
        "{socket}"
    );
    assert!(image.exists("/etc/systemd/system/sockets.target.wants/atomos-scand.socket"));
    // Its socket starts it, and no target: no link names the service.
    let wanting: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| path.ends_with("/atomos-scand.service"))
        .collect();
    assert_eq!(wanting, ["etc/systemd/system/atomos-scand.service"]);
    // Without a desktop session, none of it.
    let bare = build("", &Recording::default());
    assert!(!bare.exists("/etc/systemd/system/atomos-scand.service"));
    assert!(!bare.exists("/etc/systemd/system/atomos-scand.socket"));
    assert_eq!(atomos_modules::account::uid(&bare, SCAN_SERVICE), None);
}

/// Requirement: the program, its socket and its unit are where the
/// configuration claims them and the build lays the program (decision
/// 0224), and its state directory is the state model's place of the
/// scanners' keys (decision 0094, roadmap M22.261). Technique: the one
/// value each, from each side. Oracle: the program's own constants,
/// `atomos_scand::serving`, and its keys' file, `atomos_scand::keys::FILE`.
#[test]
fn the_scan_service_is_where_the_configuration_claims_it() {
    use atomos_config::schema::desktop::{SCAND, SCAND_SOCKET, SCAND_UNIT};

    assert_eq!(SCAND, atomos_scand::serving::PROGRAM);
    assert_eq!(SCAND_SOCKET, atomos_scand::serving::SOCKET);
    assert_eq!(
        SCAND_UNIT,
        format!("{}.service", atomos_modules::desktop::SCAN_SERVICE)
    );
    let service = atomos_modules::desktop::scan_service();
    assert_eq!(service.start, [SCAND]);
    // The state model's place is the keys' file's directory, which the
    // unit names as its own (decision 0094, roadmap M22.261).
    let place = atomos_config::state::SCANNER_KEYS;
    assert_eq!(
        std::path::Path::new(atomos_scand::keys::FILE).parent(),
        Some(std::path::Path::new(place.path))
    );
    assert_eq!(service.directories.state, [place.directory()]);
    assert_eq!(place.unit, SCAND_UNIT);
    assert_eq!(
        service.listening.map(|listening| listening.path),
        Some(SCAND_SOCKET.to_owned())
    );
}

/// Requirement: the scan service's unit scores under the ceiling the booted
/// machine is held to (`hardening:confined/atomos-scand.service`, SC-18's
/// 2.0 at most). Technique: the unit as a desktop build writes it, scored
/// offline in a tree of its own. Oracle: `systemd-analyze security`'s own
/// `--threshold`, which fails a unit over it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_scan_service_under_its_ceiling() {
    use atomos_config::expectations::SCAN_EXPOSURE;
    use atomos_config::schema::desktop::{SCAND, SCAND_UNIT};

    let image = build(&desktop(""), &Recording::default());
    let temporary = tempfile::Builder::new()
        .prefix("atomos-scand-unit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    for unit in [SCAND_UNIT, "atomos-scand.socket"] {
        std::fs::write(
            units.join(unit),
            text(&image, &format!("/etc/systemd/system/{unit}")),
        )
        .expect("the unit");
    }
    let program = root.join(&SCAND[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={SCAN_EXPOSURE}"))
        .arg(SCAND_UNIT)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {SCAN_EXPOSURE}: {score}");
    eprintln!("{score}");
}

/// The step of the module's that holds ada's account to what every login
/// together may, as the planner makes it, with its id set to `uid`.
fn ada_s_bound(uid: &str) -> atomos_modulekit::step::Step {
    use atomos_modulekit::module::Module as _;

    let config = common::alone(&desktop(""));
    let mut step = atomos_modules::desktop::Desktop
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps")
        .into_iter()
        .find(|step| {
            step.summary == "Hold ada's account to what the logins of a desktop session may hold"
        })
        .expect("the account's step");
    step.inputs.insert("uid".to_owned(), uid.to_owned());
    step
}

/// `step` of the desktop module's, run on `image`: what it said if it was
/// refused.
fn held_on(
    image: &mut atomos_modulekit::rootfs::Rootfs,
    step: &atomos_modulekit::step::Step,
) -> Result<(), String> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;

    atomos_modules::desktop::Desktop
        .run(
            step,
            &mut Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox: &atomos_modulekit::sandbox::Refusing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .map_err(|error| atomos_error::said(&error))
}

#[test]
fn the_person_s_account_is_held_to_what_every_login_may_and_only_the_account_the_plan_named() {
    // Q-229, measurement 0193: the person's account holds what every login
    // together may, not an account's quarter -- over the slice of the id
    // the plan gave it, which must be the image's.
    let config = common::alone(&desktop(""));
    let planned = atomos_config::accounts::planned(&config.users)["ada"];
    let step = ada_s_bound(&planned.to_string());
    assert!(
        step.writes.iter().any(|place| format!("{place:?}")
            .contains(&format!("user-{planned}.slice.d/30-atomos-person.conf"))),
        "{step:?}"
    );
    // No such account: the bound would be laid over nobody's slice.
    let mut image = common::image();
    let why = held_on(&mut image, &ada_s_bound("1000")).expect_err("no account");
    assert!(why.contains("the image has no such account"), "{why}");
    // An account the image had before held the id: the plan's drop-in
    // would bound somebody else.
    let passwd = format!(
        "{}ada:x:4242:4242::/home/ada:/bin/bash\n",
        text(&image, "/etc/passwd")
    );
    image
        .write("/etc/passwd", passwd.as_bytes(), 0o644)
        .expect("written");
    let why = held_on(&mut image, &ada_s_bound("1000")).expect_err("another id");
    assert!(
        why.contains("has the id 4242 in the image, and the plan bound the slice of 1000"),
        "{why}"
    );
    // Hers: laid, three fifths, three twentieths in swap, three tenths kept.
    held_on(&mut image, &ada_s_bound("4242")).expect("her own id");
    let held = text(
        &image,
        "/etc/systemd/system/user-4242.slice.d/30-atomos-person.conf",
    );
    assert!(
        held.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n"),
        "{held}"
    );
    // An id that is none, and shares no machine is held to, no planner
    // makes.
    let why = held_on(&mut image, &ada_s_bound("ada")).expect_err("no id");
    assert!(why.contains("without the shares and the id"), "{why}");
    let mut unshared = ada_s_bound("4242");
    unshared
        .inputs
        .insert("shares".to_owned(), "none".to_owned());
    let why = held_on(&mut image, &unshared).expect_err("no shares");
    assert!(why.contains("without the shares and the id"), "{why}");
}
