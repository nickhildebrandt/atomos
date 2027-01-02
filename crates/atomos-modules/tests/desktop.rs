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

use std::collections::BTreeSet;

use atomos_engine::plan::{self, Auxiliary};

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

/// Requirement: a desktop that carries the Console carries the service
/// that starts its shells, as a unit of the person's service manager under
/// `/usr`, which the Console holds the owner of the service's name to
/// (roadmap M22.24, R22.35). Technique: the image a desktop session's
/// configuration builds, read back. Oracle: the unit's name the Console's
/// model and the host's activation file name, and the confinement measured
/// for it (5.7 by `systemd-analyze security`).
#[test]
fn a_desktop_session_carries_the_console_s_host_service_as_a_unit_of_the_person_s() {
    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, "/usr/lib/systemd/user/atomos-console-host.service");
    for line in [
        "Description=Shells of the Console\n",
        "ConditionUser=ada\n",
        "Type=dbus\nBusName=de.ts13.atomos.ConsoleHost\n",
        "ExecStart=/usr/lib/atomos/atomos-console-host\n",
        "NoNewPrivileges=yes\n",
        "LockPersonality=yes\n",
        "RestrictRealtime=yes\n",
        "RestrictSUIDSGID=yes\n",
        "SystemCallArchitectures=native\n",
        "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "MemoryDenyWriteExecute=yes\n",
        "SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=~@privileged @resources\n",
        "SystemCallErrorNumber=EPERM\n",
        "RestrictNamespaces=yes\n",
        "UMask=0077\n",
        "KeyringMode=private\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
}

#[test]
fn a_desktop_session_carries_the_alarm_service_and_the_broker_that_wakes_the_machine() {
    use atomos_modules::desktop::{
        ALARMS_BUS_FILE, ALARMS_ENTRY, ALARMS_PACKAGES, BUS_SERVICES, alarms_unit,
    };

    assert_eq!(alarms_unit().file(), "atomos-clocks-alarms.service");
    let unit_file = "/usr/lib/systemd/user/atomos-clocks-alarms.service";
    let wanted =
        "/usr/lib/systemd/user/graphical-session.target.wants/atomos-clocks-alarms.service";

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
        // Every service manager reads /usr/lib/systemd/user -- root's at an
        // SSH login, nobody's for a probe -- and the service is ada's alone.
        "ConditionUser=ada\n",
        "ExecStart=/usr/lib/atomos/atomos-clocks-alarms\n",
        "Slice=session.slice\n",
        // All an unprivileged service manager can lay on it.
        "NoNewPrivileges=yes\n",
        "SystemCallArchitectures=native\n",
        // The manager's environment loads no code into it.
        "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n",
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
    let clocks_bus_file = format!("{BUS_SERVICES}/de.ts13.atomos.Clocks.service");
    assert!(text(&image, &clocks_bus_file).ends_with(
        "[D-BUS Service]\nName=de.ts13.atomos.Clocks\nExec=/bin/false\n\
             SystemdService=app-de.ts13.atomos.Clocks.service\n"
    ));
    assert!(image.exists("/usr/lib/systemd/user/app-de.ts13.atomos.Clocks.service"));
    let entry = text(&image, ALARMS_ENTRY);
    for line in [
        "Name=Clocks\n",
        "Icon=de.ts13.atomos.Clocks\n",
        "NoDisplay=true\n",
        // The shell's provider of the timers' and the alarms' live items
        // (decision 0262).
        "Implements=de.ts13.atomos.DesktopShell.LiveItems1;\n",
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
        "SystemCallFilter=@system-service memfd_secret\n",
        "DevicePolicy=closed\n",
    ] {
        assert!(broker.contains(line), "{line:?} in {broker}");
    }
    // The same service without the capability keeps it: its program
    // declared again without it, its unit's own facts as they were.
    let broker = atomos_modules::desktop::broker();
    let without = atomos_program_manifest::ProgramManifest {
        capabilities: Vec::new(),
        ..atomos_program_manifest::ProgramManifest::clone(&broker.program)
    };
    let kept = common::units::unit_of(&atomos_modules::systemd::Service {
        program: atomos_modules::systemd::Service::declared(without).program,
        ..broker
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
    assert!(!bare.exists(&clocks_bus_file));
    assert!(!bare.exists("/etc/systemd/system/atomos-wake.socket"));
}

#[test]
fn the_unit_the_broker_answers_is_the_one_the_desktop_writes() {
    // The unit the desktop writes for the alarm service is the one the
    // broker answers, and the one the bus starts it as.
    assert_eq!(
        atomos_modules::desktop::alarms_unit().file(),
        atomos_wake_interface::SERVICE
    );
    assert!(
        atomos_modules::desktop::alarms_bus_file().contains(&format!(
            "SystemdService={}\n",
            atomos_wake_interface::SERVICE
        ))
    );
    let broker = atomos_modules::desktop::broker();
    assert_eq!(
        broker.listening.map(|listening| listening.path),
        Some(atomos_wake_interface::SOCKET.to_owned())
    );
}

#[test]
fn every_unit_a_desktop_image_lays_for_a_person_s_manager_is_the_image_s_own() {
    use atomos_config::expectations::PERSON_UNITS;

    // A privileged caller's unit is judged installed only when its file and
    // every drop-in over it are read from under /usr (decision 0219 point 3):
    // what an image ships is the vendor's, /etc is what a machine says of
    // itself. So every unit and drop-in the image lays for a person's
    // service manager -- the session's, the apps', the secret service's,
    // and the portal's once it is laid -- is in the image's own tree.
    let image = build(&desktop(""), &Recording::default());
    // The image's keys are its paths without the leading slash.
    let laid: Vec<String> = image
        .entries()
        .keys()
        .filter(|key| key.contains("/systemd/user/"))
        .map(|key| format!("/{key}"))
        .collect();
    assert!(
        laid.iter()
            .any(|path| path.ends_with("/atomos-desktop.target")),
        "{laid:?}"
    );
    let own = format!("{PERSON_UNITS}/");
    assert!(laid.iter().all(|path| path.starts_with(&own)), "{laid:?}");
    assert_eq!(PERSON_UNITS, atomos_modules::systemd::person::DIRECTORY);
}

/// Requirement: what only a test asks of the compositor at its start -- the
/// check of every frame, the keys counted -- no unit the image lays asks;
/// a test image's drop-in alone gives it (the coordinator's ruling of
/// 2026-12-27, D-20261224-1421: no signal and no shipped switch turns work
/// on; roadmap M0.622: the keys a person types are never counted in a
/// shipped journal). Each frame's record follows the image's `diagnostics`
/// block (decision 0352). Technique: every file the image lays under a
/// `systemd` directory that starts the compositor, read whole. Oracle: the
/// compositor's two words of a test, `--check-every-frame` and
/// `--count-keys`, in none; the session's own unit among those read.
#[test]
fn no_unit_the_image_lays_asks_the_compositor_what_only_a_test_asks() {
    use atomos_modulekit::rootfs::Content;

    let image = build(&desktop(""), &Recording::default());
    let start = format!("ExecStart={}", atomos_programs::COMPOSITOR.path);
    let mut starting = Vec::new();
    for (path, entry) in image.entries() {
        let Content::File(bytes) = &entry.content else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        if !path.contains("/systemd/") || !text.contains(&start) {
            continue;
        }
        for asked in ["--check-every-frame", "--count-keys"] {
            assert!(!text.contains(asked), "/{path} asks {asked}:\n{text}");
        }
        starting.push(format!("/{path}"));
    }
    assert!(
        starting.contains(&"/etc/systemd/system/atomos-desktop@ada.service".to_owned()),
        "{starting:?}"
    );
}

#[test]
fn a_desktop_session_opens_at_boot_for_its_person_with_the_compositor_under_the_baseline() {
    let compositor = atomos_programs::COMPOSITOR.path;

    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-desktop@ada.service");
    let uid = atomos_modules::account::uid(&image, "ada")
        .expect("the databases read")
        .expect("ada's account");
    for line in [
        "Description=The atomos Desktop, ada's session\n",
        "User=ada\n",
        "PAMName=atomos-desktop\n",
        "TTYPath=/dev/tty1\n",
        // The compositor itself, told the bus's address, the socket bound
        // in where PAM's is hidden, and the session's target it starts
        // there once it serves; its runtime directory systemd names to it
        // (`RuntimeDirectory=` below). And where it keeps the places of the
        // person's windows.
        &format!(
            "ExecStart={compositor} --bus unix:path=/run/atomos-desktop/bus --session-target \
             atomos-desktop.target --state /run/atomos-desktop/state/atomos-compositor\n"
        ),
        // PAM's runtime directory and bus, hidden here, taken out again once
        // PAM has set them, and the home systemd sets for her account: the
        // compositor's environment names no place of ada's home (decision
        // 0297, point 2).
        "UnsetEnvironment=XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS HOME\n",
        // No dump of its memory, which holds every key typed into the
        // protected dialog (REQ-SEC-141).
        "LimitCORE=0\n",
        // Of ada's runtime directory, the socket of her bus alone, by her
        // account's id: what the compositor's privileged interfaces are
        // served on (decision 0219).
        &format!("BindReadOnlyPaths=-/run/user/{uid}/bus:/run/atomos-desktop/bus\n"),
        // Of the person's home, the directory of the compositor's state
        // alone (decision 0361), a place the person owns, once the home is
        // mounted.
        "BindPaths=-/home/ada/.local/state/atomos-compositor:/run/atomos-desktop/state/atomos-compositor\n",
        "Environment=XDG_STATE_HOME=/run/atomos-desktop/state\n",
        "RequiresMountsFor=/home/ada\n",
        "RuntimeDirectory=atomos-desktop\n",
        "RuntimeDirectoryMode=0700\n",
        "Restart=always\n",
        // Every descriptor the compositor's clients may have it hold at
        // once, by their bounds, and systemd's own 1024 for its own: the
        // right side of the inequality its descriptors are held to.
        &format!(
            "LimitNOFILE={}\n",
            atomos_wayland::quota::HELD_DESCRIPTORS + 1024
        ),
        // A session that cannot start gives the screen back to the login
        // screen, whose own failure puts the consoles on it -- never the
        // firmware's logo left standing (decision 0269 as amended
        // 2026-12-31; the coordinator's ruling 1 on greeter2's review,
        // decision 3).
        "OnFailure=atomos-greeter-session.service\n",
        // ... once it failed for good: a crash its restart answers passes
        // no failed state, and starts nothing.
        "RestartMode=direct\n",
        "Environment=XDG_SESSION_CLASS=user\n",
        "Environment=XDG_SESSION_DESKTOP=atomos\n",
        "Environment=XDG_SESSION_TYPE=wayland\n",
        // What it draws with, found before each of its starts by the
        // drawing unit, which it requires: its own restarts' start jobs
        // run the drawing unit again.
        "Requires=atomos-drawing.service\n",
        "EnvironmentFile=/run/atomos-drawing/drawing.env\n",
        // No shader cache on disk, which the person's apps could write
        // (measurement 0237).
        "Environment=MESA_SHADER_CACHE_DISABLE=true\n",
        // Under the baseline, every line of it: nothing excepted.
        "NoNewPrivileges=yes\n",
        "ProtectHome=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "MemoryDenyWriteExecute=yes\n",
        // Its devices from logind alone: a /dev of its own with the GPUs'
        // nodes in it, and no console or input device.
        "PrivateDevices=yes\n",
        // Its console is its holder's, which it lives no longer than
        // (decision 0293, rule 2).
        "TTYPath=/dev/tty1\n",
        "BindsTo=atomos-desktop-console@ada.service\n",
        // Its clients by its socket, and udev's word over netlink, in the
        // machine's own network namespace, where udev says it.
        "RestrictAddressFamilies=AF_NETLINK AF_UNIX\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    // The GPUs' nodes, every card's primary node and then every render
    // node, which Mesa names the handed card's driver by; no input device:
    // that is logind's to hand over.
    assert!(
        unit.contains("BindPaths=-/dev/dri/card0 -/dev/dri/card1 ")
            && unit.contains(" -/dev/dri/card63 -/dev/dri/renderD128 -/dev/dri/renderD129 "),
        "{unit}"
    );
    assert!(
        unit.lines()
            .any(|line| line.starts_with("After=") && line.contains("atomos-drawing.service")),
        "{unit}"
    );
    for absent in [
        "-/dev/dri ",
        "/dev/input",
        "Excepted from the baseline",
        "PrivateNetwork",
        "StandardInput=",
        "BindPaths=/dev/tty",
        // Not set for every machine: the drawing unit's file says it.
        "GALLIUM_DRIVER",
        "GSK_RENDERER",
    ] {
        assert!(!unit.contains(absent), "{absent:?} in {unit}");
    }
    // The console's holder, root's, run by the init the image carries.
    let holder = text(
        &image,
        "/etc/systemd/system/atomos-desktop-console@ada.service",
    );
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-init hold-the-console\n",
        "StandardInput=tty-fail\n",
        "PartOf=atomos-desktop@ada.service\n",
        "Slice=base-agent.slice\n",
        // Its session's: the login screen again.
        "OnFailure=atomos-greeter-session.service\n",
        "OOMScoreAdjust=-1000\n",
    ] {
        assert!(holder.contains(line), "{line:?} in {holder}");
    }
    assert!(image.exists("/etc/systemd/system/multi-user.target.wants/atomos-desktop@ada.service"));
    // That directory, and those it is in, are made the person's and closed
    // at every start, as PersonsOwn makes every place of the person's own
    // (`the_compositor_s_state_is_hers_closed_and_written_by_its_unit_alone`).
    let pam = text(&image, "/etc/pam.d/atomos-desktop");
    assert!(
        pam.ends_with(
            "account  required  pam_unix.so\nsession  required  pam_unix.so\nsession  required  \
             pam_systemd.so\n"
        ),
        "{pam}"
    );
}

/// Verifies: M22.16, M22.17. Technique: partition -- the one form a
/// desktop's start takes (decisions-r110 R110-1: no field or setting
/// selects it). Oracle: systemd.unit(5)'s `[Install]` and `OnSuccess=`,
/// systemd.service(5)'s `Restart=`, systemd.exec(5)'s `TTYPath=`. The
/// machine opens its one person's session as it starts, as it did before
/// the login screen -- at boot, on the first console, started again
/// whenever it ends -- until persons have their ways to sign in
/// (ci/temporary-code.tsv, M22.16); the login screen is laid and not
/// started, on the second console, and says the automatic sign-in failed
/// where her session's failure starts it.
#[test]
fn the_machine_opens_its_person_s_session_as_it_starts_and_lays_the_login_screen() {
    let wanted = |image: &atomos_modulekit::rootfs::Rootfs, unit: &str| {
        image.exists(&format!(
            "/etc/systemd/system/multi-user.target.wants/{unit}"
        ))
    };
    let session = "atomos-desktop@ada.service";
    let screen = "atomos-greeter-session.service";

    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, &format!("/etc/systemd/system/{session}"));
    assert!(wanted(&image, session), "{unit}");
    assert!(!wanted(&image, screen));
    for line in ["TTYPath=/dev/tty1\n", "Restart=always\n"] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(!unit.contains("OnSuccess="), "{unit}");
    // The login screen is laid all the same, for her session's failure for
    // good: on the second console, the first hers, and saying that the
    // automatic sign-in failed.
    let compositor = text(&image, &format!("/etc/systemd/system/{screen}"));
    assert!(compositor.contains("TTYPath=/dev/tty2\n"), "{compositor}");
    let greeter = text(&image, "/etc/systemd/system/atomos-greeter.service");
    assert!(
        greeter.contains(
            "ExecStart=/usr/lib/atomos/atomos-greeter --login-socket \
             /run/atomos-login/de.ts13.atomos.Login --automatic-login-failed\n"
        ),
        "{greeter}"
    );
}

/// Verifies: REQ-LOGIN-35 (acts-r33). Technique: scenario -- a desktop
/// built, and a breaker: the same image with the daemon's PAM service left
/// out of its step. Oracle: the image's audit
/// (`audit::the_login_daemon_s_pam_service_ends_in_pam_deny`). The step that
/// installs the login daemon lays its PAM service beside its unit, the
/// module's own stack, which the audit holds; an image that carried the
/// daemon without it fails the build, as Linux-PAM would answer for the
/// daemon by `other`.
#[test]
fn the_login_daemon_s_step_lays_its_pam_service_which_the_audit_holds() {
    let mut image = build(&desktop(""), &Recording::default());
    let service = "/etc/pam.d/atomos-login";
    let [.., login] = atomos_modules::desktop::PAM_SERVICES;
    assert_eq!(login.path(), service);
    let laid = text(&image, service);
    assert!(laid.ends_with(login.stack), "{laid}");
    assert!(text(&image, "/etc/systemd/system/atomos-login.service").contains("serve"));
    if let Err(open) = atomos_engine::audit::the_login_daemon_s_pam_service_ends_in_pam_deny(&image)
    {
        panic!("{}", atomos_error::said(&open));
    }
    image.remove(service).expect("taken away");
    assert!(
        matches!(
            atomos_engine::audit::the_login_daemon_s_pam_service_ends_in_pam_deny(&image),
            Err(atomos_engine::audit::Carries::DaemonPam {
                why: atomos_engine::audit::PamFault::NoFile,
                ..
            })
        ),
        "the daemon without its PAM service passed the audit"
    );
}

/// Verifies: R22.35. Technique: exhaustive. Oracle: relation -- the round
/// trip through `atomos_peer::unit`, the reader every service that tells an
/// app by its unit reads the name with (decision 0227): every app's unit and bus file
/// the desktop image lays, read where apps run, is the app it was laid for,
/// and each app of the kit has its one.
#[test]
fn every_app_s_unit_the_image_lays_is_read_back_as_its_app_and_none_as_another() {
    use atomos_app_id::app_named;
    use atomos_config::expectations::PERSON_UNITS;
    use atomos_peer::unit::{APP_SLICE, Placement};

    let image = build(&desktop(""), &Recording::default());
    let own = format!("{}/", PERSON_UNITS.trim_start_matches('/'));
    let mut apps: Vec<String> = image
        .entries()
        .keys()
        .filter_map(|key| key.strip_prefix(&own))
        .filter(|unit| !unit.contains('/') && app_named(unit).is_some())
        .map(|unit| {
            let placed = Placement {
                slices: vec![APP_SLICE.to_owned()],
                unit: unit.to_owned(),
            };
            let app = placed.app().expect("an app's unit").expect("no host's");
            // The bus starts the app for its name by that very unit.
            let bus_file = text(&image, &format!("/usr/share/dbus-1/services/{app}.service"));
            assert!(
                bus_file.ends_with(&format!("SystemdService={unit}\n")),
                "{bus_file}"
            );
            app.to_string()
        })
        .collect();
    apps.sort();
    let mut kit: Vec<String> = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
        .filter_map(|app| {
            app.identifier
                .map(|identifier| identifier.word().to_owned())
        })
        .collect();
    kit.sort();
    assert_eq!(apps, kit);
}

/// The apps the desktop image carries with a desktop entry and no profile
/// yet, each with the block that brings its profile: Chromium, Debian's
/// package, whose table ID is no app's ID (block 06-browserconfine).
const WITHOUT_A_PROFILE_YET: [(&str, &str); 1] = [("chromium", "06-browserconfine")];

/// Verifies: REQ-PERM-269, R22.14. Technique: scenario. Oracle: specification.
///
/// The desktop image's claim of the apps' profiles (Q-591): every app the
/// image carries with a desktop entry -- each app of atomos's own the
/// Desktop root takes, whose entry the build lays from the table, and the
/// browser, Chromium, whose entry its package lays and the image opens web
/// pages in -- has exactly one profile, at its place, root's and read-only
/// to everybody else, which the one reader reads for that app, but for the
/// apps named as without one yet ([`WITHOUT_A_PROFILE_YET`]), which have
/// none; and the profiles' directory holds no other file.
#[test]
fn every_app_the_desktop_image_carries_has_exactly_one_profile_but_those_named_without_one_yet() {
    use atomos_app_id::AppId;
    use atomos_modulekit::rootfs::Owner;

    let image = build(&desktop(""), &Recording::default());
    let directory = format!("{}/", atomos_app_profile::DIRECTORY.trim_start_matches('/'));
    let mut laid: Vec<String> = image
        .entries()
        .keys()
        .filter_map(|key| key.strip_prefix(&directory).map(str::to_owned))
        .collect();
    laid.sort();
    let browser = atomos_config::schema::desktop::BROWSER
        .strip_suffix(".desktop")
        .expect("a desktop file ID");
    assert!(
        text(&image, "/usr/share/applications/mimeapps.list")
            .contains(atomos_config::schema::desktop::BROWSER),
        "the image opens web pages in the browser it carries"
    );
    let mut carried: Vec<&str> = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App && program.entry().is_some())
        .map(|app| app.identifier.expect("an app's identifier").word())
        .collect();
    carried.push(browser);
    let mut entered: Vec<String> = Vec::new();
    for app in carried {
        if let Some((_, block)) = WITHOUT_A_PROFILE_YET
            .iter()
            .find(|(without, _)| *without == app)
        {
            assert!(
                !laid.iter().any(|file| file.starts_with(&format!("{app}."))),
                "{app} has a profile, and {block} is named as bringing it"
            );
            continue;
        }
        let id: AppId = app.parse().expect("an app's ID");
        let place = atomos_app_profile::place(&id);
        let entry = image.entries().get(&place[1..]).expect(&place);
        assert_eq!((entry.mode, entry.owner), (0o644, Owner::ROOT), "{place}");
        let profile =
            atomos_app_profile::read(&text(&image, &place), &id).expect("the app's own profile");
        assert_eq!(profile, atomos_app_profile::AppProfile::new(id.clone()));
        entered.push(format!("{id}.yaml"));
    }
    entered.sort();
    assert_ne!(
        entered,
        Vec::<String>::new(),
        "no app with an entry, so nothing claimed"
    );
    assert_eq!(laid, entered);
}

#[test]
fn what_the_machine_draws_with_is_found_before_each_start_of_the_session_by_an_account_of_its_own()
{
    use atomos_modules::desktop::{DRAWING, DRAWING_FILE};

    // The coordinator's ruling of 2026-12-24: the compositor's own program
    // finds it, as an account of its own in the render group alone, runs
    // once and exits -- so that each start job of the session's unit, the
    // one its own restart queues among them, runs it again -- and keeps its
    // one file past its run, which systemd reads into the units that draw.
    let compositor = atomos_programs::COMPOSITOR.path;
    let image = build(&desktop(""), &Recording::default());
    assert_eq!(
        format!("{DRAWING}.service"),
        atomos_config::expectations::DRAWING_UNIT
    );
    let unit = text(&image, &format!("/etc/systemd/system/{DRAWING}.service"));
    for line in [
        &format!("ExecStart={compositor} --drawing {DRAWING_FILE}\n"),
        // Ready once its file is written; then it holds the render node
        // until the compositor has the card, and is stopped once nothing
        // needs it: a session failed for good lets go of it.
        "Type=notify\n",
        "StopWhenUnneeded=yes\n",
        "User=atomos-drawing\n",
        "SupplementaryGroups=render\n",
        "RuntimeDirectory=atomos-drawing\n",
        "RuntimeDirectoryPreserve=yes\n",
        // Run by every start of the session, however often: the session's
        // own start limit ends a crash loop, its unit failed for good
        // (decision 0269), never this one's first.
        "StartLimitIntervalSec=0\n",
        // The renderer it makes to ask Mesa compiles nothing either.
        "Environment=GALLIUM_DRIVER=softpipe\n",
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "MemoryDenyWriteExecute=yes\n",
        // The first GPU's render node, and no other device.
        "DevicePolicy=closed\n",
        "DeviceAllow=/dev/dri/renderD128 rw\n",
        // udev's word that a card came, and the socket it tells systemd it
        // is ready on, and nothing else.
        "RestrictAddressFamilies=AF_NETLINK AF_UNIX\n",
        // Its start bounded, its hold not, and never started again by
        // itself.
        "TimeoutStartSec=30s\n",
        "Restart=no\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    for absent in [
        // Exited once it let go, so that a start job runs it again; a part
        // of nothing, whose restart propagates to it no restart.
        "RemainAfterExit",
        "RuntimeMaxSec",
        "PartOf=",
        // Its failure fails the session's start job by dependency, which
        // starts the session's own OnFailure=: one way to the consoles.
        "OnFailure=",
        "DynamicUser",
        "/dev/dri/card",
        "/dev/input",
        "Excepted from the baseline",
    ] {
        assert!(!unit.contains(absent), "{absent:?} in {unit}");
    }
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-drawing:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // Each of the shell's parts reads the file as it stands, after the
    // drawing unit, and starts no drawing unit itself.
    for part in atomos_programs::SHELL_PARTS {
        let shell = text(
            &image,
            &format!(
                "/etc/systemd/system/{}-{part}.service",
                atomos_programs::SHELL.name
            ),
        );
        assert!(
            shell.contains(&format!("EnvironmentFile={DRAWING_FILE}\n")),
            "{shell}"
        );
        assert!(!shell.contains("Requires=atomos-drawing"), "{shell}");
        assert!(!shell.contains("GALLIUM_DRIVER"), "{shell}");
    }
    // Without a desktop session, none of it.
    let bare = build("", &Recording::default());
    assert!(!bare.exists(&format!("/etc/systemd/system/{DRAWING}.service")));
}

/// Verifies: R22.63. Technique: partition. Oracle: specification.
///
/// No app starts at login (M22.430): the session's target binds the
/// graphical session and wants no unit, so that the person's service
/// manager starts the session's infrastructure alone as the compositor
/// serves; each app of the kit is a unit the session bus starts by its
/// name when it is used, run as a `GApplication` service (decision 0239),
/// and never started again once it ended -- the image's units and links
/// read back against systemd.unit(5)'s `Wants=` and `.wants/` links,
/// systemd.service(5)'s `Restart=` and GIO's `--gapplication-service`.
#[test]
fn the_person_s_session_starts_no_app_and_each_app_is_started_by_the_bus_when_used() {
    use atomos_config::expectations::PERSON_UNITS;
    use atomos_config::schema::desktop::SCHEMAS;

    let image = build(&desktop(""), &Recording::default());
    // Each app is told the session's environment by its own unit, from the
    // session's one list (item 4 of 01-sessionunits): no file of the
    // person's manager's says it beside them.
    let told = format!(
        "Environment=WAYLAND_DISPLAY=/run/atomos-desktop/wayland-1\n\
         Environment=XDG_SESSION_TYPE=wayland\nEnvironment=GSETTINGS_SCHEMA_DIR={SCHEMAS}\n\
         Environment=GST_PLUGIN_FEATURE_RANK={}\nEnvironment=GTK_A11Y=none\n\
         Environment=ACCESSIBILITY_ENABLED=0\n",
        atomos_modules::media::decoder_ranks()
    );
    for app in atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
    {
        let identifier = app.identifier.expect("an identifier");
        let unit = text(
            &image,
            &format!(
                "/usr/lib/systemd/user/{}",
                atomos_app_id::app_unit(identifier.word())
            ),
        );
        assert!(unit.contains(&told), "{identifier}:\n{unit}");
    }
    // The compositor starts the session's target once it serves, as its
    // session's display server (roadmap M0.203): its unit tells it which.
    let session = text(&image, "/etc/systemd/system/atomos-desktop@ada.service");
    assert!(
        session.contains(" --session-target atomos-desktop.target "),
        "{session}"
    );
    // Every service manager reads /usr/lib/systemd/user -- root's at an
    // SSH login, nobody's for a probe -- and each unit is ada's alone. The
    // session's target binds the graphical session and wants nothing.
    let target = text(&image, "/usr/lib/systemd/user/atomos-desktop.target");
    assert!(
        target.ends_with(
            "[Unit]\nDescription=The atomos Desktop's session\nConditionUser=ada\n\
             BindsTo=graphical-session.target\n"
        ),
        "{target}"
    );
    // What starts with the graphical session: the session's
    // infrastructure that asks for it, each linked to it, and nothing else
    // of the image's -- the Secret Service, started by its bus name alone,
    // is not among them.
    let wanted = format!("{PERSON_UNITS}/graphical-session.target.wants/");
    let mut started: Vec<String> = image
        .entries()
        .keys()
        .map(|key| format!("/{key}"))
        .filter_map(|path| path.strip_prefix(&wanted).map(str::to_owned))
        .collect();
    started.sort();
    assert_eq!(
        started,
        ["atomos-clocks-alarms.service", "atomos-search.service"]
    );
    let apps = atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App);
    for app in apps {
        let identifier = app.identifier.expect("an identifier");
        let unit = format!("app-{identifier}.service");
        // Under /usr, which only the image writes: a service judging an
        // app by its unit takes the unit's file for the image's (R22.35).
        let service = text(&image, &format!("/usr/lib/systemd/user/{unit}"));
        for line in [
            // Its program as a GApplication service: started by the bus,
            // it shows the window the call asks, and no other.
            format!("ExecStart=/usr/bin/{} --gapplication-service\n", app.name),
            "ConditionUser=ada\n".to_owned(),
            "PartOf=graphical-session.target\n".to_owned(),
            // A D-Bus service of its identifier, which the bus starts for
            // a launcher (decision 0239).
            format!("Type=dbus\nBusName={identifier}\n"),
            "Slice=app.slice\n".to_owned(),
            // Closed stays closed.
            "Restart=no\n".to_owned(),
            // All an unprivileged service manager can lay on it.
            "NoNewPrivileges=yes\n".to_owned(),
            // But set-user-ID programs' refusal, for an app that opens
            // beneath a directory with openat2(2), which its rule answers
            // ENOSYS (REQ-PERM-280): its row says which.
            if app.opens_beneath {
                "# RestrictSUIDSGID= left out: it opens files beneath a directory with \
                 openat2(2)"
                    .to_owned()
            } else {
                "RestrictSUIDSGID=yes\n".to_owned()
            },
            "SystemCallArchitectures=native\n".to_owned(),
            // The manager's environment loads no code into it, as the
            // Console's host service trusts the Console's unit (M22.24).
            "UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n".to_owned(),
        ] {
            assert!(service.contains(&line), "{line:?} in {service}");
        }
        assert!(!service.contains("After="), "{service}");
        assert!(!image.exists(&format!("/etc/systemd/user/{unit}")));
        // The session bus starts the app for its name by that unit.
        let bus_file = text(
            &image,
            &format!("/usr/share/dbus-1/services/{identifier}.service"),
        );
        assert!(
            bus_file.ends_with(&format!(
                "[D-BUS Service]\nName={identifier}\nExec=/bin/false\n\
                 SystemdService=app-{identifier}.service\n"
            )),
            "{bus_file}"
        );
    }
}

/// Requirement: each place of the person's home a part of the shell binds
/// is made at every start, the person's and `0700`, only where it is not
/// there, its base directory first -- so that a setting the person changes
/// in their first session is in the place the bar reads (the coordinator's
/// ruling (b) of 2026-12-23) -- and made by the person, holding no right,
/// once her home's filesystem is mounted, before any part that binds one
/// (D-20261226-1659). Technique: the image's rule and the person's unit
/// read back against the units' binds, all from one list. Oracle:
/// `tmpfiles.d(5)`'s `d` and its `:` prefix, systemd.exec(5)'s binds,
/// `User=`, `CapabilityBoundingSet=`, `ProtectHome=`, `BindPaths=` and
/// `RequiresMountsFor=`, and systemd.unit(5)'s `Wants=`: a place not made
/// is one a part does not see, never a part that does not start.
#[test]
fn each_place_of_her_home_the_shell_binds_is_made_hers_by_her_before_her_session() {
    let image = build(&desktop(""), &Recording::default());
    let rules = text(&image, atomos_modules::storage::SESSION_PLACES);
    let places = atomos_config::schema::desktop::places_unit("ada");
    let made = text(&image, &format!("/etc/systemd/system/{places}"));
    for line in [
        "\nUser=ada\n",
        "\nType=oneshot\n",
        "\nRemainAfterExit=yes\n",
        "\nExecStart=/usr/bin/systemd-tmpfiles --create --prefix=/home/ada /etc/atomos/session-places.conf\n",
        "\nRequiresMountsFor=/home/ada\n",
        "\nBindPaths=/home/ada\n",
        "\nProtectHome=tmpfs\n",
        "has ProtectHome narrowed to tmpfs",
        "\nCapabilityBoundingSet=\n",
        "\nProtectSystem=strict\n",
        "\nWantedBy=multi-user.target\n",
    ] {
        assert!(made.contains(line), "{line:?} in {made}");
    }
    // Started at boot for every person of the desktop's, not only by the
    // session that wants it: its link, and the preset's line that enables
    // it.
    assert!(image.exists(&format!(
        "/etc/systemd/system/multi-user.target.wants/{places}"
    )));
    assert!(
        text(&image, atomos_modules::systemd::presets::PRESET)
            .lines()
            .any(|line| line == format!("enable {places}")),
        "{}",
        text(&image, atomos_modules::systemd::presets::PRESET)
    );
    assert!(
        rules.contains(
            "d /home/ada/.config :0700 - - -
\
             d /home/ada/.config/dconf :0700 - - -
\
             d /home/ada/.local :0700 - - -
\
             d /home/ada/.local/state :0700 - - -
\
             d /home/ada/.local/state/atomos-compositor :0700 - - -
"
        ),
        "{rules}"
    );
    for part in atomos_programs::SHELL_PARTS {
        let unit = text(
            &image,
            &format!(
                "/etc/systemd/system/{}-{part}.service",
                atomos_programs::SHELL.name
            ),
        );
        for place in atomos_programs::SHELL_HOME_PLACES {
            let path = place.path("/home/ada");
            assert!(
                unit.contains(&format!("Paths=-{path}:")),
                "{path} in {unit}"
            );
            assert!(rules.contains(&format!("d {path} ")), "{path} in {rules}");
        }
        assert!(unit.contains(&format!("\nWants={places}\n")), "{unit}");
        assert!(!unit.contains(&format!("Requires={places}")), "{unit}");
        assert!(
            unit.lines()
                .filter_map(|line| line.strip_prefix("After="))
                .any(|after| after.split_whitespace().any(|one| one == places)),
            "{unit}"
        );
    }
    let bare = build("", &Recording::default());
    assert!(!bare.exists(atomos_modules::storage::SESSION_PLACES));
}

/// Requirement: the directory the compositor keeps the places of her
/// windows in is there before the compositor starts, hers and `0700` --
/// each directory of its path made by the same rule, none by another --,
/// bound writable into the compositor's unit alone, and seen by no other
/// unit the image lays (decision 0361; the coordinator's ruling of
/// 2026-12-25: one way, the person's own). Technique: the image's rule and
/// every unit it lays read back. Oracle: `tmpfiles.d(5)`'s `d` and its `:`
/// prefix, run by `systemd-tmpfiles-setup.service` before `sysinit.target`,
/// which a unit with its default dependencies starts after
/// (systemd.special(7)); systemd.exec(5)'s binds.
#[test]
fn the_compositor_s_state_is_hers_closed_and_written_by_its_unit_alone() {
    let image = build(&desktop(""), &Recording::default());
    let rules = text(&image, atomos_modules::storage::SESSION_PLACES);
    let [place] = atomos_programs::COMPOSITOR_HOME_PLACES;
    let path = place.path("/home/ada");
    assert_eq!(path, "/home/ada/.local/state/atomos-compositor");
    for made in place.made("/home/ada") {
        let rule = format!("d {made} :0700 - - -");
        assert!(rules.lines().any(|line| line == rule), "{rule} in {rules}");
    }
    let session = text(&image, "/etc/systemd/system/atomos-desktop@ada.service");
    let bind = format!("BindPaths=-{path}:/run/atomos-desktop/state/atomos-compositor");
    assert!(session.lines().any(|line| line == bind), "{session}");
    assert!(
        session.contains("--state /run/atomos-desktop/state/atomos-compositor"),
        "{session}"
    );
    assert!(!session.contains("DefaultDependencies=no"), "{session}");
    assert!(!session.contains("BindPaths=/run/user/"), "{session}");
    let units: Vec<String> = image
        .under("/etc/systemd")
        .into_iter()
        .map(|(unit, _)| format!("/{unit}"))
        .filter(|unit| unit != "/etc/systemd/system/atomos-desktop@ada.service")
        .collect();
    assert!(
        units.len() > atomos_programs::SHELL_PARTS.len(),
        "{units:?}"
    );
    for unit in units {
        let written = image
            .read(&unit)
            .map_or_else(Default::default, String::from_utf8_lossy);
        assert!(!written.contains(&path), "{unit} sees {path}: {written}");
    }
}

/// Requirement: under her account's bound an app falls before the session
/// it runs in: the compositor's process and each part of the shell are
/// weighed for memory at the system manager's own 0, below the 200 her
/// service manager gives each app, and said so in their units (the
/// coordinator's ruling of 2026-12-24). Technique: the
/// units read back. Oracle: systemd.exec(5)'s `OOMScoreAdjust=`.
#[test]
fn the_session_s_own_processes_are_weighed_below_her_apps_for_memory() {
    let image = build(&desktop(""), &Recording::default());
    let units = std::iter::once("atomos-desktop@ada".to_owned()).chain(
        atomos_programs::SHELL_PARTS
            .iter()
            .map(|part| format!("{}-{part}", atomos_programs::SHELL.name)),
    );
    for unit in units {
        let written = text(&image, &format!("/etc/systemd/system/{unit}.service"));
        assert_eq!(
            written
                .lines()
                .filter(|line| line.starts_with("OOMScoreAdjust="))
                .collect::<Vec<_>>(),
            ["OOMScoreAdjust=0"],
            "{unit}: {written}"
        );
    }
}

/// Verifies: REQ-BUS-176. Technique: scenario over the image a desktop's
/// file builds. Oracle: GTK 4's documented switch of its accessibility
/// backend, `GTK_A11Y=none` ("Running and debugging GTK applications").
///
/// The login screen, a GTK 4 program of its own account and bus, is
/// started without GTK's accessibility, once: it asks no owner of
/// `org.a11y.Bus` for an accessibility bus (D-20261226-1638,
/// attack-r62-1), where the desktop session's QEMU claim does not look.
#[test]
fn a_desktop_machine_starts_its_login_screen_without_gtk_s_accessibility() {
    use atomos_modules::desktop::GREETER;

    let image = build(&desktop(""), &Recording::default());
    let screen = text(&image, &format!("/etc/systemd/system/{GREETER}.service"));
    assert_eq!(
        screen
            .lines()
            .filter(|line| line.starts_with("Environment=GTK_A11Y="))
            .collect::<Vec<_>>(),
        ["Environment=GTK_A11Y=none"],
        "{screen}"
    );
}

/// Requirement: a desktop machine lays the login screen as a unit of the
/// system manager beside its compositor's (roadmap M22.366, Q-652): the
/// compositor in greeter mode leading a session of the greeter class on
/// the second console -- the first is the session's the machine opens as
/// it starts (decisions-r110 R110-1) -- through the PAM service
/// `atomos-greeter`, as that account; the login screen as the same account in the session slice of
/// the account's id as the image has it, three starts in a minute at most
/// (DQ-18); each wanted or bound by the other.
/// Technique: scenario over the image a desktop's file builds. Oracle:
/// systemd.unit(5), systemd.service(5), systemd.exec(5) -- what each
/// directive the units hold means.
#[test]
fn a_desktop_machine_lays_its_login_screen_as_a_unit_bound_to_its_compositor_s() {
    use atomos_modules::desktop::{GREETER, GREETER_SESSION, GREETER_SOCKET};

    let image = build(&desktop(""), &Recording::default());
    let passwd = text(&image, "/etc/passwd");
    let uid = passwd
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{GREETER}:x:")))
        .and_then(|rest| rest.split(':').next())
        .unwrap_or_else(|| panic!("no account {GREETER} in {passwd}"));
    let compositor = text(
        &image,
        &format!("/etc/systemd/system/{GREETER_SESSION}.service"),
    );
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-compositor --greeter\n".to_owned(),
        "Type=notify\n".to_owned(),
        format!("User={GREETER}\n"),
        format!("PAMName={GREETER}\n"),
        "TTYPath=/dev/tty2\n".to_owned(),
        "Environment=XDG_SESSION_CLASS=greeter\n".to_owned(),
        format!("RuntimeDirectory={GREETER_SESSION}\n"),
        "Restart=on-failure\n".to_owned(),
        "OnFailure=atomos-consoles.service\n".to_owned(),
        format!("Wants={GREETER}.service\n"),
        format!("BindsTo={GREETER}.service\n"),
    ] {
        assert!(compositor.contains(&line), "{line:?} in {compositor}");
    }
    // What the image's audit holds the session to runs it: the compositor
    // in greeter mode, and nothing else.
    assert_eq!(
        atomos_config::expectations::GREETER_SESSION_RUNS,
        [atomos_programs::COMPOSITOR.path, "--greeter"]
    );
    let screen = text(&image, &format!("/etc/systemd/system/{GREETER}.service"));
    for line in [
        // Told that the automatic sign-in failed: it starts only where the
        // session the machine opened as it started failed for good
        // (decisions-r110 R110-1, D-20270102-0530-24).
        "ExecStart=/usr/lib/atomos/atomos-greeter --login-socket \
         /run/atomos-login/de.ts13.atomos.Login --automatic-login-failed\n"
            .to_owned(),
        format!("User={GREETER}\n"),
        format!("Slice=user-{uid}-session.slice\n"),
        "Restart=on-failure\n".to_owned(),
        "RestartMode=direct\n".to_owned(),
        "RestartSec=1s\n".to_owned(),
        "StartLimitIntervalSec=60\n".to_owned(),
        "StartLimitBurst=3\n".to_owned(),
        "OnFailure=atomos-consoles.service\n".to_owned(),
        format!("BindsTo={GREETER_SESSION}.service\n"),
        format!("Environment=WAYLAND_DISPLAY={GREETER_SOCKET}\n"),
        "RestrictAddressFamilies=AF_UNIX\n".to_owned(),
    ] {
        assert!(screen.contains(&line), "{line:?} in {screen}");
    }
    // Ordered after its compositor and after the login daemon, whose
    // socket it connects to at once: a login screen started before either
    // would find no socket and spend its starts.
    let after: Vec<&str> = screen
        .lines()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(|units| units.split(' '))
        .collect();
    for unit in [
        format!("{GREETER_SESSION}.service"),
        "atomos-login.service".to_owned(),
    ] {
        assert!(after.contains(&unit.as_str()), "{unit} in {screen}");
    }
    // Its PAM service opens the session as the person's does.
    let pam = text(&image, "/etc/pam.d/atomos-greeter");
    assert!(
        pam.ends_with(
            "account  required  pam_unix.so\n\
             session  required  pam_unix.so\n\
             session  required  pam_systemd.so\n"
        ),
        "{pam}"
    );
}

#[test]
fn a_desktop_session_puts_the_consoles_back_on_the_screen_where_a_failure_starts_it() {
    use atomos_config::schema::desktop::{CONSOLES_HALTED_UNIT, CONSOLES_UNIT, RESCUE_UNITS};
    use atomos_modules::desktop::CONSOLES_DROP_IN;

    // Decision 0269: a desktop machine's kernel line keeps the consoles off
    // the screen; each unit puts them back, once, as root with no
    // capability and the first framebuffer alone of the devices, by its
    // number, without the default dependencies that would keep it from
    // running in emergency mode -- one for a failure, one for a failure
    // that halts.
    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, &format!("/etc/systemd/system/{CONSOLES_UNIT}"));
    let halted = text(
        &image,
        &format!("/etc/systemd/system/{CONSOLES_HALTED_UNIT}"),
    );
    for (unit, line) in [&unit, &halted].into_iter().flat_map(|unit| {
        [
            "Description=Put every console back on the screen\n",
            "DefaultDependencies=no\n",
            "ExecStart=/usr/lib/atomos/atomos-init consoles-onto-the-screen\n",
            "Type=oneshot\n",
            "User=root\n",
            "PrivatePIDs=yes\n",
            "StandardError=journal+console\n",
            "CapabilityBoundingSet=\n",
            "NoNewPrivileges=yes\n",
            "DevicePolicy=closed\n",
            "DeviceAllow=/dev/char/29:0 w\n",
            "ProtectSystem=strict\n",
        ]
        .map(|line| (unit, line))
    }) {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    // Nothing starts either but a failure: no target wants it.
    for unit in [&unit, &halted] {
        assert!(!unit.contains("WantedBy="), "{unit}");
    }
    // A shutdown ends the one a failed session starts, as every unit of the
    // boot's: a session that fails as an ordinary power-off stops it puts
    // nothing on the screen.
    assert!(unit.contains("\nConflicts=shutdown.target\n"), "{unit}");
    assert!(!unit.contains("\nSlice=system.slice\n"), "{unit}");
    // A shutdown waits for the one a unit whose failure halts the machine
    // starts, and never cancels it: that unit queues its start before the
    // halt (decision 0269 point 3). In systemd's own slice, which no
    // shutdown stops: the stop of a layer's slice would cancel that start
    // too (decision 0152 point 2).
    for line in ["\nBefore=shutdown.target\n", "\nSlice=system.slice\n"] {
        assert!(halted.contains(line), "{line:?} in {halted}");
    }
    assert!(!halted.contains("Conflicts="), "{halted}");
    // Emergency and rescue mode each start it before their shell.
    for rescue in RESCUE_UNITS {
        let drop_in = text(
            &image,
            &format!("/etc/systemd/system/{rescue}.d/{CONSOLES_DROP_IN}.conf"),
        );
        for line in [
            "Wants=atomos-consoles.service\n",
            "After=atomos-consoles.service\n",
        ] {
            assert!(drop_in.contains(line), "{line:?} in {drop_in}");
        }
    }
    // A machine without a desktop session carries none of it.
    let bare = build("", &Recording::default());
    for unit in [CONSOLES_UNIT, CONSOLES_HALTED_UNIT] {
        assert!(!bare.exists(&format!("/etc/systemd/system/{unit}")));
    }
    for rescue in RESCUE_UNITS {
        assert!(!bare.exists(&format!(
            "/etc/systemd/system/{rescue}.d/{CONSOLES_DROP_IN}.conf"
        )));
    }
}

/// Whether atomos Setup's install program's service in `image` wants
/// `atomos-consoles.service` and is ordered after it, as systemd reads the
/// unit: its own file and, where `with_the_drop_in`, the consoles' drop-in
/// beside it, each `Wants=` and `After=` line adding to the last.
fn setup_s_lines_reach_the_screen(
    image: &atomos_modulekit::rootfs::Rootfs,
    with_the_drop_in: bool,
) -> bool {
    use atomos_config::schema::desktop::CONSOLES_UNIT;
    use atomos_modules::desktop::CONSOLES_DROP_IN;

    let unit = "/etc/systemd/system/atomos-setup.service";
    let drop_in = format!("{unit}.d/{CONSOLES_DROP_IN}.conf");
    let read: String = [unit, drop_in.as_str()]
        .iter()
        .take(if with_the_drop_in { 2 } else { 1 })
        .filter(|path| image.exists(path))
        .map(|path| text(image, path))
        .collect();
    let named = |key: &str| {
        read.lines()
            .filter_map(|line| line.strip_prefix(key))
            .flat_map(str::split_whitespace)
            .any(|named| named == CONSOLES_UNIT)
    };
    named("Wants=") && named("After=")
}

#[test]
fn atomos_setup_s_lines_are_drawn_on_the_screen_of_a_machine_a_session_draws_on() {
    // Decision 0269 point 3 as amended 2026-12-28 (the coordinator's ruling
    // C27-b): a desktop machine's kernel line keeps the consoles off the
    // screen, and atomos Setup's line is the image's with its target after
    // it (decision 0260), so Setup puts the consoles on the screen before
    // its program says its first line -- by the one drop-in the rescue
    // modes have. Technique: example, and its breaker. Oracle: the unit as
    // systemd reads it, its own file and its drop-ins together.
    let image = build(&desktop(""), &Recording::default());
    assert!(image.exists("/etc/systemd/system/atomos-setup.service"));
    assert!(setup_s_lines_reach_the_screen(&image, true));
    // A machine with no session on a screen keeps its consoles there, and
    // needs none of it.
    let bare = build("", &Recording::default());
    assert!(bare.exists("/etc/systemd/system/atomos-setup.service"));
    assert!(!setup_s_lines_reach_the_screen(&bare, true));
    // The breaker: the drop-in left out of what systemd reads -- the tree
    // lets no test take a unit file the builder placed -- and Setup's lines
    // go to no screen.
    assert!(!setup_s_lines_reach_the_screen(&image, false));
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_consoles_unit_and_what_is_laid_over_the_rescue_modes_and_setup() {
    use atomos_config::schema::desktop::{CONSOLES_UNIT, RESCUE_UNITS};
    use atomos_modules::desktop::CONSOLES_DROP_IN;

    // Every word of the unit and of the drop-in over the units Debian's
    // systemd ships, and over atomos Setup's own unit (the third the one
    // writer lays it over, decision 0269 point 3 as amended 2026-12-28),
    // read by systemd itself; atomos-init and atomos-setup stood in for by
    // the build machine's `env`, as verify asks that the program is there.
    let image = build(&desktop(""), &Recording::default());
    let temporary = tempfile::Builder::new()
        .prefix("atomos-desktop-consoles-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let unit = text(&image, &format!("/etc/systemd/system/{CONSOLES_UNIT}")).replace(
        "ExecStart=/usr/lib/atomos/atomos-init ",
        "ExecStart=/usr/bin/env ",
    );
    let mut paths = vec![directory.join(CONSOLES_UNIT)];
    std::fs::write(&paths[0], unit).expect("the unit");
    for name in RESCUE_UNITS {
        let path = directory.join(name);
        std::fs::copy(
            std::path::Path::new("/usr/lib/systemd/system").join(name),
            &path,
        )
        .expect("Debian's unit");
        let drop_ins = directory.join(format!("{name}.d"));
        std::fs::create_dir_all(&drop_ins).expect("made");
        std::fs::write(
            drop_ins.join(format!("{CONSOLES_DROP_IN}.conf")),
            text(
                &image,
                &format!("/etc/systemd/system/{name}.d/{CONSOLES_DROP_IN}.conf"),
            ),
        )
        .expect("the drop-in");
        paths.push(path);
    }
    // atomos Setup's unit as the image writes it, with what it starts once
    // it succeeded, and the drop-in over it.
    for name in ["atomos-setup.service", "atomos-setup-restart.service"] {
        let path = directory.join(name);
        std::fs::write(
            &path,
            text(&image, &format!("/etc/systemd/system/{name}")).replace(
                "ExecStart=/usr/lib/atomos/atomos-setup",
                "ExecStart=/usr/bin/env",
            ),
        )
        .expect("the unit");
        paths.push(path);
    }
    let drop_ins = directory.join("atomos-setup.service.d");
    std::fs::create_dir_all(&drop_ins).expect("made");
    std::fs::write(
        drop_ins.join(format!("{CONSOLES_DROP_IN}.conf")),
        text(
            &image,
            &format!("/etc/systemd/system/atomos-setup.service.d/{CONSOLES_DROP_IN}.conf"),
        ),
    )
    .expect("the drop-in");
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
    let complaints: Vec<&str> = said
        .lines()
        .filter(|line| {
            ["ignoring", "bad unit file setting", "fatal error"]
                .iter()
                .any(|complaint| line.contains(complaint))
        })
        .collect();
    assert!(complaints.is_empty(), "systemd-analyze verify:\n{said}");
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
fn a_person_s_unit_whose_start_cannot_be_linked_is_refused_saying_so() {
    use atomos_modulekit::module::Legacy as _;

    // Where the link that starts the alarm service with the graphical
    // session goes, a directory: the step says what it could not do.
    let mut image = common::image();
    image
        .directory(
            "/usr/lib/systemd/user/graphical-session.target.wants/atomos-clocks-alarms.service",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let step = atomos_modulekit::step::Step::new(
        atomos_modules::desktop::ID,
        "a desktop for ada",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("person", "ada")
    .with("part", "alarms");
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
        said.contains("starting atomos-clocks-alarms.service with graphical-session.target"),
        "{said}"
    );
}

#[test]
fn the_session_s_unit_waits_for_its_person_s_account_and_without_one_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let config = common::alone(&desktop(""));
    let steps = atomos_modules::desktop::Desktop
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    let opened = steps
        .iter()
        .find(|step| step.summary == "Install ada's session of the atomos Desktop")
        .expect("the session's step");
    // After every install, with the account's bound: each reads the account
    // database, which the accounts' composer writes once the installs are
    // done.
    let summaries: Vec<&str> = steps.iter().map(|step| step.summary.as_str()).collect();
    assert_eq!(
        summaries[summaries.len() - 2..],
        [
            "Install ada's session of the atomos Desktop",
            "Hold ada's account to what the logins of a seat session may hold",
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
        "desktop: a session for \"ada\", and the image has no such account: the accounts' \
         composer makes it before its session"
    );
    assert!(!image.exists("/etc/systemd/system/atomos-desktop@ada.service"));
}

#[test]
fn a_desktop_session_carries_the_person_s_secret_service() {
    use atomos_modules::desktop::{
        SECRETS_BUS_FILE, SECRETS_BUS_NAME, SECRETS_PACKAGES, secrets_unit,
    };

    assert_eq!(secrets_unit().file(), "atomos-secret-service.service");
    // The specification's name, which the program takes.
    assert_eq!(SECRETS_BUS_NAME, "org.freedesktop.secrets");
    // The step installs what the service links and the bus it serves on,
    // and nothing else: its clients are the apps.
    let registry = atomos_modules::registry().expect("it registers");
    let plan =
        plan::derive(&common::alone(&desktop("")), &registry, &Auxiliary::new()).expect("a plan");
    let installs: Vec<&Vec<String>> = plan
        .steps
        .iter()
        .filter(|planned| planned.step.summary == "Install ada's Secret Service")
        .map(|planned| &planned.step.installs)
        .collect();
    assert_eq!(installs, [&["libssl3t64", "dbus-user-session"]]);
    let sandbox = Recording::default();
    let image = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in SECRETS_PACKAGES {
        assert!(asked.iter().any(|word| word == package), "{asked:?}");
    }
    let unit = text(
        &image,
        "/usr/lib/systemd/user/atomos-secret-service.service",
    );
    for line in [
        "Type=dbus\n",
        "BusName=org.freedesktop.secrets\n",
        "ConditionUser=ada\n",
        "ExecStart=/usr/lib/atomos/atomos-secret-service\n",
        // The session's infrastructure's slice.
        "Slice=session.slice\n",
        "NoNewPrivileges=yes\n",
        // It holds the person's secrets: none of its memory leaves it.
        "MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    // Its one starter is its bus name (decision 0242 as amended
    // 2027-01-01): its unit ends with its service, which no section
    // installs, and its bus file starts it.
    assert!(
        unit.ends_with("MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n"),
        "{unit}"
    );
    assert!(text(&image, SECRETS_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/false\n\
             SystemdService=atomos-secret-service.service\n"
    ));
}

/// Requirement: a desktop session's image lays the scan service -- its
/// account, its unit and its socket -- where the machine runs it
/// (`atomos_config::schema::desktop::scans`), and while the Desktop root does
/// not take it, until its reach is held to the scanners a browse found,
/// none of it; a machine without a desktop never (decision 0224, roadmap
/// M22.96 and M22.130). What the scan service's step lays is the module's
/// own test's, its package among it: OpenSSL, which the desktop installs
/// for other programs too, tells no image with the service from one
/// without. Technique: equivalence partitioning, a desktop machine and one
/// without a desktop. Oracle: the table of programs.
#[test]
fn a_desktop_session_lays_the_scan_service_where_the_machine_runs_it() {
    use atomos_modules::desktop::SCAN_SERVICE;

    let runs = atomos_config::schema::desktop::scans(&common::alone(&desktop("")));
    assert!(!runs, "not carried until its reach is held (M22.130)");
    for source in [desktop(""), String::new()] {
        let sandbox = Recording::default();
        let image = build(&source, &sandbox);
        let laid = atomos_config::schema::desktop::scans(&common::alone(&source));
        assert_eq!(
            atomos_modules::account::uid(&image, SCAN_SERVICE)
                .expect("the databases read")
                .is_some(),
            laid
        );
        assert_eq!(
            image.exists("/etc/systemd/system/atomos-scand.service"),
            laid
        );
        assert_eq!(
            image.exists("/etc/systemd/system/atomos-scand.socket"),
            laid
        );
    }
}

/// The names of the accounts the desktop's legacy part declares for
/// `config`.
fn desktop_accounts(config: &atomos_config::schema::Config) -> BTreeSet<String> {
    common::accounts::declared_accounts(&atomos_modules::desktop::Desktop, config)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// The accounts of the services whose steps of `steps` run as one of their
/// own, by the part each step lays: the drawing unit's, the grant of
/// realtime scheduling's, the scan service's, the login screen's and the
/// search feed's.
fn accounts_of_steps(steps: &[atomos_modulekit::step::Step]) -> BTreeSet<String> {
    steps
        .iter()
        .filter_map(|step| match step.inputs.get("part").map(String::as_str) {
            Some("drawing") => Some(atomos_config::accounts::DRAWING.name),
            Some("realtime") => Some(atomos_config::accounts::REALTIME.name),
            Some("scans") => Some(atomos_config::accounts::SCANNER.name),
            Some("greeter") => Some(atomos_config::accounts::GREETER.name),
            Some("login") => Some(atomos_config::accounts::LOGIN.name),
            Some("search") => Some(atomos_config::accounts::SEARCH_FEED.name),
            _ => None,
        })
        .map(str::to_owned)
        .collect()
}

/// Requirement: the desktop module declares the account of each service
/// of its own that runs as one -- the drawing unit's, and the grant of
/// realtime scheduling's, the scan service's, the login screen's, the
/// login daemon's and the search feed's where the Desktop root takes their
/// program -- exactly
/// where it plans the step that lays the service, and none on a machine
/// without a desktop; and the build makes each, a service's account with
/// no home and no way in (roadmap M3.207). Technique: equivalence
/// partitioning -- a desktop of every application, one of the session
/// alone, and a machine without one. Oracle: the steps the module plans
/// for the same configuration, by the part each lays.
#[test]
fn the_desktop_declares_its_services_accounts_where_it_plans_their_steps() {
    use atomos_modulekit::module::Legacy as _;

    for source in [desktop(""), choosing("  applications: []\n"), String::new()] {
        let config = common::alone(&source);
        let steps = atomos_modules::desktop::Desktop
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("its steps");
        let declared = desktop_accounts(&config);
        assert_eq!(declared, accounts_of_steps(&steps), "{source}");
        assert_eq!(
            declared.contains(atomos_config::accounts::DRAWING.name),
            !source.is_empty(),
            "{source}"
        );
    }
    let image = build(&desktop(""), &Recording::default());
    let passwd = text(&image, "/etc/passwd");
    for name in desktop_accounts(&common::alone(&desktop(""))) {
        assert!(
            passwd
                .lines()
                .any(|line| line.starts_with(&format!("{name}:"))
                    && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
            "{name} in {passwd}"
        );
    }
}

/// Requirement: the program, its socket and its unit are where the
/// configuration claims them and the build lays the program (decision
/// 0224), and its state directory is the state model's place of the
/// scanners' keys (decision 0094, roadmap M22.261). Technique: the one
/// value each, from each side. Oracle: the program's own constants,
/// `atomos_scand::serving`, and its keys' file, `atomos_scand::keys::FILE`.
#[test]
fn the_scan_service_is_where_the_configuration_claims_it() {
    use atomos_config::schema::desktop::{SCAND_SOCKET, SCAND_UNIT};

    assert_eq!(SCAND_SOCKET, atomos_scand::serving::SOCKET);
    assert_eq!(
        SCAND_UNIT,
        format!("{}.service", atomos_modules::desktop::SCAN_SERVICE)
    );
    let service = atomos_modules::desktop::scan_service();
    assert_eq!(service.program.argv(), [atomos_programs::SCAND.path]);
    // The state model's place is the keys' file's directory, which the
    // unit names as its own (decision 0094, roadmap M22.261).
    let place = atomos_config::state::SCANNER_KEYS;
    assert_eq!(
        std::path::Path::new(atomos_scand::keys::FILE).parent(),
        Some(std::path::Path::new(place.path))
    );
    assert_eq!(service.program.directories.state, [place.directory()]);
    assert_eq!(place.unit, Some(SCAND_UNIT));
    assert_eq!(
        service.listening.map(|listening| listening.path),
        Some(SCAND_SOCKET.to_owned())
    );
}

/// Verifies: REQ-ARG-17. Technique: partition (the scan service's one
/// start line, which no golden holds). Oracle: specification (the
/// program's tree, `atomos_scand::command_line::COMMAND_LINE`, reads the
/// words as a command to run).
#[test]
fn the_scan_service_s_start_line_is_read_by_its_program_s_tree() {
    let argv = atomos_modules::desktop::scan_service().program.argv();
    let (program, words) = argv.split_first().unwrap_or_else(|| panic!("{argv:?}"));
    assert_eq!(program, atomos_programs::SCAND.path);
    atomos_testkit::command_line::started(&atomos_scand::command_line::COMMAND_LINE, words)
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The scan service's unit as the desktop module writes it where the
/// machine runs the service, in a tree of its own.
fn scan_service_s_unit() -> atomos_modulekit::rootfs::Rootfs {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::systemd::install(
        &mut image,
        atomos_modules::desktop::ID,
        &atomos_modules::desktop::scan_service(),
    )
    .expect("its unit and its socket");
    image
}

/// Requirement: SC-18 -- the scan service's unit is held at 2.0 at most:
/// the ceiling it says, derived from its walls, which the booted machine
/// holds it to (`hardening:confined/atomos-scand.service`), is within it.
/// Technique: boundary value, the requirement's bound. Oracle: SC-18.
#[test]
fn the_scan_service_s_unit_says_a_ceiling_within_sc_18() {
    use atomos_config::schema::desktop::SCAND_UNIT;
    let unit = text(
        &scan_service_s_unit(),
        &format!("/etc/systemd/system/{SCAND_UNIT}"),
    );
    let ceiling = atomos_modules::systemd::exposure::said(&unit).expect("a ceiling");
    assert!(
        ceiling.0 <= 20,
        "{SCAND_UNIT} says {ceiling}, over SC-18's 2.0"
    );
}

/// Requirement: the scan service's unit scores under the ceiling it says,
/// which the booted machine holds it to
/// (`hardening:confined/atomos-scand.service`). Technique: the unit as the
/// desktop module writes it where the machine runs the service, scored
/// offline in a tree of its own. Oracle: `systemd-analyze security`'s own
/// `--threshold`, which fails a unit over it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_scan_service_under_its_ceiling() {
    use atomos_config::schema::desktop::SCAND_UNIT;

    let image = scan_service_s_unit();
    let unit = text(&image, &format!("/etc/systemd/system/{SCAND_UNIT}"));
    let ceiling = atomos_modules::systemd::exposure::said(&unit).expect("a ceiling");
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
    let program = root.join(&atomos_programs::SCAND.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let out = atomos_testkit::run::command("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={}", ceiling.0))
        .arg(SCAND_UNIT)
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(out.status.success(), "over {ceiling}: {score}");
    eprintln!("{score}");
}

/// Requirement: every image with a desktop session carries the person's
/// search service, started with the graphical session and by its bus name,
/// opening local sockets alone, under the whole unprivileged baseline --
/// `RestrictSUIDSGID=` among it, as its walk opens each directory name by
/// name with `openat(2)` (confinedwalk) -- declared the desktop shell's
/// provider of file results by a hidden entry under Files' name and icon;
/// and the feed of a home's changes, an instance for each connection to a
/// socket every person may connect to and none more than twice at once, an
/// account of its own
/// with `CAP_SYS_ADMIN` alone, under the baseline with fanotify's calls,
/// every home there to be opened, none written, and `openat2(2)` there to
/// open them with (decision 0205 point 6,
/// decision 0262 point 1, roadmap M22.48). Technique: an image built with a
/// desktop session and one without, each file read back whole. Oracle:
/// systemd.socket(5) (`Accept=yes`, `SocketMode=`, `MaxConnections=`,
/// `MaxConnectionsPerSource=`, per source UID for `AF_UNIX` since systemd
/// 256), systemd.exec(5) (`User=`, `AmbientCapabilities=`,
/// `ProtectHome=read-only`, `SystemCallFilter=`, `RestrictAddressFamilies=`),
/// the D-Bus specification's service file, and the Desktop Entry
/// Specification's `NoDisplay=` and `Implements=`; the feed's own socket
/// (`atomos_search_feed_interface::SOCKET`).
#[test]
fn a_desktop_session_carries_the_person_s_search_and_the_feed_of_their_home() {
    use atomos_modules::desktop::{
        SEARCH_BUS_FILE, SEARCH_ENTRY, SEARCH_FEED_SOCKET, search_feed, search_unit,
    };

    assert_eq!(SEARCH_FEED_SOCKET, atomos_search_feed_interface::SOCKET);
    assert_eq!(search_unit().file(), "atomos-search.service");
    assert_eq!(search_feed().program.name, "atomos-search-feed");
    let image = build(&desktop(""), &Recording::default());
    for (path, written) in [
        ("/usr/lib/systemd/user/atomos-search.service", SEARCH_UNIT),
        ("/etc/systemd/system/atomos-search-feed.socket", FEED_SOCKET),
        ("/etc/systemd/system/atomos-search-feed@.service", FEED),
        (SEARCH_BUS_FILE, SEARCH_BUS),
        (SEARCH_ENTRY, SEARCH_PROVIDER),
    ] {
        assert_eq!(text(&image, path), written, "{path}");
    }
    let started = [
        "/usr/lib/systemd/user/graphical-session.target.wants/atomos-search.service",
        "/etc/systemd/system/sockets.target.wants/atomos-search-feed.socket",
    ];
    for link in started {
        assert!(image.exists(link), "{link}");
    }
    // An instance for each connection, never a service of its own.
    assert!(!image.exists("/etc/systemd/system/atomos-search-feed.service"));
    // Without a desktop session, none of it.
    let bare = build("", &Recording::default());
    for path in [
        "/usr/lib/systemd/user/atomos-search.service",
        "/etc/systemd/system/atomos-search-feed.socket",
        "/etc/systemd/system/atomos-search-feed@.service",
        SEARCH_BUS_FILE,
        SEARCH_ENTRY,
    ]
    .into_iter()
    .chain(started)
    {
        assert!(!bare.exists(path), "{path}");
    }
}

/// Verifies: REQ-PERM-280. The feed, whose unit has `RestrictSUIDSGID=`
/// left out for the `openat2(2)` its row of the table of programs says it
/// opens beneath with, writes nowhere -- what makes the lift harmless
/// (decision 0205 point 6; the coordinator's ruling of 2026-12-24): the
/// file system read-only to it, no path made writable, no directory of its own, no
/// user of the moment, and no new privileges. Technique: the unit's
/// directives read back whole, each that could give it a place to write
/// looked for. Oracle: systemd.exec(5) -- `ProtectSystem=strict` leaves
/// `/dev`, `/proc` and `/sys` alone writable, which `PrivateTmp=` and the
/// `TemporaryFileSystem=` of `/dev/shm` make its own, in memory and gone
/// with it; `ReadWritePaths=` and the five kinds of `*Directory=` are the
/// ways out.
#[test]
fn the_feed_whose_suid_filter_is_lifted_writes_nowhere() {
    let unit = text(
        &build(&desktop(""), &Recording::default()),
        "/etc/systemd/system/atomos-search-feed@.service",
    );
    let directives: Vec<(&str, &str)> = unit
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .collect();
    let value = |name: &str| -> Vec<&str> {
        directives
            .iter()
            .filter(|(directive, _)| *directive == name)
            .map(|(_, value)| *value)
            .collect()
    };
    assert_eq!(value("RestrictSUIDSGID"), Vec::<&str>::new(), "{unit}");
    assert_eq!(value("ProtectSystem"), ["strict"], "{unit}");
    assert_eq!(value("ProtectHome"), ["read-only"], "{unit}");
    assert_eq!(value("NoNewPrivileges"), ["yes"], "{unit}");
    assert_eq!(value("User"), ["atomos-search-feed"], "{unit}");
    for way_out in [
        "ReadWritePaths",
        "StateDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "RuntimeDirectory",
        "ConfigurationDirectory",
        "BindPaths",
        "DynamicUser",
    ] {
        assert_eq!(value(way_out), Vec::<&str>::new(), "{way_out}: {unit}");
    }
}

/// The search service's unit, as the image carries it.
const SEARCH_UNIT: &str = "# Written by atomos: atomos-search.service, a unit of ada's service \
manager.\n\
# Changes here are replaced on the next build; change the configuration instead.\n\
[Unit]\n\
Description=The person's search of their files' names\n\
ConditionUser=ada\n\
PartOf=graphical-session.target\n\
After=graphical-session.target\n\
\n\
[Service]\n\
Type=dbus\n\
BusName=de.ts13.atomos.Search\n\
ExecStart=/usr/lib/atomos/atomos-search serve\n\
Environment=WAYLAND_DISPLAY=/run/atomos-desktop/wayland-1\n\
Environment=XDG_SESSION_TYPE=wayland\n\
Environment=GSETTINGS_SCHEMA_DIR=/usr/share/atomos/desktop/schemas\n\
Environment=GST_PLUGIN_FEATURE_RANK=vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE\n\
Environment=GTK_A11Y=none\n\
Environment=ACCESSIBILITY_ENABLED=0\n\
# The session's infrastructure: the person's index of names, and the\n\
# desktop shell's provider of file names (decision 0205, roadmap M22.48).\n\
Slice=session.slice\n\
Restart=on-failure\n\
NoNewPrivileges=yes\n\
LockPersonality=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
SystemCallArchitectures=native\n\
UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\
RestrictAddressFamilies=AF_UNIX\n\
# Above what every app can leave in flight over Unix sockets, which the\n\
# kernel counts for all of the person's programs: so that this one goes on\n\
# passing descriptors whatever an app holds (rulebook R22.64).\n\
LimitNOFILE=65536\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n\
X-AtomosStartedBecause=The session's infrastructure: the person's index of names, and the desktop \
shell's provider of file names (decision 0205, roadmap M22.48).\n";

/// The feed's socket, as the image carries it.
const FEED_SOCKET: &str = "# Written by atomos: the socket of the atomos-search-feed service.\n\
# Changes here are replaced on the next build; change the configuration instead.\n\
[Unit]\n\
Description=The socket of: Feed a person's search service the changes of their home\n\
\n\
[Socket]\n\
ListenStream=/run/atomos-search-feed/de.ts13.atomos.SearchFeed\n\
Accept=yes\n\
SocketMode=0666\n\
DirectoryMode=0755\n\
MaxConnections=64\n\
MaxConnectionsPerSource=2\n\
\n\
[Install]\n\
WantedBy=sockets.target\n";

/// The feed's template, an instance of which serves each connection.
const FEED: &str = "# Written by atomos: the atomos-search-feed service.\n\
# Changes here are replaced on the next build; change the configuration instead.\n\
[Unit]\n\
Description=Feed a person's search service the changes of their home\n\
\n\
[Service]\n\
Type=simple\n\
Slice=workload.slice\n\
CPUWeight=100\n\
OOMScoreAdjust=500\n\
StandardInput=socket\n\
StandardOutput=journal\n\
StandardError=journal\n\
# By its stream (decision 0256): each instance ends with its connection, perhaps before journald \
has read its last lines.\n\
UnsetEnvironment=JOURNAL_STREAM\n\
ExecStart=/usr/lib/atomos/atomos-search-feed\n\
Restart=no\n\
User=atomos-search-feed\n\
Group=atomos-search-feed\n\
MemoryMax=32M\n\
TasksMax=1\n\
\n\
# Decided by atomos, not by the service (§12).\n\
PrivateNetwork=yes\n\
IPAddressDeny=any\n\
RestrictAddressFamilies=none\n\
CapabilityBoundingSet=CAP_SYS_ADMIN\n\
AmbientCapabilities=CAP_SYS_ADMIN\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=read-only\n\
PrivateTmp=disconnected\n\
TemporaryFileSystem=/dev/shm:mode=1777,noexec\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
ProtectClock=yes\n\
ProtectHostname=yes\n\
# RestrictSUIDSGID= left out: it opens files beneath a directory with openat2(2), which the seccomp rule of \
RestrictSUIDSGID= answers ENOSYS as a whole, as it cannot read the flags openat2 holds in a struct \
(systemd.exec(5)); harmless, as it writes nowhere but what is its own \
unit's alone and gone when it stops -- ProtectSystem=strict, no writable path and no directory \
of its own -- so that no file it could make set-user-ID is there for another, and \
NoNewPrivileges=yes keeps whatever it runs from gaining by one.\n\
RemoveIPC=yes\n\
RestrictRealtime=yes\n\
RestrictNamespaces=yes\n\
LockPersonality=yes\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service memfd_secret\n\
SystemCallFilter=fanotify_init fanotify_mark\n\
SystemCallErrorNumber=EPERM\n\
MemoryDenyWriteExecute=yes\n\
SystemCallFilter=~shmat shmget\n\
NoExecPaths=/ /dev /tmp /var/tmp\n\
ExecPaths=/usr\n\
UMask=0077\n\
DevicePolicy=closed\n\
\n\
# Excepted from the baseline (§12, §5a): this unit feeds a person's search service the changes \
of their home's file system (decision 0205), and therefore makes the fanotify_init and \
fanotify_mark system calls, which @system-service leaves out; has ProtectHome narrowed to \
read-only, as it opens each home's mount point where the mount table names it, and writes none \
of it.\n\
X-AtomosExposure=1.4\n";

/// The session bus's file of the search service.
const SEARCH_BUS: &str = "# Written by atomos: the search service started for its name on the \
session bus (desktop).\n\
# Changes here are replaced on the next build; change the configuration instead.\n\
[D-BUS Service]\n\
Name=de.ts13.atomos.Search\n\
Exec=/bin/false\n\
SystemdService=atomos-search.service\n";

/// The search service's hidden desktop entry.
const SEARCH_PROVIDER: &str = "# Written by atomos: the search service, the desktop shell's provider \
of the overview's file results (desktop).\n\
# Changes here are replaced on the next build; change the configuration instead.\n\
[Desktop Entry]\n\
Type=Application\n\
Name=Files\n\
Icon=de.ts13.atomos.Files\n\
Exec=/usr/lib/atomos/atomos-search serve\n\
NoDisplay=true\n\
Implements=org.gnome.Shell.SearchProvider2;\n";

/// The step of the module's that holds ada's account to what every login
/// together may, as the planner makes it, with its id set to `uid`.
fn ada_s_bound(uid: &str) -> atomos_modulekit::step::Step {
    use atomos_modulekit::module::Legacy as _;

    let config = common::alone(&desktop(""));
    let mut step = atomos_modules::desktop::Desktop
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps")
        .into_iter()
        .find(|step| {
            step.summary == "Hold ada's account to what the logins of a seat session may hold"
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
    use atomos_modulekit::module::Legacy as _;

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
    let planned = atomos_config::accounts::id_of(&config.users, "ada").expect("ada's id");
    let step = ada_s_bound(&planned.to_string());
    for slice in [
        format!("user-{planned}.slice"),
        format!("user-{planned}-session.slice"),
    ] {
        assert!(
            step.writes.iter().any(|place| format!("{place:?}")
                .contains(&format!("{slice}.d/30-atomos-seat-account.conf"))),
            "{step:?}"
        );
    }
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
        "/etc/systemd/system/user-4242.slice.d/30-atomos-seat-account.conf",
    );
    assert!(
        held.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n"),
        "{held}"
    );
    // And her session slice, the shell's parts', as her account, within it:
    // not an account's own quarter, which `user-.slice` would give it by the
    // prefix of its name.
    let session = text(
        &image,
        "/etc/systemd/system/user-4242-session.slice.d/30-atomos-seat-account.conf",
    );
    assert!(
        session.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n")
            && session.contains("# ada's session slice, the desktop shell's parts'"),
        "{session}"
    );
    // An id that is none, and shares no machine is held to, no planner
    // makes.
    let why = held_on(&mut image, &ada_s_bound("ada")).expect_err("no id");
    assert!(
        why.contains("without the account, the shares and its id"),
        "{why}"
    );
    let mut unshared = ada_s_bound("4242");
    unshared
        .inputs
        .insert("shares".to_owned(), "none".to_owned());
    let why = held_on(&mut image, &unshared).expect_err("no shares");
    assert!(
        why.contains("without the account, the shares and its id"),
        "{why}"
    );
}

#[test]
fn a_desktop_session_s_machine_grants_realtime_scheduling_by_a_service_of_its_own() {
    use atomos_modules::desktop::{REALTIME_BUS_FILE, REALTIME_POLICY, realtime_policy};

    // Decision 0253: the grant's own account, its one capability, the two
    // directives of the baseline its work cannot live with lifted and said,
    // started by the system bus for its name; the bus's policy lets its
    // account alone own the name and everybody call it.
    let image = build(&desktop(""), &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-realtime.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-realtime\n",
        "Type=notify\n",
        "User=atomos-realtime\n",
        "CapabilityBoundingSet=CAP_SYS_NICE\n",
        "AmbientCapabilities=CAP_SYS_NICE\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProcSubset=pid\n",
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "TasksMax=4\n",
        // A call of the bus's largest size held, and never given up on.
        "MemoryMax=96M\n",
        "StartLimitIntervalSec=0\n",
        "Restart=on-failure\nRestartSec=1s\nRestartSteps=6\nRestartMaxDelaySec=1min\n",
        // In the base's agent layer, beside no flood of the workload's
        // (decision 0152, measurement 0424).
        "Slice=base-agent.slice\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    for lifted in ["RestrictRealtime=", "ProtectProc="] {
        assert!(!unit.contains(lifted), "{lifted} in {unit}");
    }
    assert!(unit.contains("has RestrictRealtime lifted"), "{unit}");
    // Started by the bus alone: nothing wants it.
    assert!(!unit.contains("WantedBy="), "{unit}");
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-realtime:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // XML from its first line: the bus reads a file with a `#` line as no
    // configuration and goes on refusing every call to the name.
    let policy = text(&image, REALTIME_POLICY);
    assert_eq!(policy, realtime_policy());
    assert!(policy.starts_with("<!-- Written by atomos: "), "{policy}");
    assert!(
        !policy.lines().any(|line| line.starts_with('#')),
        "{policy}"
    );
    for line in [
        "<policy user=\"atomos-realtime\">\n    <allow own=\"org.freedesktop.RealtimeKit1\"/>\n",
        "<policy context=\"default\">\n    <allow send_destination=\"org.freedesktop.RealtimeKit1\"/>\n",
    ] {
        assert!(policy.contains(line), "{line:?} in {policy}");
    }
    assert!(text(&image, REALTIME_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=org.freedesktop.RealtimeKit1\nExec=/bin/false\n\
         User=atomos-realtime\nSystemdService=atomos-realtime.service\n"
    ));
    // Without a desktop session, none of it.
    let bare = build("", &Recording::default());
    assert!(!bare.exists("/etc/systemd/system/atomos-realtime.service"));
    assert!(!bare.exists(REALTIME_POLICY));
    assert!(!bare.exists(REALTIME_BUS_FILE));
}

/// Requirement: the configuration claims the grant of realtime scheduling
/// (`exhaustion:realtime_grant_beside_fork_bomb`) where, and as, the desktop
/// module lays it: on a machine with a desktop session and on no other, by
/// the name, object and interface the program owns and answers on, and
/// within the bound its canary goes unheard for before it demotes, by the
/// words its journal says a starvation with.
/// Technique: the one value each, from each side; a desktop session and
/// none. Oracle: the program's own constants, `atomos_realtime::service`
/// and `atomos_realtime::canary::{STARVED, UNHEARD_WORDS}`.
#[test]
fn the_grant_is_where_and_as_the_configuration_claims_it() {
    use atomos_config::expectations::GRANT_ANSWERS_WITHIN_MS;
    use atomos_config::schema::desktop::{
        REALTIME_BUS_NAME, REALTIME_CANARY_UNHEARD, REALTIME_OBJECT, realtime,
    };

    assert_eq!(
        REALTIME_CANARY_UNHEARD,
        atomos_realtime::canary::UNHEARD_WORDS
    );
    assert_eq!(REALTIME_BUS_NAME, atomos_realtime::service::NAME);
    assert_eq!(
        REALTIME_BUS_NAME,
        atomos_realtime::service::INTERFACE.word()
    );
    assert_eq!(REALTIME_OBJECT, atomos_realtime::service::PATH);
    assert_eq!(
        std::time::Duration::from_millis(u64::from(GRANT_ANSWERS_WITHIN_MS)),
        atomos_realtime::canary::STARVED
    );
    for (source, runs) in [(desktop(""), true), (String::new(), false)] {
        let config = common::alone(&source);
        let image = common::build_config(&config, &Recording::default());
        assert_eq!(realtime(&config), runs, "{source}");
        assert_eq!(
            image.exists("/etc/systemd/system/atomos-realtime.service"),
            runs,
            "{source}"
        );
    }
}

#[test]
fn the_name_the_bus_lets_the_grant_own_is_the_one_it_takes() {
    assert_eq!(
        atomos_modules::desktop::realtime_bus_file()
            .lines()
            .find_map(|line| line.strip_prefix("Name=")),
        Some(atomos_realtime::service::NAME)
    );
    assert_eq!(atomos_modules::desktop::REALTIME_SERVICE, "atomos-realtime");
}

/// The rows of a pairwise covering array over `factors` yes/no factors:
/// Kleitman and Spencer's construction, whose `n` rows cover every pair of
/// up to `C(n - 1, ceil(n / 2))` factors -- the first row all no, and each
/// factor's column, below it, one of the subsets of `ceil(n / 2)` of the
/// other `n - 1` rows. Any two such columns differ and meet, so that each
/// pair of factors is seen no-no in the first row, yes-yes where their
/// subsets meet, and yes-no and no-yes where each has a row the other has
/// not. Six rows for up to ten factors.
fn pairwise(factors: usize) -> Vec<Vec<bool>> {
    let mut rows = 2usize;
    loop {
        let weight = rows.div_ceil(2);
        let columns: Vec<u32> = (0..1u32 << (rows - 1))
            .filter(|subset| subset.count_ones() as usize == weight)
            .take(factors)
            .collect();
        if columns.len() == factors {
            return (0..rows)
                .map(|row| {
                    columns
                        .iter()
                        .map(|subset| row > 0 && subset & (1 << (row - 1)) != 0)
                        .collect()
                })
                .collect();
        }
        rows += 1;
    }
}

#[test]
fn the_covering_array_covers_every_pair_of_factors_both_ways() {
    // Requirement: the rows the choice of applications is tested by see
    // every two applications in all four combinations (pairwise testing).
    // Technique: an exhaustive check of the property over every pair, for
    // every count of factors up to twelve. Oracle: the definition of a
    // covering array of strength 2.
    for factors in 1..=12 {
        let rows = pairwise(factors);
        assert!(rows.iter().all(|row| row.len() == factors));
        for one in 0..factors {
            for other in (one + 1)..factors {
                for wanted in [(false, false), (false, true), (true, false), (true, true)] {
                    assert!(
                        rows.iter().any(|row| (row[one], row[other]) == wanted),
                        "{factors} factors, {one} and {other}: {wanted:?}"
                    );
                }
            }
        }
    }
    assert_eq!(pairwise(10).len(), 6);
}

/// The text of a desktop session for Ada whose block says `choice`.
fn choosing(choice: &str) -> String {
    format!("{}{choice}", desktop(""))
}

/// The names `programs` are written by in a configuration, as a list.
fn as_a_list(programs: &[&atomos_programs::Program]) -> String {
    let words: Vec<String> = programs
        .iter()
        .map(|program| atomos_config::schema::desktop::name(program))
        .collect();
    format!("[{}]", words.join(", "))
}

#[test]
fn a_desktop_carries_the_applications_its_configuration_chooses_said_either_way() {
    // Requirement: a desktop takes the applications its configuration
    // chooses, each with what it needs -- its unit, its file of the session
    // bus, its packages -- and the session's own, and an application not
    // chosen leaves none of them (the owner, 2026-12-22: the desktop in
    // sensible blocks; decision 0264 point 2). Technique: a pairwise
    // covering array over each application chosen or not, each row said
    // both ways -- the ones taken (`applications`) and the ones left out
    // (`without`) -- which build the same image (a metamorphic relation).
    // Oracle: the table's `desktop_of` of the row, and each program's
    // identifier and packages as its manifest declares them; and the
    // accounts it declares, the steps it plans (roadmap M3.207).
    use atomos_modulekit::module::Legacy as _;

    let every = atomos_programs::applications();
    // What any program a desktop may take declares: an application's, and
    // one every desktop takes -- the login daemon's TPM stack.
    let declared: BTreeSet<&str> = atomos_programs::desktop()
        .iter()
        .flat_map(|program| program.packages.iter().copied())
        .collect();
    for row in pairwise(every.len()) {
        let (chosen, left): (Vec<_>, Vec<_>) = every
            .iter()
            .copied()
            .zip(&row)
            .partition(|(_, chosen)| **chosen);
        let chosen: Vec<&atomos_programs::Program> =
            chosen.into_iter().map(|(program, _)| program).collect();
        let left: Vec<&atomos_programs::Program> =
            left.into_iter().map(|(program, _)| program).collect();
        let taken = atomos_programs::desktop_of(chosen.iter().copied());
        let image = build(
            &choosing(&format!("  applications: {}\n", as_a_list(&chosen))),
            &Recording::default(),
        );
        let under = |directory: &str| -> BTreeSet<String> {
            image
                .entries()
                .keys()
                .filter_map(|key| key.strip_prefix(directory))
                .filter(|name| !name.contains('/'))
                .map(str::to_owned)
                .collect()
        };
        let identifiers = taken
            .iter()
            .filter(|program| program.role == atomos_programs::Role::App)
            .filter_map(|program| program.identifier);
        assert_eq!(
            under("usr/lib/systemd/user/app-"),
            identifiers
                .clone()
                .map(|identifier| format!("{identifier}.service"))
                .collect::<BTreeSet<_>>(),
            "{row:?}"
        );
        let mut buses: BTreeSet<String> = identifiers
            .map(|identifier| format!("{identifier}.service"))
            .collect();
        buses.insert(format!(
            "{}.service",
            atomos_modules::desktop::SECRETS_BUS_NAME
        ));
        // The session's search, which every desktop carries.
        buses.insert(format!(
            "{}.service",
            atomos_modules::desktop::SEARCH_BUS_NAME
        ));
        if taken.contains(&&atomos_programs::CLOCKS_ALARMS) {
            buses.insert(format!(
                "{}.service",
                atomos_config::schema::desktop::ALARMS_BUS_NAME
            ));
        }
        assert_eq!(under("usr/share/dbus-1/services/"), buses, "{row:?}");
        // What the session's own step installs: the alarm step's and the
        // media module's packages may name one of an application's too.
        let config = common::alone(&choosing(&format!(
            "  applications: {}\n",
            as_a_list(&chosen)
        )));
        let steps = atomos_modules::desktop::Desktop
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("its steps");
        // The accounts it declares: those its steps' services run as.
        assert_eq!(
            desktop_accounts(&config),
            accounts_of_steps(&steps),
            "{row:?}"
        );
        let asked: BTreeSet<&str> = steps
            .iter()
            .find(|step| step.inputs.contains_key("programs"))
            .expect("the session's step")
            .installs
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            declared
                .iter()
                .filter(|package| asked.contains(**package))
                .copied()
                .collect::<BTreeSet<_>>(),
            taken
                .iter()
                .flat_map(|program| program.packages.iter().copied())
                .collect::<BTreeSet<_>>(),
            "{row:?}"
        );
        if !left.is_empty() {
            let without = build(
                &choosing(&format!("  without: {}\n", as_a_list(&left))),
                &Recording::default(),
            );
            assert_eq!(without.entries(), image.entries(), "{row:?}");
        }
    }
}

#[test]
fn a_desktop_without_a_choice_carries_every_application_and_with_none_the_session_alone() {
    // Requirement: the desktop alone gives the complete desktop, every
    // application (the coordinator's ruling: the default is the best); an
    // empty list gives the session alone -- the compositor, the Secret
    // Service, the grant of realtime scheduling and the Settings, there to be
    // opened and started by no target (rulebook R22.63), and no alarm
    // service and no broker that wakes the machine, which are the Clocks'
    // (decision 0138). Technique: boundary values of the choice. Oracle: the
    // table's `desktop` and `desktop_of`, and the alarm service's unit as the
    // module names it.
    let whole = build(&desktop(""), &Recording::default());
    let every = build(
        &choosing(&format!(
            "  applications: {}\n",
            as_a_list(&atomos_programs::applications())
        )),
        &Recording::default(),
    );
    assert_eq!(whole.entries(), every.entries());
    let alone = build(&choosing("  applications: []\n"), &Recording::default());
    let target = text(&alone, "/usr/lib/systemd/user/atomos-desktop.target");
    let settings = atomos_programs::SYSTEM_SETTINGS
        .identifier
        .expect("an identifier");
    assert!(
        alone.exists(&format!("/usr/lib/systemd/user/app-{settings}.service")),
        "the Settings are there to be opened"
    );
    assert!(!target.contains("Wants="), "{target}");
    let alarms = format!("/usr/lib/systemd/user/{}", atomos_wake_interface::SERVICE);
    assert_eq!(
        [&whole, &alone].map(|image| image.exists(&alarms)),
        [true, false]
    );
    assert_eq!(
        [&whole, &alone].map(|image| image.exists("/etc/systemd/system/atomos-wake.socket")),
        [true, false]
    );
}

/// Verifies: M22.37, REQ-PERM-110. Technique: decision table, act by principal. Oracle: dbus-daemon(1)'s semantics as the compiled policy judges them, and decision 0253.
/// The realtime grant's bus policy, as the desktop module writes it, compiles
/// by the bus's own compiler, and grants what its doc comment says: its account
/// alone owns the grant's name, and every account may call it -- who is granted
/// anything is the service's to judge (decision 0253).
#[test]
fn the_realtime_grant_s_bus_policy_compiles_and_lets_its_account_alone_own_the_name() {
    use atomos_bus_policy::{Accounts, Groups, Policy, Principal, Scope, compile_text};
    use atomos_modules::desktop::{REALTIME_POLICY, REALTIME_SERVICE};
    use atomos_realtime::service::NAME;

    let image = build(&desktop(""), &Recording::default());
    let accounts = Accounts::of(&text(&image, "/etc/passwd"), &text(&image, "/etc/group"));
    let compiled = compile_text(
        Policy::of(Scope::System),
        REALTIME_POLICY,
        &text(&image, REALTIME_POLICY),
        &accounts,
    )
    .unwrap_or_else(|error| panic!("it compiles: {}", atomos_error::said(&error)));
    assert!(compiled.set_aside.is_empty(), "{:?}", compiled.set_aside);
    let policy = compiled.policy;
    let id = |table: &std::collections::BTreeMap<String, u32>| {
        *table.get(REALTIME_SERVICE).expect("the grant's account")
    };
    let groups = Groups::of([id(&accounts.groups)]);
    let grant = Principal {
        uid: id(&accounts.users),
        groups: &groups,
    };
    let roots = Groups::of([0]);
    let root = Principal {
        uid: 0,
        groups: &roots,
    };
    let people = Groups::of([1000]);
    let person = Principal {
        uid: 1000,
        groups: &people,
    };
    assert!(policy.own(grant, NAME).allows());
    for other in [root, person] {
        let decision = policy.own(other, NAME);
        assert!(!decision.allows(), "{other} owns it by {decision}");
    }
    let ask = atomos_dbus::message::Message::method_call(
        "/org/freedesktop/RealtimeKit1",
        "MakeThreadRealtimeWithPID",
    )
    .and_then(|call| call.with_interface(atomos_realtime::service::INTERFACE))
    .expect("a call");
    for caller in [root, person] {
        let decision = policy.send(caller, &ask, &[":1.3", NAME]);
        assert!(decision.allows(), "{caller}: {decision}");
    }
}

/// Verifies: REQ-IMAGE-349. Technique: partition. Oracle: specification.
/// The alarm service states what it uses as typed needs, and its step is
/// the one of the desktop's that does (the desktop's steps: the alarm
/// service's, every other): GLib, GObject, GIO and `GStreamer` by their
/// sonames, and the bell's four elements.
#[test]
fn the_alarm_service_s_step_needs_its_libraries_and_its_bell_s_elements() {
    use std::collections::BTreeSet;

    use atomos_composition::Need;
    use atomos_engine::plan::{self, Auxiliary};
    use atomos_modules::desktop::{ID, alarms_needs};

    let registry = atomos_modules::registry().expect("it registers");
    let config = common::alone(&desktop(""));
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let needing: Vec<&atomos_modulekit::step::Step> = plan::steps_of(&plan, ID)
        .into_iter()
        .map(|planned| &planned.step)
        .filter(|step| !step.uses.is_empty())
        .collect();
    let [alarms] = needing.as_slice() else {
        panic!("one step of the desktop's needs: {needing:?}");
    };
    assert!(
        alarms.summary.contains("alarm service"),
        "{}",
        alarms.summary
    );
    let expected: BTreeSet<String> = [
        "interface:soname:libglib-2.0.so.0",
        "interface:soname:libgobject-2.0.so.0",
        "interface:soname:libgio-2.0.so.0",
        "interface:soname:libgstreamer-1.0.so.0",
        "interface:soname:libgstvideo-1.0.so.0",
        "interface:soname:libgstpbutils-1.0.so.0",
        "interface:slot:gst:element:oggdemux",
        "interface:slot:gst:element:vorbisdec",
        "interface:slot:gst:element:audioconvert",
        "interface:slot:gst:element:autoaudiosink",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let texts = |needs: &mut dyn Iterator<Item = &Need>| -> BTreeSet<String> {
        needs.map(Need::text).collect()
    };
    assert_eq!(texts(&mut alarms.uses.iter()), expected);
    assert_eq!(texts(&mut alarms_needs().iter()), expected);
}

/// Each start of a program of `person`'s an image lays, by the text of
/// what it is laid by (`laid`, a path and its text each), that does not
/// give it the person's mask: named, as the start it is.
///
/// - the logins through Debian's sessions -- an SSH login, the person's own
///   service manager through `common-session-noninteractive`, and so every
///   unit it starts -- by atomos's part of those sessions, which sets the
///   mask for a person's login, as an Additional part after Debian's own
///   `pam_umask`, in interactive and other sessions alike;
/// - root's `runuser -l` into the account, by its stack's Debian's
///   sessions;
/// - every unit of the system's manager that runs as the person -- the
///   session's, its compositor's, the shell's parts, the sound server's --
///   by its own `UMask=`;
/// - every unit of the person's own service manager, by the manager's mask
///   it inherits, or its own `UMask=` where it sets one.
fn starts_unmasked(
    laid: &std::collections::BTreeMap<String, String>,
    person: &str,
) -> (usize, Vec<String>) {
    use atomos_program_manifest::PERSON_UMASK;

    let mask = format!("UMask={PERSON_UMASK}");
    let said = |path: &str| laid.get(path).map_or("", String::as_str);
    let mut starts = 0;
    let mut missing = Vec::new();
    let profile = said(atomos_modules::users::MASK_PROFILE);
    starts += 1;
    if !profile.contains(&atomos_config::accounts::persons_mask_in_a_session())
        || !profile
            .lines()
            .any(|line| line == "Session-Type: Additional")
        || profile
            .lines()
            .any(|line| line.starts_with("Session-Interactive-Only:"))
    {
        missing.push("the logins through Debian's sessions".to_owned());
    }
    starts += 1;
    if !said("/etc/pam.d/runuser-l")
        .lines()
        .any(|line| line == "@include common-session")
    {
        missing.push("root's runuser -l".to_owned());
    }
    for (path, text) in laid {
        let lines: Vec<&str> = text.lines().collect();
        let system = path.starts_with("/etc/systemd/system/")
            || path.starts_with("/usr/lib/systemd/system/");
        if system && lines.contains(&format!("User={person}").as_str()) {
            starts += 1;
            if !lines.contains(&mask.as_str()) {
                missing.push(path.clone());
            }
        }
        if path.starts_with(atomos_modules::systemd::person::DIRECTORY)
            && path.ends_with(".service")
        {
            starts += 1;
            if lines
                .iter()
                .any(|line| line.starts_with("UMask=") && *line != mask)
            {
                missing.push(path.clone());
            }
        }
    }
    (starts, missing)
}

/// Verifies: REQ-PERM-295. Technique: decision table of every start of a
/// program of the person's a desktop image lays -- the logins through
/// Debian's sessions, root's `runuser -l`, each unit of the system's
/// manager run as the person, each unit of the person's own manager --
/// with one breaker per kind of start. Oracle: the coordinator's decision
/// of 2027-01-01 (attack-r60-2), systemd.exec(5)'s `UMask=` and its
/// inheritance by a user manager's units, `pam_umask(8)`'s `umask=` and
/// `nousergroups`, and pam-auth-update(8)'s `Session-Interactive-Only`.
#[test]
fn every_start_of_a_person_s_program_the_image_lays_gives_it_the_person_s_mask() {
    let image = build(&desktop(""), &Recording::default());
    let laid: std::collections::BTreeMap<String, String> = image
        .entries()
        .keys()
        .filter(|key| {
            key.contains("/systemd/") || key.contains("pam-configs/") || key.contains("pam.d/")
        })
        .filter_map(|key| {
            let path = format!("/{key}");
            image
                .read(&path)
                .map(|bytes| (path, String::from_utf8_lossy(bytes).into_owned()))
        })
        .collect();
    let (starts, missing) = starts_unmasked(&laid, "ada");
    assert_eq!(missing, Vec::<String>::new());
    // The session's own unit and the Console's host service among them.
    for path in [
        "/etc/systemd/system/atomos-desktop@ada.service",
        "/usr/lib/systemd/user/atomos-console-host.service",
    ] {
        assert!(laid.contains_key(path), "{path}");
    }
    assert!(starts > 4, "{starts}");
    // The breakers, one of each kind of start: each laid without the mask
    // is named, and no other.
    let without = |path: &str, line: &str| {
        let mut broken = laid.clone();
        let text = broken.get_mut(path).expect(path);
        *text = text.replace(line, "");
        starts_unmasked(&broken, "ada").1
    };
    let mask = format!("UMask={}\n", atomos_program_manifest::PERSON_UMASK);
    assert_eq!(
        without("/etc/systemd/system/atomos-desktop@ada.service", &mask),
        ["/etc/systemd/system/atomos-desktop@ada.service"]
    );
    assert_eq!(
        without(
            atomos_modules::users::MASK_PROFILE,
            "\trequired\tpam_umask.so"
        ),
        ["the logins through Debian's sessions"]
    );
    assert_eq!(
        without("/etc/pam.d/runuser-l", "@include common-session"),
        ["root's runuser -l"]
    );
    let mut wider = laid.clone();
    let host = "/usr/lib/systemd/user/atomos-console-host.service";
    let text = wider.get_mut(host).expect(host);
    *text = text.replace(&mask, "UMask=0022\n");
    assert_eq!(starts_unmasked(&wider, "ada").1, [host]);
    // A Primary part runs before Debian's own `pam_umask`, which would give
    // the group the owner's bits again.
    assert_eq!(
        without(
            atomos_modules::users::MASK_PROFILE,
            "Session-Type: Additional"
        ),
        ["the logins through Debian's sessions"]
    );
    let mut interactive = laid.clone();
    let profile = atomos_modules::users::MASK_PROFILE;
    interactive
        .get_mut(profile)
        .expect(profile)
        .push_str("Session-Interactive-Only: yes\n");
    assert_eq!(
        starts_unmasked(&interactive, "ada").1,
        ["the logins through Debian's sessions"]
    );
}
