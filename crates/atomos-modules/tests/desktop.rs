// SPDX-License-Identifier: Apache-2.0

//! A desktop session's image: the browser, and the browser as what a page
//! opens in (Q-465, M12.16).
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
    use atomos_modules::desktop::{ALARMS_BUS_FILE, ALARMS_ENTRY, ALARMS_PACKAGES, alarms_unit};

    let (unit_file, wanted) = (alarms_unit().file(), alarms_unit().wanted());
    assert_eq!(unit_file, "/etc/systemd/user/atomos-clocks-alarms.service");
    assert_eq!(
        wanted,
        "/etc/systemd/user/graphical-session.target.wants/atomos-clocks-alarms.service"
    );

    let sandbox = Recording::default();
    let image = build(&desktop(""), &sandbox);
    let asked = sandbox.installed();
    for package in ALARMS_PACKAGES {
        assert!(asked.iter().any(|word| word == package), "{asked:?}");
    }
    let unit = text(&image, &unit_file);
    for line in [
        "Type=dbus\n",
        "BusName=de.ts13.atomos.Clocks.Alarms\n",
        "ExecStart=/usr/lib/atomos/atomos-clocks-alarms\n",
        "Slice=session.slice\n",
        "WantedBy=graphical-session.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(image.exists(&wanted));
    assert!(text(&image, ALARMS_BUS_FILE).ends_with(
        "[D-BUS Service]\nName=de.ts13.atomos.Clocks.Alarms\nExec=/bin/false\n\
             SystemdService=atomos-clocks-alarms.service\n"
    ));
    let entry = text(&image, ALARMS_ENTRY);
    for line in [
        "Name=Clocks\n",
        "Icon=de.ts13.atomos.Clocks\n",
        "NoDisplay=true\n",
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
    assert!(!bare.exists(&unit_file));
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
fn a_user_service_a_unit_cannot_name_as_given_is_refused() {
    let mut service = atomos_modules::desktop::alarms_unit();
    service.slice = "session slice";
    let refused = atomos_modules::systemd::install_user(
        &mut atomos_modulekit::rootfs::Rootfs::new(),
        &service,
    )
    .expect_err("refused")
    .to_string();
    assert!(
        refused.contains("\"session slice\" is no name a unit says"),
        "{refused}"
    );
    // A tree whose target's directory is a file: the link is said.
    let mut blocked = atomos_modulekit::rootfs::Rootfs::new();
    blocked
        .write(
            "/etc/systemd/user/graphical-session.target.wants",
            b"",
            0o644,
        )
        .expect("a file");
    let said = atomos_journal::said(
        &atomos_modules::systemd::install_user(
            &mut blocked,
            &atomos_modules::desktop::alarms_unit(),
        )
        .expect_err("not linked"),
    );
    assert!(said.contains("with graphical-session.target"), "{said}");
}
