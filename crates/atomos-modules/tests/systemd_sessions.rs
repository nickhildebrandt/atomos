// SPDX-License-Identifier: Apache-2.0

//! A unit's login session on one of the machine's consoles (Q-109, Q-154,
//! M12.1): the console's and logind's, a `/dev` of its own, and what of the
//! seat's devices it holds -- none, but where its program names them by
//! their nodes.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{
    self, Device, Network, PersonBus, RENDER_NODES, Screen, Service, Session, User,
};

use common::units::{directives, plain, unit_of};

/// A service that draws on the screen, as the kiosk's does.
fn on_the_screen() -> Service {
    Service {
        user: User::Fixed("kiosk".to_owned()),
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::NodesBound,
            bus: None,
        }),
        ..plain()
    }
}

#[test]
fn a_session_on_a_console_is_the_console_s_and_logind_s() {
    let unit = unit_of(&on_the_screen());
    let rendered = directives(&unit);
    for (directive, value) in [
        ("PAMName", "atomos-kiosk"),
        ("TTYPath", "/dev/tty1"),
        ("TTYReset", "yes"),
        ("TTYVHangup", "yes"),
        ("TTYVTDisallocate", "yes"),
        ("StandardInput", "tty-fail"),
        ("StandardOutput", "journal"),
        ("StandardError", "journal"),
        ("UtmpIdentifier", "tty1"),
        ("UtmpMode", "user"),
        ("RuntimeDirectoryMode", "0700"),
        ("Conflicts", "getty@tty1.service"),
        // The console is the one device it opens, and that closes the rest:
        // the screen and the input are logind's to hand over.
        ("DeviceAllow", "/dev/tty1 rw"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {unit}"
        );
    }
    assert!(
        unit.contains("After=getty@tty1.service systemd-user-sessions.service"),
        "{unit}"
    );
    // Whatever network it reaches, a compositor's clients talk to it locally
    // and udev tells it about screens and keyboards over netlink.
    assert_eq!(rendered["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK");
    let reaching = directives(&unit_of(&on_the_screen().reaching(Network::Internet)));
    assert_eq!(
        reaching["RestrictAddressFamilies"],
        "AF_UNIX AF_INET AF_INET6 AF_NETLINK"
    );
    // A program that draws in text: what it writes is the console's.
    let text = directives(&unit_of(&Service {
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::Text,
            bus: None,
        }),
        ..on_the_screen()
    }));
    assert_eq!(text["StandardOutput"], "tty");
    assert_eq!(text["StandardError"], "journal");
    // A compositor that names its devices by their nodes has the seat's
    // directories bound into its /dev; one that takes them from logind by
    // their numbers alone has the GPUs' render nodes, which it draws on,
    // and no card and no input device; a program that draws in text has
    // none of them.
    let bound = unit_of(&on_the_screen());
    assert!(
        bound.contains("BindPaths=/dev/tty1\nBindPaths=-/dev/dri -/dev/input\n"),
        "{bound}"
    );
    let session = |screen| {
        unit_of(&Service {
            session: Some(Session {
                pam: "atomos-desktop".to_owned(),
                console: 1,
                screen,
                bus: None,
            }),
            ..on_the_screen()
        })
    };
    for screen in [Screen::NodesFromLogind, Screen::Text] {
        let unit = session(screen);
        assert!(
            unit.contains("PrivateDevices=yes\nBindPaths=/dev/tty1\n"),
            "{unit}"
        );
        assert!(!unit.contains("/dev/dri/card"), "{screen:?}: {unit}");
        assert!(!unit.contains("/dev/dri "), "{screen:?}: {unit}");
        assert!(!unit.contains("-/dev/dri\n"), "{screen:?}: {unit}");
        assert!(!unit.contains("/dev/input"), "{screen:?}: {unit}");
    }
    assert!(!session(Screen::Text).contains("/dev/dri"));
    let drawing = session(Screen::NodesFromLogind);
    let render: Vec<&str> = drawing
        .lines()
        .filter_map(|line| line.strip_prefix("BindPaths="))
        .flat_map(str::split_whitespace)
        .filter(|path| path.contains("/dev/dri"))
        .collect();
    assert_eq!(render.len(), RENDER_NODES.count(), "{drawing}");
    for (path, number) in render.iter().zip(RENDER_NODES) {
        assert_eq!(*path, format!("-/dev/dri/renderD{number}"), "{drawing}");
    }
    let granted = unit_of(&Service {
        devices: vec![Device::GraphicsCompute],
        ..on_the_screen()
    });
    assert!(
        granted.contains("DeviceAllow=/dev/dri/renderD128 rw\nDeviceAllow=/dev/tty1 rw\n"),
        "{granted}"
    );
}

#[test]
fn a_session_that_cannot_be_said_is_refused() {
    for (service, why) in [
        (
            Service {
                user: User::Dynamic,
                ..on_the_screen()
            },
            "a dynamic user is nobody's",
        ),
        (
            Service {
                session: Some(Session {
                    pam: "../login".to_owned(),
                    console: 1,
                    screen: Screen::NodesBound,
                    bus: None,
                }),
                ..on_the_screen()
            },
            "is not the name of a PAM service",
        ),
        (
            Service {
                session: Some(Session {
                    pam: String::new(),
                    console: 1,
                    screen: Screen::NodesBound,
                    bus: None,
                }),
                ..on_the_screen()
            },
            "is not the name of a PAM service",
        ),
        (
            Service {
                session: Some(Session {
                    pam: "kiosk".to_owned(),
                    console: 0,
                    screen: Screen::NodesBound,
                    bus: None,
                }),
                ..on_the_screen()
            },
            "is not a virtual console",
        ),
        (
            Service {
                session: Some(Session {
                    pam: "kiosk".to_owned(),
                    console: 64,
                    screen: Screen::NodesBound,
                    bus: None,
                }),
                ..on_the_screen()
            },
            "is not a virtual console",
        ),
    ] {
        let said = systemd::install(&mut Rootfs::new(), &service)
            .expect_err(why)
            .to_string();
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_session_with_the_person_s_bus_has_its_socket_alone_of_the_runtime_directory() {
    let unit = unit_of(&Service {
        session: Some(Session {
            pam: "atomos-desktop".to_owned(),
            console: 1,
            screen: Screen::NodesFromLogind,
            bus: Some(PersonBus {
                uid: 1000,
                at: "/run/atomos-desktop/bus".to_owned(),
            }),
        }),
        ..on_the_screen()
    });
    // The socket, read-only, and left out where it is not there yet; the
    // rest of the person's runtime directory stays hidden.
    let rendered = directives(&unit);
    assert_eq!(
        rendered["BindReadOnlyPaths"],
        "-/run/user/1000/bus:/run/atomos-desktop/bus"
    );
    assert_eq!(rendered["ProtectHome"], "yes");
    // A session with no bus binds none.
    let without = unit_of(&on_the_screen());
    assert!(!without.contains("BindReadOnlyPaths="), "{without}");
}
