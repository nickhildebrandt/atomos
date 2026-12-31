// SPDX-License-Identifier: Apache-2.0

//! A unit's login session on one of the machine's consoles (Q-109, Q-154,
//! M12.1): the console's and logind's, a `/dev` of its own, and what of the
//! seat's devices it holds -- none: logind hands them over.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{
    COMPOSITOR_OWN, Device, Kind, MESA_ENVIRONMENT, Network, PersonSockets, PersonsOwn, Pids,
    Preserved, ProgramManifest, Recovery, Restart, Root, SESSION_TYPE, Screen, Session, Slice,
    User,
};
use atomos_programs::{HomeBase, HomePlace};

use common::units::{directives, plain, unit_of, variable};

/// A program that draws on the screen, as the kiosk's does.
fn on_the_screen() -> ProgramManifest {
    ProgramManifest {
        name: "atomos-kiosk".to_owned(),
        user: User::Fixed("kiosk".to_owned()),
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::NodesFromLogind,
        }),
        ..plain()
    }
}

#[test]
fn a_program_that_draws_in_text_holds_its_console_itself() {
    // What it writes is the console's.
    let text = directives(&unit_of(&Service::declared(ProgramManifest {
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::Text,
        }),
        ..on_the_screen()
    })));
    assert_eq!(text["StandardOutput"], "tty");
    assert_eq!(text["StandardError"], "journal");
    // It holds the console as its terminal, which is the one device it
    // opens, and that closes the rest: the screen and the input are
    // logind's to hand over. It has no holder of its own.
    for (directive, value) in [
        ("TTYReset", "yes"),
        ("TTYVHangup", "yes"),
        ("TTYVTDisallocate", "yes"),
        ("StandardInput", "tty-fail"),
        ("DeviceAllow", "/dev/tty1 rw"),
    ] {
        assert_eq!(
            text.get(directive).map(String::as_str),
            Some(value),
            "{directive}"
        );
    }
    assert!(!text.contains_key("BindsTo"), "{text:?}");
}

#[test]
fn a_session_on_a_console_is_the_console_s_and_logind_s() {
    let unit = unit_of(&Service::declared(on_the_screen()));
    let rendered = directives(&unit);
    for (directive, value) in [
        ("PAMName", "atomos-kiosk"),
        // The console named to PAM, which makes the session the console's
        // for logind -- and no more: the console is its holder's.
        ("TTYPath", "/dev/tty1"),
        ("BindsTo", "atomos-kiosk-console.service"),
        ("StandardOutput", "journal"),
        ("StandardError", "journal"),
        ("UtmpIdentifier", "tty1"),
        ("UtmpMode", "user"),
        // PAM sets the session's runtime directory and bus last of all, to
        // the person's under /run/user, which the baseline hides: systemd
        // takes them out once PAM's environment is merged (systemd.exec(5)),
        // and a compositor's home with them (decision 0297, point 2).
        (
            "UnsetEnvironment",
            "XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS HOME",
        ),
        // A compositor's memory is never dumped (REQ-SEC-141).
        ("LimitCORE", "0"),
        ("RuntimeDirectoryMode", "0700"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {unit}"
        );
    }
    assert!(
        unit.contains("\nAfter=systemd-user-sessions.service\n"),
        "{unit}"
    );
    assert!(
        unit.contains("\nAfter=atomos-kiosk-console.service\n"),
        "{unit}"
    );
    // A compositor's unit holds no terminal and resets none, and its /dev
    // has no console in it: neither its end nor its giving the console up
    // can let the console go (decision 0293, rule 2).
    for absent in [
        "StandardInput=",
        "TTYReset=",
        "TTYVHangup=",
        "TTYVTDisallocate=",
        "/dev/tty1 rw",
        "BindPaths=/dev/tty1",
    ] {
        assert!(!unit.contains(absent), "{absent:?} in {unit}");
    }
    // Whatever network it reaches, a compositor's clients talk to it locally
    // and udev tells it about screens and keyboards over netlink.
    assert_eq!(rendered["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK");
    let reaching = directives(&unit_of(&Service::declared(
        on_the_screen().reaching(Network::Internet),
    )));
    assert_eq!(
        reaching["RestrictAddressFamilies"],
        "AF_UNIX AF_INET AF_INET6 AF_NETLINK"
    );
    // A compositor takes the seat's devices from logind by their numbers:
    // its /dev holds, of /dev/dri, exactly every GPU's nodes -- the cards'
    // primary nodes, card0 to card63, which Mesa names the handed card's
    // driver by, and the render nodes, renderD128 to renderD191 --, each
    // bound where it is, and no console, which its holder holds; a program
    // that draws in text holds its console alone.
    let session = |screen| {
        unit_of(&Service::declared(ProgramManifest {
            session: Some(Session {
                pam: "atomos-desktop".to_owned(),
                console: 1,
                screen,
            }),
            ..on_the_screen()
        }))
    };
    let bound = |unit: &str| -> Vec<String> {
        unit.lines()
            .filter_map(|line| line.strip_prefix("BindPaths="))
            .flat_map(str::split_whitespace)
            .map(str::to_owned)
            .collect()
    };
    let drawing = session(Screen::NodesFromLogind);
    let nodes: Vec<String> = (0..=63)
        .map(|number| format!("-/dev/dri/card{number}"))
        .chain((128..=191).map(|number| format!("-/dev/dri/renderD{number}")))
        .collect();
    assert_eq!(bound(&drawing), nodes, "{drawing}");
    assert!(
        drawing.contains("PrivateDevices=yes\nBindPaths=-/dev/dri/card0 "),
        "{drawing}"
    );
    let text = session(Screen::Text);
    assert_eq!(bound(&text), ["/dev/tty1"], "{text}");
    assert!(
        text.contains("PrivateDevices=yes\nBindPaths=/dev/tty1\n"),
        "{text}"
    );
    let granted = unit_of(&Service::declared(ProgramManifest {
        devices: vec![Device::GraphicsCompute],
        ..on_the_screen()
    }));
    assert!(
        granted.contains("DeviceAllow=/dev/dri/renderD128 rw\nPrivateDevices=yes\n"),
        "{granted}"
    );
}

/// Requirement: decision 0293, rule 2 -- a compositor's console is held,
/// for the session's life, by a unit of root's that holds it alone, and the
/// session ends with it. Technique: the units `install` writes for one
/// service, read line by line. Oracle: systemd.exec(5) (`TTYPath=`,
/// `StandardInput=tty-fail` makes the console the controlling terminal of
/// the process's session) and systemd.unit(5) (`BindsTo=`, `PartOf=`: a
/// stop or restart of the session's asked for reaches the holder, an end of
/// the session's own does not), and proc(5) (`oom_score_adj` -1000 takes a process out of the
/// out-of-memory killer's choice).
#[test]
fn a_compositor_s_console_is_held_by_a_unit_of_root_s_that_its_session_is_bound_to() {
    let mut rootfs = Rootfs::new();
    let session = Service {
        on_failure: vec!["atomos-consoles.service".to_owned()],
        ..Service::declared(on_the_screen())
    };
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &session).expect("installed");
    let holder = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/atomos-kiosk-console.service")
            .expect("the holder's unit")
            .to_vec(),
    )
    .expect("text");
    let rendered = directives(&holder);
    for (directive, value) in [
        ("ExecStart", "/usr/lib/atomos/atomos-init hold-the-console"),
        ("Type", "exec"),
        ("Restart", "no"),
        ("User", "root"),
        ("TTYPath", "/dev/tty1"),
        ("TTYReset", "yes"),
        ("TTYVHangup", "yes"),
        ("TTYVTDisallocate", "yes"),
        ("StandardInput", "tty-fail"),
        ("StandardOutput", "journal"),
        ("StandardError", "journal"),
        // Out of the out-of-memory killer's reach: root alone ends it.
        ("OOMScoreAdjust", "-1000"),
        ("DeviceAllow", "/dev/tty1 rw"),
        ("BindPaths", "/dev/tty1"),
        ("PrivateDevices", "yes"),
        // It reads its own process alone: the others are hidden from it.
        ("ProtectProc", "invisible"),
        ("CapabilityBoundingSet", ""),
        ("RestrictAddressFamilies", "none"),
        ("PartOf", "atomos-kiosk.service"),
        // In the agent's layer: a workload killed whole leaves it.
        ("Slice", "base-agent.slice"),
        // The session failed for good, or its console's holder gone: the
        // same unit starts.
        ("OnFailure", "atomos-consoles.service"),
    ] {
        assert_eq!(
            rendered.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {holder}"
        );
    }
    // It is the leader of its console's session itself, never a process of
    // a PID namespace's that systemd's process outside it leads.
    assert!(!holder.contains("PrivatePIDs"), "{holder}");
    // Nothing of the seat but the console, no session of logind's, and
    // started by its session alone: `PartOf=` follows a stop or restart,
    // never a start.
    for absent in ["/dev/dri", "/dev/input", "PAMName=", "[Install]"] {
        assert!(!holder.contains(absent), "{absent:?} in {holder}");
    }
    // No getty makes way for it: no image has one (D-20261226-1715).
    assert!(!holder.contains("getty"), "{holder}");
    // What it runs is what the image's audit declares it to run.
    assert_eq!(
        rendered.get("ExecStart").map(String::as_str),
        Some(
            atomos_config::expectations::CONSOLE_HOLDER_RUNS
                .join(" ")
                .as_str()
        ),
        "{holder}"
    );
    // A program that draws in text holds its console itself.
    let mut rootfs = Rootfs::new();
    let text = Service::declared(ProgramManifest {
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::Text,
        }),
        ..on_the_screen()
    });
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &text).expect("installed");
    assert!(!rootfs.exists("/etc/systemd/system/atomos-kiosk-console.service"));
}

/// The units of an image's `entries` that hang up a console as they start
/// (`TTYVHangup=`), and those of them not ordered after the unit that sets
/// the consoles' font, in an image that has it -- the keyboard module's
/// drop-in over it says so --: nothing of an image without it.
fn hanging_up_a_console(entries: &BTreeMap<String, Entry>) -> (BTreeSet<String>, BTreeSet<String>) {
    const UNITS: &str = "etc/systemd/system/";
    let font = systemd::CONSOLES_SET_UP;
    if !entries.contains_key(&format!("{UNITS}{font}.d/20-atomos-cached.conf")) {
        return Default::default();
    }
    let mut hanging = BTreeSet::new();
    let mut unordered = BTreeSet::new();
    for (path, entry) in entries {
        let Some(unit) = path.strip_prefix(UNITS).filter(|unit| !unit.contains('/')) else {
            continue;
        };
        let Content::File(text) = &entry.content else {
            continue;
        };
        let text = String::from_utf8_lossy(text);
        if !text.lines().any(|line| line == "TTYVHangup=yes") {
            continue;
        }
        hanging.insert(unit.to_owned());
        let ordered = text
            .lines()
            .filter_map(|line| line.strip_prefix("After="))
            .flat_map(str::split_whitespace)
            .any(|after| after == font);
        if !ordered {
            unordered.insert(unit.to_owned());
        }
    }
    (hanging, unordered)
}

/// Verifies: REQ-UPDATE-55. Technique: exhaustive over every example's
/// every machine, and a breaker. Oracle: systemd.unit(5), `After=`, and
/// systemd.exec(5), `TTYVHangup=`: the hang-up of a console ends the script
/// that sets the consoles' font where it runs still, the machine starts
/// with a failed unit, and a version on trial is not marked good. So every
/// unit that hangs up a console -- the holder of a desktop's, a kiosk's or
/// the login screen's console -- starts after it, in every image that has
/// both. The edge taken out of each is found by the same reading.
/// Escape: ESC-89.
#[test]
fn every_unit_that_hangs_up_a_console_starts_after_the_consoles_font_is_set() {
    let mut found = BTreeSet::new();
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, common::with_the_packages_groups());
        let (hanging, unordered) = hanging_up_a_console(image.entries());
        assert_eq!(unordered, BTreeSet::new(), "{machine}");
        // The breaker: the edge taken out of every unit that has it.
        let edge = format!(" {}", systemd::CONSOLES_SET_UP);
        let mut entries = image.entries().clone();
        for unit in &hanging {
            let path = format!("etc/systemd/system/{unit}");
            let Content::File(text) = &entries[&path].content else {
                panic!("{unit} is a file");
            };
            let text = String::from_utf8_lossy(text)
                .replace(&edge, "")
                .replace(&format!("After={}\n", systemd::CONSOLES_SET_UP), "");
            entries.insert(path, Entry::file(text, 0o644));
        }
        assert_eq!(hanging_up_a_console(&entries).1, hanging, "{machine}");
        found.extend(hanging);
    }
    // Not vacuous: the examples have a desktop, a kiosk and a login screen.
    for holder in [
        "atomos-desktop-console.service",
        "atomos-greeter-session-console.service",
        "atomos-kiosk-console.service",
    ] {
        assert!(found.contains(holder), "{holder} in {found:?}");
    }
}

/// Verifies: REQ-UPDATE-55. Technique: partition (a compositor's console's
/// holder, a session that draws in text, a compositor's session, a program
/// on no console; the caller's own order without the unit and with it).
/// Oracle: systemd.exec(5), `TTYVHangup=` -- a unit that hangs up its
/// console waits for the consoles' font, once, and no other does: the
/// session waits through its holder alone.
#[test]
fn a_unit_waits_for_the_consoles_font_where_it_hangs_up_its_console() {
    let font = systemd::CONSOLES_SET_UP;
    let waits = |unit: &str| {
        unit.lines()
            .filter_map(|line| line.strip_prefix("After="))
            .flat_map(str::split_whitespace)
            .filter(|after| *after == font)
            .count()
    };
    let text = ProgramManifest {
        session: Some(Session {
            pam: "atomos-kiosk".to_owned(),
            console: 1,
            screen: Screen::Text,
        }),
        ..on_the_screen()
    };
    for (program, times) in [(text, 1), (on_the_screen(), 0), (plain(), 0)] {
        let mut service = Service::declared(program);
        assert_eq!(waits(&unit_of(&service)), times);
        // Named by its caller as well, it is named once.
        service.after = vec![font.to_owned()];
        assert_eq!(waits(&unit_of(&service)), 1);
    }
    let mut rootfs = Rootfs::new();
    systemd::install(
        &mut rootfs,
        systemd::ID,
        &Service::declared(on_the_screen()),
    )
    .expect("installed");
    let holder = rootfs
        .read("/etc/systemd/system/atomos-kiosk-console.service")
        .expect("the holder's unit");
    assert_eq!(waits(&String::from_utf8_lossy(holder)), 1);
}

/// Requirement: decision 0293, rule 2 -- a console is held by its holder
/// alone. Technique: error guessing, the two ways a caller could hold one
/// otherwise. Oracle: the refusal's words.
#[test]
fn a_console_held_by_anything_but_its_holder_is_refused() {
    for (program, why) in [
        (
            ProgramManifest {
                console: Some(1),
                ..on_the_screen()
            },
            "a session's unit holds no console of its own",
        ),
        (
            ProgramManifest {
                console: Some(1),
                ..plain()
            },
            "is held by the holder of a compositor's session's console alone",
        ),
        (
            ProgramManifest {
                user: User::Root(Root::ConsoleHolder),
                kind: Kind::Exec,
                ..plain()
            },
            "the holder of a console holds one",
        ),
        (
            ProgramManifest {
                user: User::Root(Root::ConsoleHolder),
                kind: Kind::Exec,
                console: Some(64),
                ..plain()
            },
            "tty64 is not a virtual console",
        ),
    ] {
        let said = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(program),
        )
        .expect_err(why)
        .to_string();
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_compositor_s_confinement_says_how_mesa_draws_in_it() {
    // Every compositor that takes its devices from logind -- a desktop's, a
    // kiosk's -- draws in software with softpipe where it does, under
    // MemoryDenyWriteExecute, and keeps no shader cache on disk: said by
    // its confinement, after its unit's own environment and beside the
    // render nodes it draws on. A program that draws in text draws with no
    // Mesa, and its environment is its unit's own.
    let environment_of = |screen| {
        let unit = unit_of(&Service::declared(ProgramManifest {
            session: Some(Session {
                pam: "atomos-kiosk".to_owned(),
                console: 1,
                screen,
            }),
            environment: [(SESSION_TYPE, "wayland".to_owned())].into(),
            ..on_the_screen()
        }));
        let said: Vec<String> = unit
            .lines()
            .filter(|line| line.starts_with("Environment="))
            .map(str::to_owned)
            .collect();
        (unit, said)
    };
    let (drawing, said) = environment_of(Screen::NodesFromLogind);
    assert_eq!(
        said,
        [
            "Environment=XDG_SESSION_TYPE=wayland",
            "Environment=MESA_SHADER_CACHE_DISABLE=true",
        ],
        "{drawing}"
    );
    assert!(
        drawing.contains("-/dev/dri/renderD191\nEnvironment=MESA_SHADER_CACHE_DISABLE=true\n"),
        "{drawing}"
    );
    let (text, said) = environment_of(Screen::Text);
    assert_eq!(said, ["Environment=XDG_SESSION_TYPE=wayland"], "{text}");
}

/// Requirement: REQ-LOGIN-169 -- a login session on a console is opened
/// only by the units the image's audit lets hold one (D-20261226-1715).
/// Technique: equivalence partitioning of a session's unit by its name --
/// each of the set's, the kiosk's, the desktop's and the login screen's
/// compositor's as their modules name them, and one of another name.
/// Oracle:
/// `atomos_config::expectations::CONSOLE_SESSIONS`.
#[test]
fn a_session_is_written_only_for_the_units_the_audit_lets_hold_a_console() {
    let kiosk = format!("{}.service", atomos_config::schema::kiosk::UNIT);
    let desktop = format!("{}.service", atomos_modules::desktop::SESSION);
    let greeter = format!("{}.service", atomos_modules::desktop::GREETER_SESSION);
    assert_eq!(
        atomos_config::expectations::CONSOLE_SESSIONS
            .iter()
            .map(|session| session.unit)
            .collect::<Vec<_>>(),
        [kiosk.as_str(), desktop.as_str(), greeter.as_str()]
    );
    for name in [
        atomos_config::schema::kiosk::UNIT,
        atomos_modules::desktop::SESSION,
        atomos_modules::desktop::GREETER_SESSION,
    ] {
        let unit = unit_of(&Service::declared(ProgramManifest {
            name: name.to_owned(),
            ..on_the_screen()
        }));
        assert!(unit.contains("\nPAMName=atomos-kiosk\n"), "{unit}");
    }
    let said = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(ProgramManifest {
            name: "atomos-shell".to_owned(),
            ..on_the_screen()
        }),
    )
    .expect_err("a session of another unit")
    .to_string();
    assert!(
        said.contains("atomos-shell.service would open a login session on a console")
            && said.contains("CONSOLE_SESSIONS"),
        "{said}"
    );
}

#[test]
fn a_session_that_cannot_be_said_is_refused() {
    for (service, why) in [
        (
            ProgramManifest {
                user: User::Dynamic,
                ..on_the_screen()
            },
            "a dynamic user is nobody's",
        ),
        (
            ProgramManifest {
                session: Some(Session {
                    pam: "../login".to_owned(),
                    console: 1,
                    screen: Screen::NodesFromLogind,
                }),
                ..on_the_screen()
            },
            "is not the name of a PAM service",
        ),
        (
            ProgramManifest {
                session: Some(Session {
                    pam: String::new(),
                    console: 1,
                    screen: Screen::NodesFromLogind,
                }),
                ..on_the_screen()
            },
            "is not the name of a PAM service",
        ),
        (
            ProgramManifest {
                session: Some(Session {
                    pam: "kiosk".to_owned(),
                    console: 0,
                    screen: Screen::NodesFromLogind,
                }),
                ..on_the_screen()
            },
            "is not a virtual console",
        ),
        (
            ProgramManifest {
                session: Some(Session {
                    pam: "kiosk".to_owned(),
                    console: 64,
                    screen: Screen::NodesFromLogind,
                }),
                ..on_the_screen()
            },
            "is not a virtual console",
        ),
        // A value of the unit's own that its session's UnsetEnvironment=
        // would take away again: each refused by its name.
        (
            ProgramManifest {
                environment: [(variable("XDG_RUNTIME_DIR"), "/run/atomos-kiosk")]
                    .into_iter()
                    .map(|(name, value)| (name, value.to_owned()))
                    .collect(),
                ..on_the_screen()
            },
            "XDG_RUNTIME_DIR is taken out of a session's environment once PAM has run",
        ),
        (
            ProgramManifest {
                environment: [(variable("DBUS_SESSION_BUS_ADDRESS"), "unix:path=/run/bus")]
                    .into_iter()
                    .map(|(name, value)| (name, value.to_owned()))
                    .collect(),
                ..on_the_screen()
            },
            "DBUS_SESSION_BUS_ADDRESS is taken out of a session's environment once PAM has run",
        ),
        // A compositor's home, which names a place of the person's home
        // (decision 0297, point 2).
        (
            ProgramManifest {
                environment: [(variable("HOME"), "/home/ada")]
                    .into_iter()
                    .map(|(name, value)| (name, value.to_owned()))
                    .collect(),
                ..on_the_screen()
            },
            "HOME is taken out of a session's environment once PAM has run",
        ),
    ] {
        let said = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(service),
        )
        .expect_err(why)
        .to_string();
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_compositor_s_unit_that_says_how_mesa_draws_again_is_refused() {
    // How Mesa draws is the confinement's to say, once: a compositor's unit
    // that says it again in its own environment is refused, so that no two
    // lines of one unit can disagree -- and told so in one sentence, its
    // whole.
    for (name, value) in MESA_ENVIRONMENT {
        let said = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(ProgramManifest {
                environment: [(name, value.to_owned())].into(),
                ..on_the_screen()
            }),
        )
        .expect_err(name.word())
        .to_string();
        assert!(
            said.ends_with(&format!(
                ": {name} is said by a compositor's confinement, once, and never by its unit's \
                 own environment (measurement 0237)"
            )),
            "{said}"
        );
    }
}

/// Verifies: REQ-COMPOSITOR-22. Technique: partition -- each variable a
/// compositor's unit may say, and one of each kind it may not: a place of
/// the person's data and of their cursors, a library to load, a module
/// path; on a compositor's session and on a text one. Oracle:
/// specification, `COMPOSITOR_OWN`.
///
/// A compositor's environment is written whole (decision 0297, point 2):
/// its unit says the variables of `COMPOSITOR_OWN` and no other, and a
/// unit that says another is refused by its name; a text session's program
/// is no compositor, and its unit says what it says.
#[test]
fn a_compositor_s_unit_says_no_variable_but_its_own() {
    let with = |screen: Screen, name: &'static str| {
        systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(ProgramManifest {
                environment: [(variable(name), "1".to_owned())].into(),
                session: Some(Session {
                    pam: "atomos-kiosk".to_owned(),
                    console: 1,
                    screen,
                }),
                ..on_the_screen()
            }),
        )
    };
    // Mesa's, said once by the confinement already, is refused for that
    // (above).
    for name in COMPOSITOR_OWN.into_iter().filter(|name| {
        MESA_ENVIRONMENT
            .iter()
            .all(|(mesa, _)| mesa.word() != *name)
    }) {
        with(Screen::NodesFromLogind, name)
            .unwrap_or_else(|error| panic!("{name} refused: {}", atomos_error::said(&error)));
    }
    for name in [
        "XDG_DATA_HOME",
        "XCURSOR_PATH",
        "LD_LIBRARY_PATH",
        "GBM_BACKENDS_PATH",
    ] {
        let said = with(Screen::NodesFromLogind, name)
            .expect_err(name)
            .to_string();
        assert!(
            said.ends_with(&format!(
                ": {name} is no variable a compositor's unit says: its environment is written \
                 whole, its unit's own variables those of COMPOSITOR_OWN alone, so that it names \
                 no place of the person's home and no library or module to load (decision 0297, \
                 point 2)"
            )),
            "{said}"
        );
        with(Screen::Text, name).unwrap_or_else(|error| {
            panic!(
                "{name} refused a text session: {}",
                atomos_error::said(&error)
            )
        });
    }
}

#[test]
fn a_unit_shown_the_person_s_sockets_has_them_alone_of_the_runtime_directory() {
    // Partition: a session on the screen (the compositor's), and a unit of
    // the person's session that is none (the session manager's).
    let bus = Some(PersonSockets {
        uid: 1000,
        bus: "/run/atomos-desktop/bus".to_owned(),
        pipewire: None,
    });
    for program in [
        ProgramManifest {
            person_sockets: bus.clone(),
            ..on_the_screen()
        },
        ProgramManifest {
            person_sockets: bus.clone(),
            user: User::Fixed("ada".to_owned()),
            ..plain()
        },
    ] {
        let unit = unit_of(&Service::declared(program));
        // The socket, read-only, and left out where it is not there yet;
        // the rest of the person's runtime directory stays hidden.
        let rendered = directives(&unit);
        assert_eq!(
            rendered["BindReadOnlyPaths"],
            "-/run/user/1000/bus:/run/atomos-desktop/bus"
        );
        assert_eq!(rendered["ProtectHome"], "yes");
    }
    // The compositor's streams to PipeWire too: both sockets, in one line.
    let streaming = ProgramManifest {
        person_sockets: Some(PersonSockets {
            uid: 1000,
            bus: "/run/atomos-desktop/bus".to_owned(),
            pipewire: Some("/run/atomos-desktop/pipewire-0".to_owned()),
        }),
        ..on_the_screen()
    };
    assert_eq!(
        directives(&unit_of(&Service::declared(streaming)))["BindReadOnlyPaths"],
        "-/run/user/1000/bus:/run/atomos-desktop/bus \
         -/run/user/1000/pipewire-0:/run/atomos-desktop/pipewire-0"
    );
    // A session with no bus binds none.
    let without = unit_of(&Service::declared(on_the_screen()));
    assert!(!without.contains("BindReadOnlyPaths="), "{without}");
}

#[test]
fn what_is_on_the_screen_is_started_again_whatever_ended_it_and_never_given_up() {
    // A kiosk's units (M22.15): started again after any end, each wait
    // longer than the last up to its longest, with no start limit -- unlike
    // a service that recovers after a failure alone.
    let recovery = Recovery {
        first: "1s",
        steps: 6,
        last: "1min",
    };
    for (restart, expected) in [
        (Restart::Recovering(recovery), "on-failure"),
        (Restart::Persisting(recovery), "always"),
    ] {
        let unit = unit_of(&Service::declared(ProgramManifest {
            restart,
            ..on_the_screen()
        }));
        let rendered = directives(&unit);
        assert_eq!(rendered["Restart"], expected);
        assert_eq!(rendered["RestartSec"], "1s");
        assert_eq!(rendered["RestartSteps"], "6");
        assert_eq!(rendered["RestartMaxDelaySec"], "1min");
        assert!(unit.contains("StartLimitIntervalSec=0\n"), "{unit}");
        assert!(!rendered.contains_key("RestartForceExitStatus"));
    }
    // A wait that is no span of time is refused, as a recovering one's.
    let said = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(ProgramManifest {
            restart: Restart::Persisting(Recovery {
                first: "now",
                ..recovery
            }),
            ..on_the_screen()
        }),
    )
    .expect_err("no span of time")
    .to_string();
    assert!(
        said.contains("\"now\" is not a span of time a unit waits"),
        "{said}"
    );
}

#[test]
fn a_session_whose_group_connects_to_its_socket_opens_its_runtime_directory_to_the_group() {
    // A kiosk's compositor (M22.15): its program, another account in its
    // group, connects to the socket it serves under /run. The directory is
    // the group's to enter, once said; what the compositor makes stays its
    // own, but the socket it opens to the group itself.
    let connecting = ProgramManifest {
        directories: atomos_program_manifest::Directories {
            runtime: vec!["atomos-kiosk".to_owned()],
            group_access: atomos_program_manifest::GroupAccess::Connect,
            ..atomos_program_manifest::Directories::default()
        },
        ..on_the_screen()
    };
    let unit = unit_of(&Service::declared(connecting.clone()));
    assert_eq!(
        unit.matches("RuntimeDirectoryMode=").count(),
        1,
        "said once: {unit}"
    );
    let rendered = directives(&unit);
    assert_eq!(rendered["RuntimeDirectoryMode"], "0750");
    assert_eq!(rendered["UMask"], "0077");
    // Never a user of the moment's, whose group is its own.
    let said = systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &Service::declared(ProgramManifest {
            user: User::Dynamic,
            session: None,
            ..connecting
        }),
    )
    .expect_err("a user of the moment")
    .to_string();
    assert!(
        said.contains("a user of the moment shares its runtime directory with its group"),
        "{said}"
    );
}

#[test]
fn a_program_in_front_of_a_person_sees_no_process_but_its_own() {
    // A kiosk's program (M22.15): the first of a PID namespace of its own,
    // and in the group whose socket it connects to; said once for root,
    // whose units always are, and never where it is not asked.
    let program = ProgramManifest {
        pids: Pids::Own,
        stopped: atomos_program_manifest::Stopped::Within(std::time::Duration::from_secs(5)),
        groups: vec!["atomos-kiosk-screen".to_owned()],
        user: User::Fixed("kiosk".to_owned()),
        ..plain()
    };
    let unit = unit_of(&Service::declared(program.clone()));
    let rendered = directives(&unit);
    assert_eq!(rendered["PrivatePIDs"], "yes");
    // Killed five seconds into its stop, not ninety.
    assert_eq!(rendered["TimeoutStopSec"], "5s");
    assert_eq!(rendered["SupplementaryGroups"], "atomos-kiosk-screen");
    // Root runs what runs to its end, in a namespace its case decides on,
    // whatever the unit asks.
    let root = unit_of(&Service::declared(ProgramManifest {
        user: User::Root(atomos_program_manifest::Root::Storage),
        kind: atomos_program_manifest::Kind::Oneshot,
        groups: Vec::new(),
        pids: Pids::Machine,
        ..program.clone()
    }));
    assert_eq!(root.matches("PrivatePIDs=yes").count(), 1, "{root}");
    let shared = unit_of(&Service::declared(ProgramManifest {
        pids: Pids::Machine,
        ..program
    }));
    assert!(!shared.contains("PrivatePIDs"), "{shared}");
}

/// The places of the home the test's program sees: one read, one written,
/// and a second below a base another is below, whose variable is said once.
const PLACES: [HomePlace; 3] = [
    HomePlace {
        base: HomeBase::Config,
        name: "dconf",
        writes: false,
    },
    HomePlace {
        base: HomeBase::Cache,
        name: "fontconfig",
        writes: true,
    },
    HomePlace {
        base: HomeBase::Config,
        name: "thing",
        writes: true,
    },
];

/// A program of a person's session -- a system unit of the person's, as
/// the shell's parts are -- in the person's session slice, seeing of the
/// person's own what it is given.
fn of_the_person_s_session() -> ProgramManifest {
    let mut program = ProgramManifest {
        user: User::Fixed("ada".to_owned()),
        slice: Slice::Session(1000),
        oom_score_adjust: Some(0),
        persons_own: Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &PLACES,
            runtime: true,
        }),
        ..plain()
    };
    program.directories.runtime.push("thing".to_owned());
    program
}

/// Requirement: a program of a person's session runs in the person's
/// session slice and sees the person's runtime directory -- the bus, the
/// settings' notification file -- and the places of the home it is given,
/// read-only where it only reads, and nothing else of the home the baseline
/// hides (D-20261222-2030, D-20261223-0720-3); and it is weighed for
/// memory as it is told, where a service told nothing says its layer's. Technique: the
/// unit read back, directive by directive; a base two places are below
/// said once.
/// Oracle: systemd.exec(5)'s binds and systemd.resource-control(5)'s
/// `Slice=`, and the variables GLib, GDBus and dconf read
/// (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_CONFIG_HOME`,
/// `XDG_CACHE_HOME`).
#[test]
fn a_program_of_a_person_s_session_sees_their_runtime_and_settings_below_its_own() {
    let unit = unit_of(&Service::declared(of_the_person_s_session()));
    let rendered = directives(&unit);
    assert_eq!(rendered["Slice"], "user-1000-session.slice");
    // Weighed, not killed whole: the session slice's parts are started
    // again one by one by the session's unit.
    assert!(!unit.contains("OOMPolicy="), "{unit}");
    assert_eq!(rendered["OOMScoreAdjust"], "0");
    // A service told no weight says its layer's, the workload's for a
    // declared one (decision 0152 §5 as amended 2026-12-27).
    assert_eq!(
        directives(&unit_of(&Service::declared(plain())))["OOMScoreAdjust"],
        "500"
    );
    assert_eq!(rendered["User"], "ada");
    // Its own runtime directory, the person's below it.
    assert_eq!(rendered["RuntimeDirectory"], "thing");
    for line in [
        "BindPaths=/run/user/1000:/run/thing/runtime",
        "BindReadOnlyPaths=-/home/ada/.config/dconf:/run/thing/config/dconf",
        "BindPaths=-/home/ada/.cache/fontconfig:/run/thing/cache/fontconfig",
        "BindPaths=-/home/ada/.config/thing:/run/thing/config/thing",
        "Environment=XDG_RUNTIME_DIR=/run/thing/runtime",
        "Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/thing/runtime/bus",
        "Environment=XDG_CONFIG_HOME=/run/thing/config",
        "Environment=XDG_CACHE_HOME=/run/thing/cache",
        // The rest of the home stays hidden.
        "ProtectHome=yes",
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line}: {unit}"
        );
    }
    assert_eq!(
        unit.lines()
            .filter(|written| written.starts_with("Environment=XDG_CONFIG_HOME="))
            .count(),
        1,
        "{unit}"
    );
}

/// Requirement: a program of a person's session that does not see the
/// person's runtime directory -- the compositor, shown the person's bus
/// alone -- is bound nothing of it and told none of its variables, and sees
/// the places of the home it is given: the one it writes writable, below
/// the base's word (decision 0361). Technique: the unit read back, against
/// the same program seeing the runtime directory. Oracle: systemd.exec(5)'s
/// binds and the XDG Base Directory Specification's `XDG_STATE_HOME`.
#[test]
fn a_program_that_does_not_see_the_person_s_runtime_is_bound_its_places_alone() {
    const STATE: [HomePlace; 1] = [HomePlace {
        base: HomeBase::State,
        name: "thing",
        writes: true,
    }];
    let mut program = of_the_person_s_session();
    program.persons_own = Some(PersonsOwn {
        uid: 1000,
        home: "/home/ada".to_owned(),
        places: &STATE,
        runtime: false,
    });
    let unit = unit_of(&Service::declared(program));
    for line in [
        "BindPaths=-/home/ada/.local/state/thing:/run/thing/state/thing",
        "Environment=XDG_STATE_HOME=/run/thing/state",
        "ProtectHome=yes",
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line}: {unit}"
        );
    }
    for left_out in [
        "/run/user/1000",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        assert!(!unit.contains(left_out), "{left_out}: {unit}");
    }
}

/// Requirement: a program of a person's session is said one way only: as
/// the person, below one runtime directory of its own -- its first, where
/// it withholds what it keeps in those beside it -- told what it sees
/// by the writer alone, the bus's address below its runtime directory
/// whole. Technique: equivalence partitioning of the ways it could be
/// written otherwise. Oracle: the refusal names the service and what it is
/// to be; the D-Bus Specification's "Server Addresses" for the bytes an
/// address carries unescaped.
#[test]
fn a_program_of_a_person_s_session_is_refused_where_it_could_be_said_two_ways() {
    // In its layer's slice, since a slice of the account's is refused for a
    // user of the moment first (`a_slice_of_an_account_s_is_refused_where_it_would_say_nothing_or_nobody_s`).
    let mut dynamic = of_the_person_s_session();
    dynamic.user = User::Dynamic;
    dynamic.slice = Slice::Layer;
    let mut none = of_the_person_s_session();
    none.directories.runtime.clear();
    let mut two = of_the_person_s_session();
    two.directories.runtime.push("other".to_owned());
    let mut set = of_the_person_s_session();
    set.environment
        .insert(variable("XDG_CONFIG_HOME"), "/x".to_owned());
    // An instance's name, whose `@` the person's bus's address below it
    // would have to escape.
    let mut escaped = of_the_person_s_session();
    escaped.directories.runtime = vec!["thing@1000".to_owned()];
    // A backslash, which the address escapes as well: the boundary of the
    // bytes it carries unescaped.
    let mut backslash = of_the_person_s_session();
    backslash.directories.runtime = vec!["thing\\1000".to_owned()];
    for (service, said) in [
        (
            dynamic,
            "thing sees a person's own, and runs as no named account: it runs as the person",
        ),
        (
            none,
            "thing sees a person's own below its runtime directory, and has 0 of them: it has one",
        ),
        (
            two,
            "thing sees a person's own below its runtime directory, and has 2 of them: it has one",
        ),
        (
            set,
            "thing sets XDG_CONFIG_HOME, which it is told as it sees a person's own: said once",
        ),
        (
            escaped,
            "thing sees a person's own below its runtime directory thing@1000, whose name a \
             D-Bus address must escape: name it of letters, digits and `-_/.*` alone",
        ),
        (
            backslash,
            "thing sees a person's own below its runtime directory thing\\1000, whose name a \
             D-Bus address must escape: name it of letters, digits and `-_/.*` alone",
        ),
    ] {
        let error = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(service),
        )
        .expect_err(said);
        assert!(
            atomos_error::said(&error).contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// Requirement: a program of a person's session that withholds what it
/// keeps may keep it in a runtime directory beside its first, and sees the
/// person's own below the first alone (the overview's shaders, roadmap
/// M22.802). Technique: the unit read back. Oracle: systemd.exec(5),
/// `RuntimeDirectory=` and `BindPaths=`.
#[test]
fn a_program_of_a_person_s_session_sees_their_own_below_its_first_runtime_directory() {
    let mut program = of_the_person_s_session();
    program.directories.runtime.push("kept-ada".to_owned());
    program.directories.runtime_preserved = Preserved::Yes;
    program.directories.alone.runtime = true;
    program.directories.alone.withheld = true;
    let unit = unit_of(&Service::declared(program));
    for line in [
        "RuntimeDirectory=thing kept-ada",
        "RuntimeDirectoryPreserve=yes",
        "DynamicUser=yes",
        "BindPaths=/run/user/1000:/run/thing/runtime",
        "Environment=XDG_RUNTIME_DIR=/run/thing/runtime",
    ] {
        assert!(
            unit.lines().any(|written| written == line),
            "{line}: {unit}"
        );
    }
    assert!(!unit.contains("/run/kept-ada/"), "{unit}");
}

#[test]
fn a_seat_session_s_program_runs_in_its_account_s_slice() {
    // A kiosk's program (Q-229, measurement 0193, D-20261223-0720-3): its
    // control group in the slice of the account it runs as, under
    // `user.slice`, which the account's and every login's bounds hold --
    // said once, and a service in its layer's slice is said in that.
    let program = ProgramManifest {
        user: User::Fixed("kiosk".to_owned()),
        slice: Slice::Account(36_398),
        ..plain()
    };
    let unit = unit_of(&Service::declared(program.clone()));
    assert_eq!(directives(&unit)["Slice"], "user-36398.slice");
    // Killed whole where its account's bound kills a piece of it.
    assert_eq!(directives(&unit)["OOMPolicy"], "kill");
    assert_eq!(unit.matches("Slice=").count(), 1, "{unit}");
    let services = unit_of(&Service::declared(ProgramManifest {
        slice: Slice::Layer,
        ..program
    }));
    assert_eq!(
        directives(&services)["Slice"],
        "workload.slice",
        "{services}"
    );
    assert_eq!(services.matches("Slice=").count(), 1, "{services}");
    assert_eq!(services.matches("OOMPolicy=").count(), 0, "{services}");
}

#[test]
fn a_slice_of_an_account_s_is_refused_where_it_would_say_nothing_or_nobody_s() {
    // Positive by construction: the slice is said only of a service of a
    // fixed account with no session -- logind moves a session's leader into
    // a scope of its own, and a user of the moment or root is no account's.
    for (service, why) in [
        (
            ProgramManifest {
                slice: Slice::Account(36_398),
                ..on_the_screen()
            },
            "user-36398.slice would say nothing of a service with a login session",
        ),
        (
            ProgramManifest {
                slice: Slice::Account(36_398),
                user: User::Dynamic,
                ..plain()
            },
            "user-36398.slice is an account's, and the service runs as no fixed account",
        ),
        (
            ProgramManifest {
                slice: Slice::Account(0),
                user: User::Root(Root::Storage),
                kind: Kind::Oneshot,
                ..plain()
            },
            "user-0.slice is an account's, and the service runs as no fixed account",
        ),
        (
            ProgramManifest {
                slice: Slice::Session(36_398),
                user: User::Dynamic,
                ..plain()
            },
            "user-36398-session.slice is an account's, and the service runs as no fixed account",
        ),
        (
            ProgramManifest {
                slice: Slice::Session(36_398),
                ..on_the_screen()
            },
            "user-36398-session.slice would say nothing of a service with a login session",
        ),
    ] {
        let said = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &Service::declared(service),
        )
        .expect_err(why)
        .to_string();
        assert!(said.contains(why), "{said}");
    }
}
