// SPDX-License-Identifier: Apache-2.0

//! A service its first connection starts (decision 0138): the socket unit
//! written beside it and enabled, the service handed the socket as its
//! standard input, and a socket a unit cannot listen on as given refused.

mod common;

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Framing, Listening, Service};
use atomos_program_manifest::{Failing, Output, ProgramManifest};

use common::units::{plain, unit_of};

/// [`plain`], started by a socket at `path` with `mode`, framed as
/// `framing` says.
fn listening_at(path: &str, mode: u32, framing: Framing) -> Service {
    listening_with(plain(), path, mode, framing)
}

/// `program`, started by a socket at `path` with `mode`, framed as
/// `framing` says.
fn listening_with(program: ProgramManifest, path: &str, mode: u32, framing: Framing) -> Service {
    Service {
        listening: Some(Listening {
            path: path.to_owned(),
            mode,
            owner: None,
            name: None,
            framing,
        }),
        ..Service::declared(program)
    }
}

#[test]
fn a_service_started_by_its_socket_says_its_result_where_it_is_told_to_and_only_there() {
    // A service handed its socket, whose output a person at the machine
    // reads (setupinstall review, finding 2): its output to the journal and
    // the console, said once, never also to the journal alone. Oracle:
    // systemd.exec(5), whose last `StandardOutput=` wins.
    let service = listening_with(
        ProgramManifest {
            standard_output: Output::JournalAndConsole,
            ..plain()
        },
        "/run/thing/socket",
        0o666,
        Framing::Stream,
    );
    systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service).expect("installed");
    let unit = unit_of(&service);
    assert_eq!(unit.matches("StandardOutput=").count(), 1, "{unit}");
    assert!(
        unit.contains("StandardOutput=journal+console\nStandardInput=socket\n"),
        "{unit}"
    );
}

/// Requirement: a service its socket starts is handed that socket, which
/// listens framed as the service's protocol is spoken. Technique:
/// equivalence partitioning over the framings, records and a stream.
/// Oracle: systemd.socket(5) -- `ListenSequentialPacket=` makes a
/// `SOCK_SEQPACKET` socket, `ListenStream=` a `SOCK_STREAM` one -- and
/// systemd.exec(5)'s `StandardInput=socket`.
#[test]
fn a_service_started_by_its_socket_is_handed_it_and_its_socket_is_enabled() {
    for (framing, directive) in [
        (Framing::Records, "ListenSequentialPacket"),
        (Framing::Stream, "ListenStream"),
    ] {
        let mut rootfs = Rootfs::new();
        let service = listening_at("/run/thing/socket", 0o666, framing);
        systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service).expect("installed");
        let unit = unit_of(&service);
        for line in [
            "Requires=thing.socket\n",
            "After=thing.socket\n",
            "StandardInput=socket\nStandardOutput=journal\nStandardError=journal\n",
        ] {
            assert!(unit.contains(line), "{line:?} in {unit}");
        }
        let Some(Content::File(socket)) = rootfs
            .entries()
            .get("etc/systemd/system/thing.socket")
            .map(|entry| entry.content.clone())
        else {
            panic!("no socket unit");
        };
        let socket = String::from_utf8(socket).expect("text");
        assert!(
            socket.ends_with(&format!(
                "[Socket]\n{directive}=/run/thing/socket\nSocketMode=0666\n\
                 DirectoryMode=0755\nAccept=no\n\n[Install]\nWantedBy=sockets.target\n"
            )),
            "{framing:?}: {socket}"
        );
        assert!(
            rootfs
                .entries()
                .contains_key("etc/systemd/system/sockets.target.wants/thing.socket")
        );
    }
}

#[test]
fn a_socket_one_account_alone_may_reach_is_that_account_s_file() {
    // The time service's steerer answers its synchronising process alone
    // (decision 0207): the socket's file is that account's, and no other's
    // to open.
    let mut rootfs = Rootfs::new();
    let mut service = listening_at("/run/thing/steer", 0o600, Framing::Records);
    if let Some(listening) = service.listening.as_mut() {
        listening.owner = Some("atomos-thing".to_owned());
    }
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service).expect("installed");
    let Some(Content::File(socket)) = rootfs
        .entries()
        .get("etc/systemd/system/thing.socket")
        .map(|entry| entry.content.clone())
    else {
        panic!("no socket unit");
    };
    let socket = String::from_utf8(socket).expect("text");
    assert!(
        socket.contains(
            "SocketMode=0600\nSocketUser=atomos-thing\nSocketGroup=atomos-thing\n\
             DirectoryMode=0755\n"
        ),
        "{socket}"
    );
    // Root's it is where none is named, and never by name; and no name a
    // unit would read as another's.
    for (owner, said) in [
        ("root", "\"root\" is no account a socket is given to"),
        ("Thing", "\"Thing\" is no account a socket is given to"),
        ("a thing", "\"a thing\" is no account a socket is given to"),
    ] {
        let mut refused = listening_at("/run/thing/steer", 0o600, Framing::Records);
        if let Some(listening) = refused.listening.as_mut() {
            listening.owner = Some(owner.to_owned());
        }
        let refusal = systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &refused)
            .expect_err("refused");
        let text = atomos_error::said(&refusal);
        assert!(text.contains(said), "{owner:?}: {text}");
    }
}

#[test]
fn a_service_started_by_its_socket_whose_errors_reach_the_console_says_so_once() {
    for (service, why) in [
        (
            listening_with(
                ProgramManifest {
                    standard_error: Output::JournalAndConsole,
                    ..plain()
                },
                "/run/thing/socket",
                0o666,
                Framing::Records,
            ),
            "a word that has to leave it",
        ),
        (
            Service {
                halted: Some(atomos_modules::systemd::Halted::OnItsConsoles),
                ..listening_with(
                    ProgramManifest {
                        failing: Failing::Halts,
                        ..plain()
                    },
                    "/run/thing/socket",
                    0o666,
                    Framing::Records,
                )
            },
            "the reason it halts",
        ),
    ] {
        let unit = unit_of(&service);
        assert!(
            unit.contains(
                "StandardError=journal+console\nStandardInput=socket\nStandardOutput=journal\n"
            ),
            "{why}: {unit}"
        );
        assert_eq!(
            unit.matches("StandardError=").count(),
            1,
            "{why}: the console's, not overwritten by the journal's: {unit}"
        );
    }
}

/// Requirement: a socket is listened on only where a unit can say it, and
/// never where the updater's units keep their files for one another
/// (CONTRIBUTING section 12b). Technique: equivalence partitioning over
/// each way a path or a mode is refused, the updater's three directories
/// each. Oracle: systemd.socket(5) and the list itself
/// (`atomos_modules::systemd::KEPT_BY_THE_UPDATER`).
#[test]
fn a_socket_a_unit_cannot_listen_on_as_given_is_refused() {
    assert_eq!(
        atomos_modules::systemd::KEPT_BY_THE_UPDATER,
        [
            "/run/atomos-update-floor",
            "/run/atomos-update-hardware",
            "/run/atomos-brake"
        ]
    );
    for (path, mode, said) in [
        ("/srv/thing", 0o666, "is not a path under /run"),
        ("/run/a thing", 0o666, "is not a path under /run"),
        ("/run/100%", 0o666, "is not a path under /run"),
        ("/run/a\\b", 0o666, "is not a path under /run"),
        ("/run/../etc/thing", 0o666, "is not a path under /run"),
        ("/run/thing", 0o1777, "1777 is not a socket's mode"),
        // In what the updater's units keep for one another, which a writer
        // of a push, root, is shown (section 12b, D-20261225-0926-5).
        (
            "/run/atomos-update-floor/socket",
            0o666,
            "is in a directory the updater's units keep for one another",
        ),
        (
            "/run/atomos-update-hardware/socket",
            0o666,
            "is in a directory the updater's units keep for one another",
        ),
        (
            "/run/atomos-brake/socket",
            0o666,
            "is in a directory the updater's units keep for one another",
        ),
    ] {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &listening_at(path, mode, Framing::Records),
        )
        .expect_err("refused")
        .to_string();
        assert!(refused.contains(said), "{path:?}: {refused}");
    }
}

/// Requirement: CONTRIBUTING section 12b, D-20261225-0926-5 -- no
/// connection is accepted on a socket where the updater's units keep their
/// files for one another, which a writer of a push, root, is shown; one at
/// a path elsewhere under `/run` is. Technique: equivalence partitioning
/// over the two places. Oracle: the list
/// (`atomos_modules::systemd::KEPT_BY_THE_UPDATER`).
#[test]
fn no_connection_is_accepted_where_the_updater_s_units_keep_their_files() {
    use atomos_modules::systemd::{Accepting, Address, Answers};
    let accepting_at = |path: &str| Service {
        accepting: Some(Accepting {
            at: Address::Path {
                path: path.to_owned(),
                account: "path-thing".to_owned(),
            },
            connections: 2,
            answers: Answers::InTheJournal,
            together: None,
        }),
        ..Service::declared(ProgramManifest {
            user: atomos_program_manifest::User::Fixed("path-thing".to_owned()),
            ..ProgramManifest::new("path-thing", "One shape").running(&["/usr/bin/true"])
        })
    };
    systemd::install(
        &mut Rootfs::new(),
        atomos_modules::systemd::ID,
        &accepting_at("/run/path-thing/socket"),
    )
    .expect("installed");
    for kept in atomos_modules::systemd::KEPT_BY_THE_UPDATER {
        let refused = systemd::install(
            &mut Rootfs::new(),
            atomos_modules::systemd::ID,
            &accepting_at(&format!("{kept}/socket")),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            refused.contains("is in a directory the updater's units keep for one another"),
            "{kept}: {refused}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_socket_that_cannot_be_written_or_enabled_says_which() {
    let mut occupied = Rootfs::new();
    occupied
        .directory(
            "/etc/systemd/system/thing.socket",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let error = systemd::install(
        &mut occupied,
        atomos_modules::systemd::ID,
        &listening_at("/run/thing", 0o666, Framing::Records),
    )
    .expect_err("not written");
    assert!(
        atomos_error::said(&error).contains("thing.socket"),
        "{}",
        atomos_error::said(&error)
    );
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc/systemd/system/sockets.target.wants".to_owned(),
                atomos_modulekit::rootfs::Entry::file("", 0o644),
            )],
        )
        .expect("laid as a package lays it");
    let error = systemd::install(
        &mut blocked,
        atomos_modules::systemd::ID,
        &listening_at("/run/thing", 0o666, Framing::Records),
    )
    .expect_err("not enabled");
    assert!(
        atomos_error::said(&error).contains("enabling thing.socket for sockets.target"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Requirement: decision 0148, amended 2026-12-27 (the review of block
/// k3sordered, finding 6) -- a service is ordered for one of two reasons
/// without systemd's default dependencies, each said by its own name: one
/// that starts early -- waited for by its targets or not -- has its socket
/// listening before `sysinit.target`, one that no target waits for keeps
/// its socket where every other is.
/// Technique: equivalence partitioning over [`systemd::Ordering`], the
/// service's unit and its socket's read for each. Oracle:
/// systemd.service(5) and systemd.socket(5), "Default Dependencies", and
/// systemd.special(7) (`sysinit.target`, `sockets.target`).
#[test]
fn a_service_s_ordering_says_its_dependencies_and_where_its_socket_listens() {
    for (ordering, dropped, early) in [
        (systemd::Ordering::Default, false, false),
        (systemd::Ordering::Early, true, true),
        (systemd::Ordering::Unwaited, true, false),
        (systemd::Ordering::EarlyWaited, true, true),
    ] {
        let mut rootfs = Rootfs::new();
        let service = Service {
            ordering,
            ..listening_at("/run/thing/socket", 0o666, Framing::Stream)
        };
        systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service).expect("installed");
        let unit = unit_of(&service);
        assert_eq!(
            unit.contains("DefaultDependencies=no\n"),
            dropped,
            "{ordering:?}: {unit}"
        );
        // Before the shutdown, among the targets that wait for one started
        // early.
        let before_shutdown = unit.lines().any(|line| {
            line.strip_prefix("Before=")
                .is_some_and(|units| units.split(' ').any(|named| named == "shutdown.target"))
        });
        assert_eq!(
            unit.contains("Conflicts=shutdown.target\n") && before_shutdown,
            dropped,
            "{ordering:?}: {unit}"
        );
        let Some(Content::File(socket)) = rootfs
            .entries()
            .get("etc/systemd/system/thing.socket")
            .map(|entry| entry.content.clone())
        else {
            panic!("no socket unit");
        };
        let socket = String::from_utf8(socket).expect("text");
        assert_eq!(
            socket.contains("DefaultDependencies=no\nBefore=sysinit.target sockets.target\n"),
            early,
            "{ordering:?}: {socket}"
        );
        let target = if early { "sysinit" } else { "sockets" };
        assert!(
            rootfs.entries().contains_key(&format!(
                "etc/systemd/system/{target}.target.wants/thing.socket"
            )),
            "{ordering:?}"
        );
    }
}
