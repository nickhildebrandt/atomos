// SPDX-License-Identifier: Apache-2.0

//! A service its first connection starts (decision 0138): the socket unit
//! written beside it and enabled, the service handed the socket as its
//! standard input, and a socket a unit cannot listen on as given refused.

mod common;

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modules::systemd::{self, Listening, Output, Service};

use common::units::{plain, unit_of};

/// [`plain`], started by a socket of records at `path` with `mode`.
fn listening_at(path: &str, mode: u32) -> Service {
    Service {
        listening: Some(Listening {
            path: path.to_owned(),
            mode,
        }),
        ..plain()
    }
}

#[test]
fn a_service_started_by_its_socket_says_its_result_where_it_is_told_to_and_only_there() {
    // A service handed its socket, whose output a person at the machine
    // reads (setupinstall review, finding 2): its output to the journal and
    // the console, said once, never also to the journal alone. Oracle:
    // systemd.exec(5), whose last `StandardOutput=` wins.
    let service = Service {
        standard_output: Output::JournalAndConsole,
        ..listening_at("/run/thing/socket", 0o666)
    };
    systemd::install(&mut Rootfs::new(), &service).expect("installed");
    let unit = unit_of(&service);
    assert_eq!(unit.matches("StandardOutput=").count(), 1, "{unit}");
    assert!(
        unit.contains("StandardOutput=journal+console\nStandardInput=socket\n"),
        "{unit}"
    );
}

#[test]
fn a_service_started_by_its_socket_is_handed_it_and_its_socket_is_enabled() {
    let mut rootfs = Rootfs::new();
    let service = listening_at("/run/thing/socket", 0o666);
    systemd::install(&mut rootfs, &service).expect("installed");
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
        socket.ends_with(
            "[Socket]\nListenSequentialPacket=/run/thing/socket\nSocketMode=0666\n\
             DirectoryMode=0755\nAccept=no\n\n[Install]\nWantedBy=sockets.target\n"
        ),
        "{socket}"
    );
    assert!(
        rootfs
            .entries()
            .contains_key("etc/systemd/system/sockets.target.wants/thing.socket")
    );
}

#[test]
fn a_service_started_by_its_socket_whose_errors_reach_the_console_says_so_once() {
    for (service, why) in [
        (
            Service {
                standard_error: systemd::Output::JournalAndConsole,
                ..listening_at("/run/thing/socket", 0o666)
            },
            "a word that has to leave it",
        ),
        (
            Service {
                failing: systemd::Failing::Halts,
                ..listening_at("/run/thing/socket", 0o666)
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

#[test]
fn a_socket_a_unit_cannot_listen_on_as_given_is_refused() {
    for (path, mode, said) in [
        ("/srv/thing", 0o666, "is not a path under /run"),
        ("/run/a thing", 0o666, "is not a path under /run"),
        ("/run/100%", 0o666, "is not a path under /run"),
        ("/run/a\\b", 0o666, "is not a path under /run"),
        ("/run/../etc/thing", 0o666, "is not a path under /run"),
        ("/run/thing", 0o1777, "1777 is not a socket's mode"),
    ] {
        let refused = systemd::install(&mut Rootfs::new(), &listening_at(path, mode))
            .expect_err("refused")
            .to_string();
        assert!(refused.contains(said), "{path:?}: {refused}");
    }
}

#[test]
fn a_socket_that_cannot_be_written_or_enabled_says_which() {
    let mut occupied = Rootfs::new();
    occupied
        .directory(
            "/etc/systemd/system/thing.socket",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let error = systemd::install(&mut occupied, &listening_at("/run/thing", 0o666))
        .expect_err("not written");
    assert!(
        atomos_error::said(&error).contains("thing.socket"),
        "{}",
        atomos_error::said(&error)
    );
    let mut blocked = Rootfs::new();
    blocked
        .write("/etc/systemd/system/sockets.target.wants", b"", 0o644)
        .expect("a file");
    let error = systemd::install(&mut blocked, &listening_at("/run/thing", 0o666))
        .expect_err("not enabled");
    assert!(
        atomos_error::said(&error).contains("enabling thing.socket for sockets.target"),
        "{}",
        atomos_error::said(&error)
    );
}
