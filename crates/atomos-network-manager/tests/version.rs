// SPDX-License-Identifier: Apache-2.0

//! What `atomos-network-manager` says to its command line: to `--version`,
//! `--help` and a word it does not know what its tree says; to `engine`
//! without its connection, that it was handed none, with a failure; and to
//! `reconcile`, that it serves the socket systemd hands it alone: started
//! without it, it ends at once, saying so; handed it as systemd hands it,
//! in a network namespace of its own, it takes it and goes on to the plan
//! the image holds, which is not there.

use std::io::{BufRead as _, BufReader};
use std::sync::mpsc;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-network-manager");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help` and a
/// word it does not know. Oracle: specification (its tree,
/// `atomos_network_manager::command_line::COMMAND_LINE`: the help, the
/// version line of decision 0068, GNU's refusal said in the journal at error,
/// with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            std::path::Path::new(PROGRAM),
            &atomos_network_manager::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error),
        ),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-NET-10. Technique: partition. Oracle: specification.
#[test]
fn an_engine_started_without_its_connection_ends_at_once() {
    let out = Run::new(PROGRAM)
        .args(["engine"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-network-manager engine: an engine is started by systemd with its one connection, and was handed another count\n"
    );
}

/// The refusal of a reconciler started without the socket its unit hands
/// it, as it says it.
const UNHANDED: &str = "<3>[network-manager-socket-unbound] systemd handed it 0 sockets named \
                        atomos-network-manager.socket, and it serves the one its socket \
                        unit listens on, binding none itself\n";

/// Technique: partition (the class of a start with nothing handed).
/// Oracle: specification -- the socket is systemd's, and a start without
/// it ends before the program reaches the kernel, saying why.
#[test]
fn a_reconciler_started_without_its_socket_ends_at_once_and_says_why() {
    let out = Run::new(PROGRAM)
        .args(["reconcile"])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stderr), UNHANDED);
}

/// Verifies: REQ-NET-285. Technique: scenario, the program started as
/// systemd starts it for its socket unit: by `systemd-socket-activate`,
/// systemd's own of the activation, at the first connection, the socket
/// handed under its unit's name. Oracle: `sd_listen_fds_with_names(3)` --
/// the socket taken, the program goes on to the plan the image holds,
/// which is not there.
#[test]
fn a_reconciler_handed_its_socket_by_systemd_takes_it_and_goes_on_to_its_plan() {
    // Shallow (§5d rule 31): systemd's stand-in binds the socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let socket = directory.path().join("socket");
    // In a namespace of its own: were the plan there, the links it wrote
    // would be the namespace's, and gone with it.
    let mut child = atomos_testkit::run::orphanless("unshare")
        .args(["--map-root-user", "--net", "systemd-socket-activate"])
        .arg(format!("--listen={}", socket.display()))
        .arg(format!(
            "--fdname={}",
            atomos_network_manager::program::SOCKET_NAME
        ))
        // A build measured for coverage keeps its place to count in, where
        // it has one: systemd-socket-activate hands on no other variable.
        .arg("--setenv=LLVM_PROFILE_FILE")
        .args([PROGRAM, "reconcile"])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("systemd-socket-activate");
    let stderr = child.stderr.take().expect("its standard error");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { return };
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    // Nothing runs behind the socket until it listens and is connected to:
    // systemd-socket-activate says it listens before anybody connects.
    let mut before = Vec::new();
    while !before
        .last()
        .is_some_and(|line: &String| line.starts_with("Listening on "))
    {
        before.push(
            said.recv_timeout(Timeout::Start.duration())
                .unwrap_or_else(|_| panic!("not said it listens: {before:?}")),
        );
    }
    // The first connection starts the program, which takes the socket.
    let _connection = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    let status = child.wait().expect("reaped");
    assert_eq!(status.code(), Some(1), "{status:?}");
    // Its lines, beside systemd-socket-activate's own: read to their end,
    // which the program's exit makes.
    let mut program = Vec::new();
    while let Ok(line) = said.recv_timeout(Timeout::Answer.duration()) {
        if line.starts_with('<') {
            program.push(line);
        }
    }
    assert_eq!(
        program,
        [
            "<3>[network-manager-plan-unread] the network plan /etc/atomos/network-plan.json cannot \
          be read: No such file or directory (os error 2)"
        ]
    );
}

/// Verifies: REQ-NET-10. Technique: scenario. Oracle: specification.
#[test]
fn an_engine_handed_its_connection_as_systemd_hands_it_ends_with_it() {
    let (reconciler, connection) = std::os::unix::net::UnixStream::pair().expect("a pair");
    // The reconciler gone before its call: the engine reads the end.
    drop(reconciler);
    // The shell puts the connection at 3, the first number systemd hands,
    // names it as systemd does, and is the process the program then is.
    let out = atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(
            "exec 3<&0 0</dev/null; LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=connection; \
             export LISTEN_PID LISTEN_FDS LISTEN_FDNAMES; exec \"$0\" engine",
        )
        .arg(PROGRAM)
        .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            connection,
        )))
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-network-manager engine: the connection ended before a call\n"
    );
}

/// Technique: scenario (systemd's count of one with nothing at 3, the
/// program its own process as systemd starts it); oracle: `inherited`'s
/// contract and CONTRIBUTING §6a -- what was handed and could not be taken
/// is said, as not known, and the program ends as one handed no socket.
#[test]
fn a_hand_over_it_cannot_take_is_said_and_it_ends_without_its_socket() {
    let out = Run::new("sh")
        .args([
            "-c",
            "LISTEN_PID=$$; LISTEN_FDS=1; export LISTEN_PID LISTEN_FDS; exec \"$0\" reconcile",
            PROGRAM,
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "<4>[network-manager-start-refused] what systemd handed it could not be taken, and what \
             it keeps is not known: the descriptors systemd handed in could not be taken: \
             descriptor 3 is not open\n{UNHANDED}"
        )
    );
}
