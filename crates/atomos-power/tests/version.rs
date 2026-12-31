// SPDX-License-Identifier: Apache-2.0

//! What `atomos-power` says to its arguments: to `--version`, `--help` and
//! a word it does not know what its tree says; and the program started as
//! systemd starts it -- its socket handed as its standard input, served,
//! and `SIGTERM` its end -- or without one.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::process::Stdio;

use atomos_power::interface::LONGEST;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, command};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-power");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_power::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal said in the journal at error with the
/// usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered_at(
            std::path::Path::new(PROGRAM),
            &atomos_power::command_line::COMMAND_LINE,
            Some(atomos_journal::Priority::Error)
        ),
        Vec::<String>::new()
    );
}

/// The program, started in a user and mount namespace of its own whose
/// sysfs is an empty tmpfs -- it finds no knob of the machine the test
/// runs on, writes none, and offers no profile -- with `input` as its
/// standard input, its standard error read.
fn in_a_namespace(input: Stdio) -> std::process::Child {
    command("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs tmpfs /sys && exec \"$0\"",
            PROGRAM,
        ])
        .stdin(input)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What `child` said on its standard error, once it ended, and its status.
fn its_end(mut child: std::process::Child) -> (Option<i32>, String) {
    assert!(
        run::ended(&child, Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "the program did not end"
    );
    let status = child
        .wait()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr
            .read_to_string(&mut said)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    (status.code(), said)
}

/// The line every start says first, on a machine without knobs.
const FOUND: &str = "<6>atomos-power: 0 frequency policies (no driver), 0 processors with a bias, \
                     a platform profile none; it offers no profile\n";

/// Requirement: the program serves the socket systemd hands it as its
/// standard input (`StandardInput=socket`, roadmap M12.50), and ends with
/// status 1, said, where its standard input is none -- it binds nothing.
/// Technique: equivalence classes -- no socket handed. Oracle:
/// systemd.exec(5).
#[test]
fn the_program_says_where_systemd_handed_it_no_socket() {
    let (status, said) = its_end(in_a_namespace(Stdio::null()));
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(
        said,
        format!(
            "{FOUND}<3>atomos-power: systemd's socket /run/atomos-power/de.ts13.atomos.Power was not \
             handed as the standard input: what it is could not be asked: Socket operation on \
             non-socket (os error 88)\n"
        )
    );
}

/// Requirement: handed a listening socket as its standard input, the
/// program answers on it -- a call made before it accepted waits in the
/// socket's queue and is answered, as a call to systemd's socket is while
/// the service starts -- and ends with status 0, said, at `SIGTERM`, which
/// it reads from a descriptor of its own. Technique: state transition,
/// started to serving to stopped. Oracle: systemd.socket(5) (`Accept=no`,
/// the listening socket handed), the Varlink specification's
/// `GetInfo`-style call and reply, signal(7) and signalfd(2).
#[test]
fn the_program_serves_the_socket_it_is_handed_and_ends_at_sigterm() {
    let directory = atomos_testkit::shallow::directory("power-handed")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let path = directory.path().join("de.ts13.atomos.Power");
    let listener =
        UnixListener::bind(&path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let child = in_a_namespace(Stdio::from(OwnedFd::from(listener)));
    let mut client = Client::connect(&path, LONGEST, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reply = client
        .call(
            &Call::new("de.ts13.atomos.Power.GetState", atomos_json::Map::new()),
            Vec::new(),
            Timeout::Start.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply;
    assert_eq!(reply.error, None, "{reply:?}");
    assert_eq!(reply.parameters["state"]["defaults"], true, "{reply:?}");
    let pid = Pid::from_child(child.id()).unwrap_or_else(|| panic!("no process ID"));
    kill_process(pid, Signal::TERM)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (status, said) = its_end(child);
    assert_eq!(status, Some(0), "{said}");
    assert_eq!(
        said,
        format!("{FOUND}<5>atomos-power: stopping, as SIGTERM asked\n")
    );
}
