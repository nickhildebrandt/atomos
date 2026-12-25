// SPDX-License-Identifier: Apache-2.0

//! `atomos-lease-names` as its unit runs it: ready once it told the
//! resolver what the machine's leases are named -- on a build machine,
//! which serves no network, nothing -- reloaded by systemd's `SIGHUP` as
//! `Type=notify-reload` reloads it (`RELOADING=1` with the monotonic
//! clock's time, then `READY=1`), and ended by its `SIGTERM` with 0.

use std::os::unix::net::UnixDatagram;
use std::process::{Child, Stdio};

use atomos_cryptography::tls::Uninterrupted;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::timeout::Timeout;

/// What systemd is told next on `socket`.
fn told(socket: &UnixDatagram, program: &mut Child) -> String {
    let mut said = [0_u8; 256];
    let Ok(length) = Uninterrupted::new(socket, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut said))
    else {
        let _ = program.kill();
        panic!("systemd was told nothing: {:?}", program.wait());
    };
    String::from_utf8_lossy(&said[..length]).into_owned()
}

#[test]
fn the_program_is_ready_reloaded_by_its_hangup_and_ended_by_its_stop() {
    let directory = atomos_testkit::shallow::directory("lease-names")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut program = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-lease-names"))
        .env("STATE_DIRECTORY", &state)
        .env("NOTIFY_SOCKET", &notify)
        .args(["lan"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(told(&systemd, &mut program), "READY=1");
    let pid = Pid::from_child(program.id()).unwrap_or_else(|| panic!("{}", program.id()));
    kill_process(pid, Signal::HUP).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reloading = told(&systemd, &mut program);
    let since = reloading
        .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
        .and_then(|micros| micros.parse::<u64>().ok());
    assert!(since.is_some_and(|since| since > 0), "{reloading:?}");
    assert_eq!(told(&systemd, &mut program), "READY=1");
    kill_process(pid, Signal::TERM)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        atomos_testkit::run::ended(&program, Timeout::Start)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "ended by its stop"
    );
    let output = program
        .wait_with_output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    // No network of the build machine's is served: its file of names is
    // said not to be there, once, and nothing else is.
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        said.matches("the leases on lan are named nothing").count(),
        1,
        "{said}"
    );
    assert!(
        said.contains("the resolver answers the 0 names of the leases"),
        "{said}"
    );
}
