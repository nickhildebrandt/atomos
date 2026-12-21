// SPDX-License-Identifier: Apache-2.0

//! The socket systemd hands the program: taken where `LISTEN_PID` names
//! this process and `LISTEN_FDS` one descriptor, at 3, and once only; none
//! where they name another process, or no count.
//!
//! A test binary of its own: a process takes what it inherited once
//! (`atomos_syscall::io::take_inherited`), so only its child, started as
//! systemd starts the program, takes anything; run as itself, the
//! child's part finds nothing handed.

use std::os::fd::AsRawFd as _;

use atomos_forecasts::program::handed;
use atomos_testkit::run::Run;

/// Set in the child this test binary starts as systemd would.
const CHILD: &str = "ATOMOS_FORECASTS_HANDED";

/// The child: what it is handed, then a second take.
#[test]
fn a_child_handed_one_socket_takes_it_once() {
    let pid = std::env::var("LISTEN_PID").ok();
    let count = std::env::var("LISTEN_FDS").ok();
    let ours = std::process::id();
    if std::env::var_os(CHILD).is_none() {
        // Run as itself, not as the child: nothing was handed to this
        // process.
        assert!(handed(pid.as_deref(), count.as_deref(), ours).is_none());
        return;
    }
    let taken = handed(pid.as_deref(), count.as_deref(), ours).expect("taken");
    println!("handed: {}", taken.as_raw_fd());
    println!(
        "again: {}",
        handed(pid.as_deref(), count.as_deref(), ours).is_some()
    );
}

#[test]
fn only_what_systemd_handed_this_process_is_taken() {
    assert!(handed(None, Some("1"), 7).is_none());
    assert!(handed(Some("8"), Some("1"), 7).is_none());
    assert!(handed(Some("7"), None, 7).is_none());
    assert!(handed(Some("7"), Some("one"), 7).is_none());
    // The shell puts the descriptor at 3, not closed at the program's
    // start, as systemd does, and is the process the program then is.
    let directory = tempfile::tempdir().expect("a directory");
    let socket = directory.path().join("socket");
    std::fs::write(&socket, "").expect("a file to hand");
    let out = Run::new("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --exact \
             a_child_handed_one_socket_takes_it_once --nocapture --test-threads=1 \
             3<\"$1\""
                .as_ref(),
            std::env::current_exe()
                .expect("the test program")
                .as_os_str(),
            socket.as_os_str(),
        ])
        .env(CHILD, "1")
        .env("LISTEN_FDS", "1")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("handed: 3\nagain: false\n"), "{said}");
}
