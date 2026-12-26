// SPDX-License-Identifier: Apache-2.0

//! What systemd hands the program: taken where `LISTEN_PID` names this
//! process and `LISTEN_FDS` a descriptor, at 3, and each told by its type
//! -- a file systemd was told to hand is refused as no socket.
//!
//! A test binary of its own: a process takes what it inherited once
//! (`atomos_syscall::io::take_inherited`), so only its child, started as
//! systemd starts the program, takes anything; run as itself, the child's
//! part finds nothing handed.

use atomos_radiusd::program::handed;
use atomos_testkit::run::Run;

/// Set in the child this test binary starts as systemd would.
const CHILD: &str = "ATOMOS_RADIUSD_HANDED";

/// The child: what it is handed, said.
#[test]
fn a_child_handed_a_file_takes_it_and_refuses_it_as_no_socket() {
    let pid = std::env::var("LISTEN_PID").ok();
    let count = std::env::var("LISTEN_FDS").ok();
    let ours = std::process::id();
    let taken = handed(pid.as_deref(), count.as_deref(), ours);
    if std::env::var_os(CHILD).is_none() {
        // Run as itself, not as the child: nothing was handed to this
        // process.
        assert!(taken.is_err());
        return;
    }
    println!(
        "handed: {}",
        taken.map_or_else(
            |error| atomos_error::said(&error),
            |_| "a socket".to_owned()
        )
    );
}

/// Verifies: decision 0390 (the program serves what systemd handed it
/// alone, each descriptor told by its type). Technique: the child as
/// systemd starts it; oracle: `sd_listen_fds(3)`.
#[test]
fn what_systemd_handed_this_process_is_taken_and_told() {
    // The shell puts the descriptor at 3, not closed at the program's
    // start, as systemd does, and is the process the program then is.
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let file = directory.path().join("file");
    std::fs::write(&file, "").expect("a file to hand");
    let out = Run::new("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" --exact \
             a_child_handed_a_file_takes_it_and_refuses_it_as_no_socket --nocapture \
             --test-threads=1 3<\"$1\""
                .as_ref(),
            std::env::current_exe()
                .expect("the test program")
                .as_os_str(),
            file.as_os_str(),
        ])
        .env(CHILD, "1")
        .env("LISTEN_FDS", "1")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        said.contains(
            "handed: a socket systemd handed could not be told: Socket operation on non-socket \
             (os error 88)\n"
        ),
        "{said}"
    );
}
