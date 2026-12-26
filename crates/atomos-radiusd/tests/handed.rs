// SPDX-License-Identifier: Apache-2.0

//! What systemd hands the program: taken where `LISTEN_PID` names this
//! process and `LISTEN_FDS` a descriptor, at 3, and each told by its type
//! -- a file systemd was told to hand is refused as no socket.
//!
//! **This binary plays the program's part.** A process takes what it
//! inherited once, and only on its one thread
//! (`atomos_syscall::io::take_inherited`): a libtest harness, starting its
//! threads first, would have it refused. So the test starts this program
//! again as systemd starts the server, with [`CHILD`] set, and its `main`
//! takes what it was handed before anything else, on its one thread, and
//! says it; run as the test, it is the harness's (decision 0104).

use std::process::ExitCode;

use atomos_radiusd::program::handed;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::run::Run;

/// Set in the child this test binary starts as systemd would.
const CHILD: &str = "ATOMOS_RADIUSD_HANDED";

fn main() -> ExitCode {
    if std::env::var_os(CHILD).is_some() {
        return child();
    }
    atomos_test_harness::main(Threads::Asked, |_| {
        vec![Trial::test(
            "what_systemd_handed_this_process_is_taken_and_told",
            what_systemd_handed_this_process_is_taken_and_told,
        )]
    })
}

/// The child: what it is handed, taken on its one thread and said on its
/// standard output, which the test reads.
#[expect(
    clippy::print_stdout,
    reason = "the child's line goes to its standard output, which its parent test reads (CONTRIBUTING.md, section 6b)"
)]
fn child() -> ExitCode {
    let taken = handed().map_or_else(
        |error| atomos_error::said(&error),
        |_| "a socket".to_owned(),
    );
    println!("handed: {taken}");
    ExitCode::SUCCESS
}

/// Verifies: decision 0390 (the program serves what systemd handed it
/// alone, each descriptor told by its type). Technique: the child as
/// systemd starts it; oracle: `sd_listen_fds(3)`.
fn what_systemd_handed_this_process_is_taken_and_told() -> Result<(), Failed> {
    // The shell puts the descriptor at 3, not closed at the program's
    // start, as systemd does, and is the process the program then is.
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| format!("a directory: {}", atomos_error::said(&error)))?;
    let file = directory.path().join("file");
    std::fs::write(&file, "")
        .map_err(|error| format!("a file to hand: {}", atomos_error::said(&error)))?;
    let program = std::env::current_exe()
        .map_err(|error| format!("the test program: {}", atomos_error::said(&error)))?;
    let out = Run::new("sh")
        .args([
            "-c".as_ref(),
            "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" 3<\"$1\"".as_ref(),
            program.as_os_str(),
            file.as_os_str(),
        ])
        .env(CHILD, "1")
        .env("LISTEN_FDS", "1")
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    let said = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!("{said}{}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let told = "handed: a socket systemd handed could not be told: Socket operation on \
                non-socket (os error 88)\n";
    if said != told {
        return Err(format!("{said:?}, not {told:?}").into());
    }
    Ok(())
}
