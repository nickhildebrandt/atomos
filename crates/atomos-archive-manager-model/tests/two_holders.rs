// SPDX-License-Identifier: GPL-3.0-or-later

//! Two writers at once on one register (assurance-r3, the Archive
//! Manager's register first; roadmap M0.25): a holder's mark is taken by
//! its lock for as long as the holder lives, so that a second process's
//! sweep -- the second take of the same lock -- is refused and leaves the
//! living holder's partial files where they are. Two processes, as no
//! sweep of one process ever opens its own living holders' marks: the
//! test binary is run again as the holder.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_archive_manager_model::register::{Partial, Register};
use atomos_syscall_process::replacement::{self, Attributes, Existing};
use atomos_testkit::timeout::Timeout;

/// The variable that makes this test binary the holder: the folder its
/// register and its partial file are in.
const HOLDER: &str = "ATOMOS_ARCHIVE_REGISTER_HOLDER";

/// The file the holder writes once its mark and its partial file are
/// there: its token.
const HELD: &str = "held";

/// The file the holder waits for, a bound on its wait alone: the test
/// kills it first.
const NEVER: &str = "never";

/// Whether `path` is there within `within`, looked at each time the
/// watch of its folder tells a change there, never after a pause.
fn appeared(path: &Path, within: Timeout) -> bool {
    let folder = path.parent().expect("a folder");
    atomos_testkit::watched::until(folder, within.duration(), || path.exists())
}

/// The partial file the holder of `token` leaves in `folder`.
fn partial_of(folder: &Path, token: &str) -> PathBuf {
    folder.join(format!(
        "{}00000000000000c3",
        Partial::Extracted.prefix(token)
    ))
}

/// The holder: a mark made, a partial file beside it, its token said,
/// and the mark held until the test kills it.
fn hold(folder: &Path) {
    let register = Register::at(folder.join("register"));
    let token = register
        .marked(folder)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    fs::write(partial_of(folder, &token), b"half").expect("a partial file");
    // Written whole before it takes its name, so that the test, woken by
    // the name's appearing, never reads it half written.
    replacement::replace(
        &folder.join(HELD),
        Attributes::mode(0o644),
        Existing::Refused,
        |mut file| file.write_all(token.as_bytes()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        appeared(&folder.join(NEVER), Timeout::Start),
        "the test never killed the holder"
    );
    drop(register);
}

/// Verifies: REQ-FILE-4. Technique: two processes at once on one register
/// (assurance-r3's "second take refused"). Oracle: specification -- a sweep
/// by a second process takes no living holder's mark and removes none of
/// its partial files; once the holder is killed, the same sweep takes
/// both, so that the first sweep could have.
#[test]
fn a_second_process_s_sweep_leaves_a_living_holder_s_files() {
    if let Some(folder) = std::env::var_os(HOLDER) {
        hold(Path::new(&folder));
        return;
    }
    let scratch = tempfile::Builder::new()
        .prefix("atomos-register-two-holders-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a folder of the test's own");
    let folder = scratch.path();
    let mut holder = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "a_second_process_s_sweep_leaves_a_living_holder_s_files",
            "--test-threads=1",
        ])
        .env(HOLDER, folder)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("started");
    assert!(
        appeared(&folder.join(HELD), Timeout::Start),
        "the holder never held"
    );
    let token = fs::read_to_string(folder.join(HELD)).expect("its token");
    assert!(!token.is_empty(), "the holder's token said whole");
    let partial = partial_of(folder, &token);
    let mark = folder.join("register").join(&token);
    // The second take: refused while the holder lives.
    let swept = Register::at(folder.join("register"))
        .swept()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        swept,
        Vec::<PathBuf>::new(),
        "a living holder's files swept"
    );
    assert!(
        partial.exists() && mark.exists(),
        "a living holder's mark taken"
    );
    // Once the holder is killed -- its mark left behind, as a kill leaves
    // it -- the same sweep takes its files.
    holder.kill().expect("killed");
    let _ = holder.wait().expect("ended");
    let swept = Register::at(folder.join("register"))
        .swept()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(swept, vec![partial.clone()], "a dead holder's file left");
    assert!(!partial.exists() && !mark.exists());
}
