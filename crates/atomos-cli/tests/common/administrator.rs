// SPDX-License-Identifier: Apache-2.0

//! An administrator a test admits to its project, as `atomos admin init`
//! admits a person, with a key many tests share: made once, by the first of
//! them, however many start at once.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The administrator with the key at `key` admitted to the project `project`
/// -- a project's directory or one of its files -- as `atomos admin init`
/// admits a person, `passphrase` typed for the key: made where it is not
/// there, opened where it is. What `atomos` said.
///
/// Made once, whichever test comes first, however many start at once. Two
/// `atomos admin init` that each find no key each make one, and the second
/// refuses to put its own over the first, as it would a person's ("made
/// meanwhile; run this again"): 16 of 21 tests failed so in a checkout of
/// their own (2026-12-17). So a test that finds no key admits its
/// administrator holding the lock beside it ([`held`]), and one that comes
/// meanwhile waits for the lock, and then opens the key that was made. One
/// that finds the key whole needs no lock: its public half is put in place
/// whole, and only once the private half is there (`atomos admin init`'s
/// `keep_key`), so a test that sees it sees both.
///
/// # Panics
///
/// Where the lock is not had or `atomos admin init` does not succeed, each
/// within [`Timeout::Start`].
pub(crate) fn admitted_at(key: &Path, project: &std::ffi::OsStr, passphrase: &str) -> String {
    let public = {
        let mut name = key.as_os_str().to_owned();
        name.push(".pub");
        std::path::PathBuf::from(name)
    };
    let _held = (!public.exists()).then(|| held(key));
    let out = Run::new(env!("CARGO_BIN_EXE_atomos"))
        .env("ATOMOS_ADMIN_KEY", key)
        .args([
            "admin".as_ref(),
            "init".as_ref(),
            project,
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
        ])
        .stdin(format!("{passphrase}\n{passphrase}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "atomos admin init {} failed:\n{said}",
        project.display()
    );
    said
}

/// The project whose file is `file` acknowledging that it has one
/// administrator (`single-administrator`, decision 0097), which the risk
/// analysis asks of every machine that weighs: a router, a machine that
/// keeps data or hosts services. A test's bench has one administrator by
/// design; acknowledged in the project's file, it is answered by whichever
/// of its machines raises it, and a build of one machine that does not is
/// told nothing. Beside what the project acknowledges already, or in a list
/// of its own.
pub(crate) fn alone_acknowledged(file: &Path) {
    acknowledged(
        file,
        "single-administrator",
        "a test's bench, whose one administrator is the test itself",
    );
}

/// The file `file` -- a project's, or a machine's where the warning is
/// raised at a line of its own -- acknowledging the warning `warning` for
/// the reason `because`: beside what it acknowledges already, or in a list
/// of its own.
pub(crate) fn acknowledged(file: &Path, warning: &str, because: &str) {
    let text = std::fs::read_to_string(file).expect("the file to acknowledge in");
    let entry = format!("  - warning: {warning}\n    because: {because}\n");
    let text = match text.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{text}\nacknowledge:\n{entry}"),
    };
    std::fs::write(file, text).expect("the file acknowledges");
}

/// `atomos <arguments>` as the administrator whose key is at `key`, with
/// these lines on standard input, done within [`Timeout::Start`]: what it
/// said.
pub(crate) fn atomos_typed_as(
    key: &Path,
    arguments: &[&std::ffi::OsStr],
    typed: &[&str],
) -> String {
    atomos_typed_within(key, arguments, typed, Timeout::Start)
}

/// [`atomos_typed_as`], done within `within`: what a command that builds
/// is given, [`Timeout::Build`].
pub(crate) fn atomos_typed_within(
    key: &Path,
    arguments: &[&std::ffi::OsStr],
    typed: &[&str],
    within: Timeout,
) -> String {
    let out = Run::new(crate::common::released::alone())
        .env("ATOMOS_ADMIN_KEY", key)
        .args(arguments)
        .stdin(
            typed
                .iter()
                .flat_map(|line| [*line, "\n"])
                .collect::<String>(),
        )
        .timeout(within)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "atomos {arguments:?} failed:\n{said}");
    said
}

/// The lock beside the key at `key`, held: its directory made as `atomos
/// admin init` makes it, the person's alone, and the lock waited for no
/// longer than [`Timeout::Start`] -- what one `atomos admin init` holding it
/// takes, by far.
///
/// A lock `flock` takes, of the open file: two tests of one process exclude
/// each other as two processes do -- but where `target/` is on NFS, where
/// Linux takes it as a POSIX lock, which tests of one process share.
fn held(key: &Path) -> std::fs::File {
    use std::os::unix::fs::DirBuilderExt as _;

    let directory = key.parent().expect("the key's directory");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .expect("the key's directory");
    let lock = std::fs::File::create(directory.join("lock")).expect("the lock beside the key");
    let began = std::time::Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return lock,
            Err(std::fs::TryLockError::WouldBlock) => {
                assert!(
                    began.elapsed() < Timeout::Start.duration(),
                    "the lock beside {} was held longer than {:?}",
                    key.display(),
                    Timeout::Start.duration()
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                panic!(
                    "the lock beside {}: {}",
                    key.display(),
                    atomos_journal::said(&error)
                )
            }
        }
    }
}
