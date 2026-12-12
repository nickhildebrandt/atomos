// SPDX-License-Identifier: Apache-2.0

//! What the cli's tests share.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// A directory of one test's own, gone when the test is.
///
/// Its name ends in letters of chance, so that two runs of the suite at once
/// -- a coverage run beside an ordinary one -- never share one.
pub(crate) struct Workspace(tempfile::TempDir);

impl Workspace {
    pub(crate) fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-cli-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

/// Where a test's administrator key is, in `at`: never the key of the
/// person running the tests, in their home.
pub(crate) fn administrator_key(at: &Path) -> std::path::PathBuf {
    at.join(".administrator/id_atomos")
}

/// Run `atomos <arguments>` in `at` with these lines on standard input:
/// whether it succeeded, and what it said on standard output and error. Its
/// administrator key is the one in `at`, [`administrator_key`].
pub(crate) fn run(at: &Path, arguments: &[&str], typed: &[&str]) -> (bool, String) {
    run_as(at, &administrator_key(at), arguments, typed)
}

/// [`run`], with the administrator key at `key`.
pub(crate) fn run_as(at: &Path, key: &Path, arguments: &[&str], typed: &[&str]) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .current_dir(at)
        .env("ATOMOS_ADMIN_KEY", key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary this test was built beside");

    let mut input = child.stdin.take().expect("a pipe");
    for line in typed {
        // A command that refuses before it reads ends with its input unread:
        // what it says and how it ends are what is asked, not that it read.
        match writeln!(input, "{line}") {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => break,
            written => written.expect("it is still listening"),
        }
    }
    drop(input);

    let produced = child.wait_with_output().expect("it finishes");
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

/// The smallest file the build takes for one of the programs it ships: a
/// static x86-64 executable's header, with nothing after it -- as far as a
/// build that stops before it runs one reads it.
pub(crate) fn a_static_program() -> Vec<u8> {
    let mut header = vec![0u8; 64];
    header[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    header[0x10] = 2; // an executable
    header[0x12] = 62; // for x86-64
    header[0x36] = 56; // program headers of the usual size, and none of them
    header
}
