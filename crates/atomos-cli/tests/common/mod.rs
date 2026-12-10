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

/// Run `atomos <arguments>` in `at` with these lines on standard input:
/// whether it succeeded, and what it said on standard output and error.
pub(crate) fn run(at: &Path, arguments: &[&str], typed: &[&str]) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .current_dir(at)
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
