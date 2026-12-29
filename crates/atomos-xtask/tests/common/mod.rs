// SPDX-License-Identifier: Apache-2.0

//! What the tasks' end-to-end tests share: what a run of the program came
//! to, and the driver's program run ([`driver`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod driver;

use std::path::Path;
use std::process::Output;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// What a run of the program came to.
#[derive(Debug)]
pub(crate) struct Said {
    /// Its exit code; none where a signal ended it.
    pub(crate) code: Option<i32>,
    /// What it wrote to its output.
    pub(crate) output: String,
    /// What it wrote to its errors.
    pub(crate) errors: String,
}

impl From<Output> for Said {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code(),
            output: String::from_utf8_lossy(&output.stdout).into_owned(),
            errors: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

impl Said {
    /// Everything it said, both streams.
    pub(crate) fn all(&self) -> String {
        format!("{}{}", self.output, self.errors)
    }
}

/// The commit `revision` names in the repository at `root`, in full.
pub(crate) fn commit_of(root: &Path, revision: &str) -> String {
    let said = Run::new("git")
        .args(["rev-parse", "--verify", revision])
        .current_dir(root)
        .timeout(Timeout::Start)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git rev-parse {revision}: {said:?}");
    String::from_utf8_lossy(&said.stdout).trim().to_owned()
}

/// A directory of the test's own.
pub(crate) fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own")
}

/// What `git` said in `directory`, asked with `arguments`, where it ended 0.
pub(crate) fn git(directory: &Path, arguments: &[&str]) -> String {
    let said = Run::new("git")
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_WORK_TREE")
        .timeout(Timeout::Answer)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git {arguments:?}: {said:?}");
    String::from_utf8(said.stdout)
        .expect("git says text")
        .trim()
        .to_owned()
}
