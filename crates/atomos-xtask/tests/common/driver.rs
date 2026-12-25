// SPDX-License-Identifier: Apache-2.0

//! The driver's program run as a test asks: in a directory, with arguments
//! and an environment, Git's own variables of a hook it may run under left
//! out.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::Said;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The driver run in `directory` with `arguments` and `environment`.
pub(crate) fn xtask(directory: &Path, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
    let mut run = Run::new(PROGRAM)
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(Timeout::Start);
    for (name, value) in environment {
        run = run.env(name, value);
    }
    Said::from(run.output().expect("the driver ran"))
}
