// SPDX-License-Identifier: GPL-3.0-or-later

//! A case run again in a process of its own: what a case that makes a
//! source of signals needs, since signals are blocked only in a process of
//! one thread (decision 0149) and the test harness runs several.

use std::path::Path;

/// Whether this is the case `name` run again in its child process, told so
/// by `variable`; where it is not, runs it so -- with `runtime` as its
/// `RUNTIME_DIRECTORY`, where one is given -- and fails where the child
/// failed.
pub(crate) fn in_its_child(variable: &str, name: &str, runtime: Option<&Path>) -> bool {
    if std::env::var_os(variable).is_some() {
        return true;
    }
    let mut command =
        atomos_testkit::run::command(std::env::current_exe().expect("the test binary"));
    command
        .args(["--exact", name, "--nocapture"])
        .env(variable, "1");
    if let Some(runtime) = runtime {
        command.env("RUNTIME_DIRECTORY", runtime);
    }
    let output = command.output().expect("the case run again");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}
