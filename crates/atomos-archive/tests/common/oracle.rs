// SPDX-License-Identifier: Apache-2.0

//! Debian's programs an oracle test asks, as `atomos_testkit::oracle` lays
//! them over the machine's own (decision 0077).

use std::path::{Path, PathBuf};

/// A program an oracle test asks, as Debian's packages install it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Program {
    /// Its name, as a script starts it.
    pub(crate) name: &'static str,
    /// Where it lies, and every program it runs in turn, each of which
    /// must be in the environment: a pin that is missing fails rather than
    /// being masked by the machine's own.
    pub(crate) runs: &'static [&'static str],
    /// The variables of the caller's environment it takes options from:
    /// none of them is the oracle's to inherit.
    pub(crate) options: &'static [&'static str],
}

/// GNU tar.
pub(crate) const TAR: Program = Program {
    name: "tar",
    runs: &["/usr/bin/tar"],
    options: &["TAR_OPTIONS"],
};

/// libarchive's bsdtar, which reads ZIP too.
pub(crate) const BSDTAR: Program = Program {
    name: "bsdtar",
    runs: &[
        "/usr/bin/bsdtar",
        "/usr/lib/x86_64-linux-gnu/libarchive.so.13",
    ],
    options: &["TAR_READER_OPTIONS", "TAR_WRITER_OPTIONS"],
};

/// Info-ZIP's unzip.
pub(crate) const UNZIP: Program = Program {
    name: "unzip",
    runs: &["/usr/bin/unzip"],
    options: &["UNZIP", "UNZIPOPT", "ZIPINFO"],
};

/// Info-ZIP's zip.
pub(crate) const ZIP: Program = Program {
    name: "zip",
    runs: &["/usr/bin/zip"],
    options: &["ZIP", "ZIPOPT"],
};

/// 7-Zip.
pub(crate) const SEVENZIP: Program = Program {
    name: "7z",
    runs: &["/usr/bin/7z", "/usr/lib/7zip/7z", "/usr/lib/7zip/7z.so"],
    options: &[],
};

/// What `program` says when run with `arguments` in `folder`, in
/// namespaces of its own -- user, mount, network and process -- with the
/// pinned environment laid over the machine's; the test fails where it
/// fails, with how it ended and what it said.
pub(crate) fn asked(program: &Program, arguments: &[&str], folder: &Path) -> String {
    let (ended, said, complained) = answered(program, arguments, folder);
    assert!(
        ended.success(),
        "{} {arguments:?} ended with {ended}: {said}{complained}",
        program.name
    );
    said
}

/// How `program` ended when run as [`asked`] runs it, failing or not --
/// its own refusal is an answer too -- and what it said on its standard
/// output and on its standard error. The test fails where `unshare` could
/// not be started, and where `timeout` says the program ran past its
/// category's bound (124), or could not be run (125 to 127); a failure
/// of the namespace or the overlay before the program ran is the caller's
/// to tell from the program's own by what it said.
pub(crate) fn answered(
    program: &Program,
    arguments: &[&str],
    folder: &Path,
) -> (std::process::ExitStatus, String, String) {
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    // Named, and a directory with its usr: laid_over has seen to both.
    let environment =
        std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).map_or_default(PathBuf::from);
    for pinned in program.runs {
        assert!(
            environment.join(pinned.trim_start_matches('/')).is_file(),
            "{pinned} is not in the pinned environment {}: name its package in \
             ci/oracles/packages, and run `cargo xtask oracles pin`",
            environment.display()
        );
    }
    // A program the test starts runs through within its category's bound,
    // the namespaces' first process ended with it.
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let mut command = atomos_testkit::run::command("unshare");
    for option in program.options {
        command.env_remove(option);
    }
    let output = command
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &bound,
            "sh",
            "-c",
            &script,
            "oracle",
            program.name,
        ])
        .args(arguments)
        .current_dir(folder)
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare runs: util-linux's, which every Debian machine has: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        !matches!(output.status.code(), Some(124..=127)),
        "{} {arguments:?} ran past {bound} s (124) or could not be run: {}{}",
        program.name,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}
