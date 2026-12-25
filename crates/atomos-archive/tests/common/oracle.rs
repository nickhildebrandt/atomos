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

/// dpkg-deb, which reads a Debian package's `ar` archive.
pub(crate) const DPKG_DEB: Program = Program {
    name: "dpkg-deb",
    runs: &["/usr/bin/dpkg-deb"],
    options: &["DPKG_DEB_COMPRESSOR_TYPE", "DPKG_DEB_COMPRESSOR_LEVEL"],
};

/// What `program` says when run with `arguments` in `folder`, in
/// namespaces of its own -- user, mount, network and process -- with the
/// pinned environment laid over the machine's; the test fails where it
/// fails, with how it ended and what it said.
pub(crate) fn asked(program: &Program, arguments: &[&str], folder: &Path) -> String {
    let output = answered(program, arguments, folder);
    assert!(
        output.status.success(),
        "{} {arguments:?} ended with {} (timeout's 124: past the start's bound): {}{}",
        program.name,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// How `program` ended and what it said, run as [`asked`] runs it: for a
/// test whose oracle is the program's refusal as much as its answer.
pub(crate) fn answered(
    program: &Program,
    arguments: &[&str],
    folder: &Path,
) -> std::process::Output {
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
    command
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
        })
}
