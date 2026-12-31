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

/// Info-ZIP's zip.
pub(crate) const ZIP: Program = Program {
    name: "zip",
    runs: &["/usr/bin/zip"],
    options: &["ZIP", "ZIPOPT"],
};

/// 7-Zip, which reads RAR too.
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
    let (output, bound) = ran(program, arguments, folder);
    assert!(
        output.status.success(),
        "{} {arguments:?} ended with {} (timeout's 124: past {bound} s): {}{}",
        program.name,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// How `program` ended when run with `arguments` in `folder` as
/// [`asked`] runs it, and what it said, for a program that may refuse a
/// part of what it is asked -- 7-Zip ends in 2 where it cannot decode one
/// member and extracts the others. A program that did not run through
/// within its category's bound (timeout's 124) or was ended by a signal
/// fails the test all the same.
pub(crate) fn tried(program: &Program, arguments: &[&str], folder: &Path) -> std::process::Output {
    let (output, bound) = ran(program, arguments, folder);
    assert!(
        output.status.code().is_some_and(|code| code != 124),
        "{} {arguments:?} ended with {} (timeout's 124: past {bound} s): {}{}",
        program.name,
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `program` run with `arguments` in `folder`, in its namespaces with the
/// pinned environment laid over the machine's: how it ended, and the bound
/// it ran within, in seconds.
fn ran(program: &Program, arguments: &[&str], folder: &Path) -> (std::process::Output, String) {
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
             ci/oracles/packages, and run `cargo xtask oracle update`",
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
    (output, bound)
}

/// The items of 7-Zip's technical listing (`7z l -slt`), each its fields
/// by name: the blocks after the line of dashes that name a path.
pub(crate) fn seven_zip_items(listing: &str) -> Vec<std::collections::BTreeMap<String, String>> {
    let Some((_, items)) = listing.split_once("\n----------\n") else {
        panic!("7-Zip listed no item: {listing}");
    };
    items
        .split("\n\n")
        .filter(|block| block.lines().any(|line| line.starts_with("Path = ")))
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .map(|(key, value)| (key.to_owned(), value.trim().to_owned()))
                .collect()
        })
        .collect()
}
