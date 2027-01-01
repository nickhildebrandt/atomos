// SPDX-License-Identifier: Apache-2.0

//! The programs a release puts beside `atomos`; the option every command
//! that builds an image is told where they are with; and the tests'
//! `atomos`, alone in a directory of its own, or as a release installs it.

use std::path::Path;

/// Every program a release puts beside `atomos` -- the Debian package's
/// `/usr/lib/atomos/` -- by its name, as the one table of programs derives
/// them ([`atomos_programs::beside`], decision 0264): what an installed
/// `atomos` finds beside itself. `tests/released.rs` holds them to the
/// package's assets.
pub(crate) fn beside() -> Vec<&'static str> {
    atomos_programs::beside()
        .into_iter()
        .map(|program| program.name)
        .collect()
}

/// What a working copy runs to have beside its release programs, in
/// `target/release`, every list a release lays there -- the atomos Desktop
/// and the atomos Manual, which the one build of the programs lays
/// ([`atomos_programs::BUILT_BY`]), and the crates each program is built
/// from, which ci/release-flags.sh's `release_lay` lays -- as the effect
/// stage builds and lays them: what a test that reads one says where it is
/// not there.
pub(crate) fn lay() -> String {
    format!(
        "{} && . ci/release-flags.sh && release_lay \"$PWD\" target",
        atomos_programs::BUILT_BY
    )
}

/// `--programs <DIRECTORY>`, the directory the effect stage builds the
/// programs a release ships in and lays its lists beside them
/// ([`atomos_testkit::measured::programs`]): what every command the tests
/// run that builds an image is handed, so that none looks beside the tests'
/// own `atomos` -- which finds nothing there ([`alone`]): the tests'
/// `atomos` is a debug build in `target/debug`, where the effect stage
/// builds nothing, and whose neighbours, where an earlier build left some,
/// are not the programs a release ships (2026-12-17). Each command reads of
/// it what its machines carry.
pub(crate) fn programs() -> [std::ffi::OsString; 2] {
    [
        "--programs".into(),
        atomos_testkit::measured::programs().into_os_string(),
    ]
}

/// The tests' `atomos`, copied alone into a directory of its own: where it
/// looks beside itself for a program it was not handed, it finds none, and
/// says so -- on every machine, however many programs an earlier build left
/// in `target/debug` beside the tests' own (M0.58's first defect, green on
/// the laptop and red on the first fresh host). The copy is the testkit's
/// ([`atomos_testkit::executable::alone`]): named by its content, made once
/// by whichever test process asks first, never written over, and held for
/// as long as this process runs -- every test runs as a process of its own
/// in the effect stage, and each starts programs from it by its path.
pub(crate) fn alone() -> &'static Path {
    static ALONE: std::sync::OnceLock<atomos_testkit::executable::Alone> =
        std::sync::OnceLock::new();
    ALONE
        .get_or_init(|| {
            atomos_testkit::executable::alone(
                Path::new(env!("CARGO_BIN_EXE_atomos")),
                &Path::new(env!("CARGO_TARGET_TMPDIR")).join("atomos-alone"),
            )
        })
        .program()
}

/// The tests' `atomos` as a release installs it: copied into a directory of
/// its own ([`atomos_testkit::executable::alone`]), beside a stand-in for
/// every program a release puts there ([`beside`]) and for the atomos
/// Manual and Desktop -- what a person who installed atomos runs, whose
/// `atomos validate` finds nothing of atomos's own lacking
/// (`build::provided`): the `atomos` the manual's and the site's
/// transcripts are run with, which a reader runs. Each stand-in leads to
/// `/bin/true`, as nothing these transcripts run reads one; each is laid by
/// whichever process asks first, at once -- a link, a directory -- and
/// found laid by every other.
pub(crate) fn installed() -> &'static Path {
    static INSTALLED: std::sync::OnceLock<atomos_testkit::executable::Alone> =
        std::sync::OnceLock::new();
    INSTALLED
        .get_or_init(|| {
            let installed = atomos_testkit::executable::alone(
                Path::new(env!("CARGO_BIN_EXE_atomos")),
                &Path::new(env!("CARGO_TARGET_TMPDIR")).join("atomos-installed"),
            );
            let directory = installed.program().parent().expect("in a directory");
            let laid = |made: std::io::Result<()>| match made {
                Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                    panic!("a stand-in: {}", atomos_error::said(&error))
                }
                _ => {}
            };
            for name in beside() {
                laid(std::os::unix::fs::symlink(
                    "/bin/true",
                    directory.join(name),
                ));
            }
            for tree in [atomos_programs::MANUAL, atomos_programs::DESKTOP] {
                laid(std::fs::create_dir(directory.join(tree)));
            }
            installed
        })
        .program()
}
