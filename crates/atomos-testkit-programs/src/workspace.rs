// SPDX-License-Identifier: Apache-2.0

//! A program of the workspace a test runs as an image carries it, built for
//! the test by cargo ([`program`]): the stage that runs the oracles
//! builds no release, and a test reaches no other package's program through
//! Cargo's `CARGO_BIN_EXE_<name>`, which names its own package's alone.
//!
//! **What it is built from.** The checkout alone: cargo is the one that
//! built the testkit (`CARGO`), run `--locked --offline` within a build's
//! time ([`Timeout::Build`]), without what a caller's environment could have
//! the compiler do ([`UNINHERITED`], the release's own list) -- a coverage
//! run's flags would have the program write that run's profiles, which its
//! reader cannot map to any program it measured.
//!
//! **Where it is built.** In a target directory of its own beneath the
//! test's scratch directory (`CARGO_TARGET_TMPDIR`), named to cargo
//! (`--target-dir`), never the one the test was built in: cargo puts the
//! program where it is told, so the path is cargo's layout of that
//! directory and nothing guessed of the test's own -- and a build without
//! the run's flags never undoes, in the run's target directory, what the
//! run built with them. The directory is kept between runs, as the
//! target directory is, so that only the first build compiles the program's
//! crates.

use std::path::{Path, PathBuf};

use atomos_cargo::environment::UNINHERITED;
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

/// The target directory the programs are built in, beneath a test's
/// scratch directory.
const TARGET: &str = "programs";

/// The directory of cargo's default profile within a target directory,
/// where a build for the machine it runs on puts its programs.
const PROFILE: &str = "debug";

/// Why a program was not built.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// cargo was not run to its end -- boxed, as the run's error is large.
    #[error("cargo was not run to its end")]
    Unrun(#[from] Box<run::Error>),
    /// cargo refused, or the build failed.
    #[error("cargo did not build {binary} of {package}: {said}")]
    Refused {
        /// The package asked for.
        package: String,
        /// Its program asked for.
        binary: String,
        /// What cargo said on standard error.
        said: String,
    },
    /// cargo built it, and it is not where cargo puts it.
    #[error("{binary} is not at {}, where cargo builds it", path.display())]
    Missing {
        /// The program.
        binary: String,
        /// Where it was looked for.
        path: PathBuf,
    },
}

/// The program `binary` of the workspace's package `package`, built for a
/// test beneath `scratch` -- the calling test's own
/// `env!("CARGO_TARGET_TMPDIR")` -- and where it is.
///
/// # Panics
///
/// Where cargo cannot be run, refuses or fails, or the program is not where
/// cargo builds it: the test cannot run the program it is about.
#[must_use]
pub fn program(package: &str, binary: &str, scratch: &Path) -> PathBuf {
    built(package, binary, scratch).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`program`], or why not.
fn built(package: &str, binary: &str, scratch: &Path) -> Result<PathBuf, Error> {
    let target = scratch.join(TARGET);
    let mut cargo = Run::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--offline",
            "-p",
            package,
            "--bin",
            binary,
            "--target-dir",
        ])
        .args([&target])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .timeout(Timeout::Build);
    for variable in UNINHERITED {
        cargo = cargo.env_remove(variable);
    }
    let output = cargo.output().map_err(Box::new)?;
    if !output.status.success() {
        return Err(Error::Refused {
            package: package.to_owned(),
            binary: binary.to_owned(),
            said: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    located(&target, binary)
}

/// Where cargo puts `binary` built in the target directory `target` for
/// the machine it runs on, where it is there.
fn located(target: &Path, binary: &str) -> Result<PathBuf, Error> {
    let path = target.join(PROFILE).join(binary);
    if path.is_file() {
        Ok(path)
    } else {
        Err(Error::Missing {
            binary: binary.to_owned(),
            path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, PROFILE, built, located};

    #[test]
    fn a_program_is_found_where_cargo_puts_it_and_its_absence_said() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("a directory: {}", atomos_error::said(&error)));
        let absent = located(directory.path(), "atomos-absent");
        assert!(
            matches!(&absent, Err(Error::Missing { binary, path })
                if binary == "atomos-absent"
                    && path == &directory.path().join(PROFILE).join("atomos-absent")),
            "{absent:?}"
        );
        let place = directory.path().join(PROFILE);
        std::fs::create_dir(&place)
            .unwrap_or_else(|error| panic!("the profile: {}", atomos_error::said(&error)));
        std::fs::write(place.join("atomos-present"), "")
            .unwrap_or_else(|error| panic!("the program: {}", atomos_error::said(&error)));
        assert_eq!(
            located(directory.path(), "atomos-present").ok(),
            Some(place.join("atomos-present"))
        );
    }

    #[test]
    fn a_package_the_workspace_has_not_is_refused_with_what_cargo_said() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("a directory: {}", atomos_error::said(&error)));
        let refused = built("atomos-absent", "atomos-absent", directory.path());
        let Err(Error::Refused {
            package,
            binary,
            said,
        }) = &refused
        else {
            panic!("{refused:?}");
        };
        assert_eq!(
            (package.as_str(), binary.as_str()),
            ("atomos-absent", "atomos-absent")
        );
        assert!(said.contains("atomos-absent"), "{said}");
    }
}
