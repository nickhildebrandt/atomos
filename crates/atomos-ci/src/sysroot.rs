// SPDX-License-Identifier: Apache-2.0

//! atomos's sysroot (`atomos-sysroot`, roadmap M24.8), laid before
//! anything compiles against it: by every run of the pipeline whose stages
//! compile, by `cargo xtask setup`, and by a release build that compiles --
//! on every machine, with no step by hand.
//!
//! The driver links nothing of the product, and no cryptography (§4): it
//! starts programs. First the check, `atomos-sysroot-check`, a program
//! that links the sysroot's own crate alone, so that a sysroot already laid
//! costs the compile of the two crates and a read of its files; only where
//! it is not its pins, the laying, `cargo xtask build sysroot`, the program
//! that links the build facility (`atomos-manual-build`), which lays it
//! from the facility's results, kept or built. A workspace that pins no
//! component has no sysroot, and nothing is started for it.

use std::ffi::OsStr;
use std::path::Path;

use atomos_arguments::Command;

use crate::process::Program;
use crate::task::grammar::TASK_EXITS;

/// `validate sysroot`: whether the sysroot is its pins, laying nothing;
/// attached beneath `validate`.
pub static VALIDATE_SYSROOT: Command = Command {
    description: "Says whether the sysroot the workspace's programs link against is every \
                  component's pin, by atomos-sysroot-check, a program that links the sysroot's \
                  own crate alone, and lays nothing: cargo xtask build sysroot lays it.",
    exits: TASK_EXITS,
    ..Command::named("sysroot", "Say whether the sysroot is its pins")
};

/// Where the workspace pins its sysroot's components, a file each: the
/// crate that checks a build against them carries them.
pub const PINS: &str = "crates/atomos-sysroot/data";

/// What a pin's file is named with.
const PINNED: &str = ".pin";

/// Whether the workspace at `root` has a sysroot: a component pinned.
#[must_use]
pub fn declared(root: &Path) -> bool {
    std::fs::read_dir(root.join(PINS)).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(PINNED))
    })
}

/// What `cargo xtask <arguments>` runs for a task that links the product:
/// the program that holds it, built in the product's own debug profile
/// beside the crates it links, in the workspace at `root`.
#[must_use]
pub fn handed<S: AsRef<OsStr>>(root: &Path, arguments: &[S]) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
        .args(arguments)
        .current_dir(root)
}

/// The program that says whether the sysroot of the workspace at `root` is
/// its pins, `atomos-sysroot-check`, built beside the crates it links: what
/// `cargo xtask validate sysroot` runs.
#[must_use]
pub fn checking(root: &Path) -> Program {
    Program::cargo()
        .args(["run", "--quiet", "--package", "atomos-sysroot-check"])
        .current_dir(root)
}

/// The program that lays the sysroot of the workspace at `root`.
#[must_use]
pub fn laying(root: &Path) -> Program {
    handed(root, &["build", "sysroot"])
}

/// The word `atomos-sysroot-check` answers its components by
/// (`atomos_sysroot::ANSWER`).
const ANSWER: &str = "components";

/// The program that answers, once the sysroot of the workspace at `root`
/// is its pins, the sysroot and each component's release and pin --
/// `atomos-sysroot-check components`, built as [`checking`] builds it --
/// which the generator of the bindings reads ([`crate::binding`]).
#[must_use]
pub fn answering(root: &Path) -> Program {
    checking(root).args(["--", ANSWER])
}

#[cfg(test)]
mod tests {
    use super::{PINS, answering, checking, declared, laying};

    #[test]
    fn a_workspace_has_a_sysroot_where_it_pins_a_component() {
        // Requirement: a sysroot is laid where the workspace has one.
        // Technique: the three states of the pins' directory. Oracle: a
        // pin is a `.pin` file there.
        let directory = tempfile::tempdir().expect("a directory");
        assert!(!declared(directory.path()), "no directory");
        let pins = directory.path().join(PINS);
        std::fs::create_dir_all(&pins).expect("made");
        std::fs::write(pins.join("README"), b"").expect("written");
        assert!(!declared(directory.path()), "no pin in it");
        std::fs::write(pins.join("openzfs.pin"), b"").expect("written");
        assert!(declared(directory.path()));
    }

    #[test]
    fn the_sysroot_is_checked_by_its_own_crate_and_laid_by_the_program_that_links_the_facility() {
        // Requirement: the driver links nothing of the product (CONTRIBUTING
        // §5, atomos-ci), and a laid sysroot costs no build of the product
        // (zfssysroot, ruling 2). Technique: the command lines said. Oracle:
        // the programs' own grammar.
        let root = std::path::Path::new("/w");
        let said = laying(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-manual-build -- build sysroot"),
            "{said}"
        );
        let said = checking(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-sysroot-check"),
            "{said}"
        );
        let said = answering(root).said();
        assert!(
            said.ends_with("run --quiet --package atomos-sysroot-check -- components"),
            "{said}"
        );
    }
}
