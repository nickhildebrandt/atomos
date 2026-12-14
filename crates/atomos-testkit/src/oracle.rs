// SPDX-License-Identifier: Apache-2.0

//! Debian's programs an oracle test asks (§7), as an image installs them,
//! laid over the machine's own ([decision 0077]).
//!
//! The packages are pinned in `ci/oracles/packages.lock` and laid out by
//! `cargo xtask oracles lay`; the mechanism stage lays them out and names
//! the directory to the tests in [`ENVIRONMENT`]. A test lays that
//! directory's `usr` and `etc` over the machine's, as the first thing a
//! script does as root of a user and mount namespace of its own
//! ([`laid_over`]), and runs the programs there: Unbound and Kea are the
//! image's, at the image's version, on a machine that installed neither --
//! and the machine's own are untouched, outside the namespace and in it,
//! where whatever the environment does not hold is still the machine's.
//!
//! [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md

use std::ffi::OsStr;

/// The variable that names the laid-out environment to a test.
pub const ENVIRONMENT: &str = "ATOMOS_ORACLES";

/// What a script run as root of a user and mount namespace of its own does
/// first: the environment's `/usr` and `/etc` laid over the machine's, each
/// an overlay whose upper layer is the environment's.
///
/// # Panics
///
/// Where [`ENVIRONMENT`] names no directory, or one whose path an overlay's
/// options cannot say: an oracle test is run by the mechanism stage, which
/// lays the environment out and names it, or by hand after
/// `cargo xtask oracles lay`, whose answer is the directory to name.
#[must_use]
pub fn laid_over() -> String {
    script(std::env::var_os(ENVIRONMENT).as_deref())
}

/// [`laid_over`], of the environment `named` names.
fn script(named: Option<&OsStr>) -> String {
    let root = named
        .and_then(OsStr::to_str)
        .filter(|root| std::path::Path::new(root).join("usr").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "{ENVIRONMENT} names no environment laid out: an oracle test runs Debian's \
                 programs as `cargo xtask oracles lay` lays them out, and is run by \
                 `ci/run-all.sh mechanism`, or with {ENVIRONMENT} set to the directory that \
                 command answers"
            )
        });
    // An overlay's options are separated by commas and its layers by
    // colons, and the script is the shell's: a path with any of them, or
    // with a quote or a space, is one the mount cannot be told.
    assert!(
        root.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)),
        "{ENVIRONMENT} names {root:?}, a path an overlay's options cannot say"
    );
    ["usr", "etc"]
        .iter()
        .map(|top| format!("mount -t overlay overlay -o lowerdir={root}/{top}:/{top} /{top}"))
        .collect::<Vec<_>>()
        .join(" && ")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{ENVIRONMENT, laid_over, script};

    #[test]
    fn the_environment_s_usr_and_etc_are_laid_over_the_machine_s() {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(laid.path().join("usr")).expect("made");
        let root = laid.path().to_str().expect("a plain path");
        assert_eq!(
            script(Some(OsStr::new(root))),
            format!(
                "mount -t overlay overlay -o lowerdir={root}/usr:/usr /usr && mount -t overlay \
                 overlay -o lowerdir={root}/etc:/etc /etc"
            )
        );
    }

    #[test]
    fn the_environment_laid_over_is_the_one_the_variable_names() {
        // Set or not, as whoever runs the tests has it: the same script, or
        // the same refusal.
        let named = std::env::var_os(ENVIRONMENT);
        assert_eq!(
            std::panic::catch_unwind(laid_over).ok(),
            std::panic::catch_unwind(|| script(named.as_deref())).ok()
        );
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_test_without_the_environment_says_how_it_is_laid_out() {
        let _ = script(None);
    }

    #[test]
    #[should_panic(expected = "ATOMOS_ORACLES names no environment laid out")]
    fn a_directory_without_its_usr_is_no_environment() {
        let empty = tempfile::tempdir().expect("a directory of the test's own");
        let _ = script(Some(empty.path().as_os_str()));
    }

    #[test]
    #[should_panic(expected = "a path an overlay's options cannot say")]
    fn a_path_an_overlay_cannot_be_told_is_refused() {
        let laid = tempfile::tempdir().expect("a directory of the test's own");
        let odd = laid.path().join("a,b");
        std::fs::create_dir_all(odd.join("usr")).expect("made");
        let _ = script(Some(odd.as_os_str()));
    }
}
