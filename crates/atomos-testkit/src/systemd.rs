// SPDX-License-Identifier: Apache-2.0

//! `systemd-analyze verify` asked of atomos's own units, and of nothing the
//! machine that runs the test configured for itself (§7).
//!
//! `verify` loads every unit the ones it is handed reach, and it looks them
//! up where the machine's manager would: its local configuration in
//! `/etc/systemd/system` and `/run/systemd`, then the vendor directory. A
//! service's default dependencies reach `sockets.target`, and whatever the
//! machine's administrator enabled there is loaded and judged with the
//! test's units: on the build VMs, Microsoft Defender enables a socket of
//! its own through `/etc/systemd/system/sockets.target.wants`, whose
//! `ListenStream=` under `/var/run/` `verify` complains of -- and three
//! oracle tests failed on a unit that is not atomos's (2026-12-18).
//!
//! The rule is the units' origin, never their names: a unit is looked up in
//! the directories of the units a test hands -- atomos's own, as a build
//! writes them -- and in the vendor directory, [`VENDOR_UNITS`], where
//! Debian's packages install theirs, as they do on an image. `verify` puts
//! the directories of the units it is handed first by itself; a
//! `SYSTEMD_UNIT_PATH` without an empty entry is the whole path after them,
//! so neither the machine's local configuration nor any default of
//! systemd's is read. A flaw of the units a test hands is said as before; a
//! flaw of what the machine enabled for itself never is. The vendor
//! directory is the machine's all the same: a foreign package that shipped
//! a unit there with a static link to it would be read.
//!
//! `systemd-analyze` is the image's, Debian's systemd pinned for the oracles
//! and laid over the machine's ([`crate::oracle`], decision 0077), and the
//! vendor directory it reads holds the units the image's systemd brings,
//! beside the machine's own above: an image's units are judged by the
//! systemd that runs them.
//!
//! Only the command line is made here: what a test starts, it starts itself
//! (§3). Its oracles are atomos-modules', beside the unit writer whose units
//! they verify (`tests/systemd_verifier.rs`).

use std::ffi::OsString;
use std::path::Path;

/// Where Debian's packages install their units, the one directory of the
/// machine's an image has as well.
pub const VENDOR_UNITS: &str = "/usr/lib/systemd/system";

/// The command line that asks `systemd-analyze verify` of `units` -- unit
/// files a test wrote, each named by its path -- looked up as an image
/// looks them up: in their own directories and [`VENDOR_UNITS`], never in
/// the machine's configuration; the program and the vendor directory the
/// pinned environment's ([`crate::oracle::words`]). In the C locale, with
/// no manual page looked for: what it says is what a test reads.
///
/// # Panics
///
/// As [`crate::oracle::words`]: where the environment is not laid out.
#[must_use]
pub fn verify<P: AsRef<Path>>(units: &[P]) -> Vec<OsString> {
    verified(crate::oracle::words("env"), units)
}

/// The command line that asks `systemd-analyze verify` of `units` -- unit
/// files of a machine an image runs, each named by its path -- on that
/// machine itself, where a test lays it in a unit of its own: there the
/// machine's units are the image's, looked up where systemd looks them up
/// as it runs them, and the program the image's. In the C locale -- the
/// unit's `Environment=`, as a unit's command line sets none -- with no
/// manual page looked for: what it says is what a test reads.
#[must_use]
pub fn verify_on_the_machine<P: AsRef<Path>>(units: &[P]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = [VERIFIER, "verify", "--man=no"]
        .map(OsString::from)
        .to_vec();
    argv.extend(
        units
            .iter()
            .map(|unit| unit.as_ref().as_os_str().to_owned()),
    );
    argv
}

/// The verifier, by the path the image installs it at: never a name
/// looked up on a `PATH` whose first directories the environment does not
/// cover (decision 0077).
const VERIFIER: &str = "/usr/bin/systemd-analyze";

/// [`verify`], after `env`, the words that start the environment's `env`.
fn verified<P: AsRef<Path>>(env: Vec<OsString>, units: &[P]) -> Vec<OsString> {
    let mut argv = env;
    argv.extend(
        [
            "LC_ALL=C".to_owned(),
            format!("SYSTEMD_UNIT_PATH={VENDOR_UNITS}"),
            VERIFIER.to_owned(),
            "verify".to_owned(),
            "--man=no".to_owned(),
        ]
        .map(OsString::from),
    );
    argv.extend(
        units
            .iter()
            .map(|unit| unit.as_ref().as_os_str().to_owned()),
    );
    argv
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{verified, verify, verify_on_the_machine};

    #[test]
    fn on_the_machine_the_command_names_the_program_by_its_path_and_the_units_last() {
        assert_eq!(
            verify_on_the_machine(&[Path::new("/etc/systemd/system/one.service")]),
            [
                "/usr/bin/systemd-analyze",
                "verify",
                "--man=no",
                "/etc/systemd/system/one.service",
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn the_command_names_the_vendor_directory_alone_and_the_units_last() {
        let env = vec![OsString::from("pinned"), OsString::from("env")];
        let argv = verified(
            env,
            &[Path::new("/a/one.service"), Path::new("/b/two.socket")],
        );
        assert_eq!(
            argv,
            [
                "pinned",
                "env",
                "LC_ALL=C",
                "SYSTEMD_UNIT_PATH=/usr/lib/systemd/system",
                "/usr/bin/systemd-analyze",
                "verify",
                "--man=no",
                "/a/one.service",
                "/b/two.socket",
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn the_program_is_the_pinned_environment_s() {
        // Set or not, as whoever runs the tests has it: the environment's
        // `env` first, or the same refusal.
        let units = [Path::new("/a/one.service")];
        assert_eq!(
            std::panic::catch_unwind(|| verify(&units)).ok(),
            std::panic::catch_unwind(|| verified(crate::oracle::words("env"), &units)).ok()
        );
    }
}
