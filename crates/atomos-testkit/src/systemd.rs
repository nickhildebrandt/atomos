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
/// the machine's configuration. In the C locale, with no manual page
/// looked for: what it says is what a test reads.
#[must_use]
pub fn verify<P: AsRef<Path>>(units: &[P]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = [
        "env".to_owned(),
        "LC_ALL=C".to_owned(),
        format!("SYSTEMD_UNIT_PATH={VENDOR_UNITS}"),
        "systemd-analyze".to_owned(),
        "verify".to_owned(),
        "--man=no".to_owned(),
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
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

    use super::verify;

    #[test]
    fn the_command_names_the_vendor_directory_alone_and_the_units_last() {
        let argv = verify(&[Path::new("/a/one.service"), Path::new("/b/two.socket")]);
        assert_eq!(
            argv,
            [
                "env",
                "LC_ALL=C",
                "SYSTEMD_UNIT_PATH=/usr/lib/systemd/system",
                "systemd-analyze",
                "verify",
                "--man=no",
                "/a/one.service",
                "/b/two.socket",
            ]
            .map(OsString::from)
        );
    }
}
