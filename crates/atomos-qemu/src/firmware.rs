// SPDX-License-Identifier: Apache-2.0

//! The firmware a machine starts on: atomos's own OVMF, built for Secure
//! Boot from edk2's sources by the build facility (`atomos_modules::ovmf`)
//! and laid by atomos's sysroot as its component `ovmf` -- the firmware
//! atomos tested, the same on every host (decision 0300 point 12, P5), never
//! a distribution's at its distribution's path. It is held to its pin
//! before a machine starts on it ([`Firmware::laid`]): every file the pin
//! names, by its SHA-256, so that a copy laid by hand over it, or a sysroot
//! laid from another build, starts nothing.
//!
//! Its build resends a start-up IPI a processor missed (edk2's
//! `PcdCpuApSipiResendIntervalInMicroSeconds`, 10,000 microseconds under
//! system management mode, decision 0300's exception of 2026-12-30), which
//! Debian's `ovmf 2025.02-8+deb13u1` does not: on it a machine with two
//! processors on a loaded host hangs before its kernel, 0.28 % of starts in
//! the study earlybootstop's lab. The record of that value, from the
//! build's own report, lies beside the images ([`RECORD`]).
//!
//! One other firmware is started, by one test alone: Debian's, the
//! comparison arm of that lab's measurement, held to the SHA-256 of each of
//! its files ([`Firmware::pinned`]).

use std::path::{Path, PathBuf};

use atomos_sysroot::pin::Entry;

/// The firmware built for Secure Boot, read-only to a machine, below the
/// sysroot: it keeps its variables where only its system management mode
/// writes them -- so on QEMU's Q35 machine with that mode, and with its
/// flash secure -- and enforces Secure Boot where its variables enrol keys:
/// the store [`crate::variables::enrolled`] writes.
pub const CODE: &str = "usr/share/OVMF/OVMF_CODE_4M.secboot.fd";

/// The firmware's empty variable store, below the sysroot: it enrols
/// nothing, and no machine starts on it -- each starts on what
/// [`crate::variables::enrolled`] makes of it (decision 0063).
pub const VARIABLES: &str = "usr/share/OVMF/OVMF_VARS_4M.fd";

/// The record of the build's start-up IPI resend, below the sysroot: each
/// line of edk2's report of its PCDs that names it, after its scope.
pub const RECORD: &str = "usr/share/OVMF/OVMF_CODE_4M.secboot.record";

/// The sysroot's component the firmware is.
pub const COMPONENT: &str = "ovmf";

/// Why no machine starts on a firmware.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// No sysroot is named.
    #[error(
        "{} is not set, which names atomos's sysroot, where atomos's OVMF is laid: `{}` lays it",
        atomos_sysroot::VARIABLE,
        atomos_sysroot::SETUP
    )]
    Unnamed,
    /// The sysroot's pin of the firmware does not read.
    #[error("the sysroot's pin of {COMPONENT}")]
    Unpinned(#[source] atomos_sysroot::Unlinkable),
    /// The sysroot's pin of the firmware names no file a machine starts
    /// on: there is nothing to hold it to.
    #[error("the sysroot's pin of {COMPONENT} names no file {0}")]
    Unheld(&'static str),
    /// The firmware is not laid as its pin.
    #[error(
        "atomos's OVMF is not laid as its pin: `{}` lays it",
        atomos_sysroot::SETUP
    )]
    Stale(#[source] atomos_sysroot::laid::Stale),
    /// A file of another firmware could not be read.
    #[error("reading {}", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A file of another firmware is not the one pinned.
    #[error("{} has the SHA-256 {found}, and {pinned} is pinned", path.display())]
    Other {
        /// The file.
        path: PathBuf,
        /// Its SHA-256, in hex.
        found: String,
        /// The SHA-256 pinned, in hex.
        pinned: String,
    },
}

/// A firmware a machine starts on: its code, read-only, and the empty
/// store its variables are enrolled from, each held to its pin when this
/// was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firmware {
    /// The code.
    code: PathBuf,
    /// The empty variable store.
    variables: PathBuf,
}

impl Firmware {
    /// atomos's OVMF, as the sysroot [`atomos_sysroot::VARIABLE`] names lays
    /// it: the firmware every machine starts on.
    ///
    /// # Errors
    ///
    /// [`Unlaid`]: no sysroot named, or one whose firmware is not its pin.
    pub fn laid() -> Result<Self, Unlaid> {
        let sysroot = std::env::var_os(atomos_sysroot::VARIABLE)
            .filter(|named| !named.is_empty())
            .ok_or(Unlaid::Unnamed)?;
        Self::laid_in(Path::new(&sysroot))
    }

    /// atomos's OVMF as the sysroot at `sysroot` lays it, every file held
    /// to the component's pin.
    ///
    /// # Errors
    ///
    /// [`Unlaid`]: pins that do not read or name no firmware, or a firmware
    /// that is not its pin.
    pub fn laid_in(sysroot: &Path) -> Result<Self, Unlaid> {
        let pin = atomos_sysroot::component(COMPONENT).map_err(Unlaid::Unpinned)?;
        Self::held(sysroot, &pin)
    }

    /// The firmware at `sysroot` held to `pin`, which names its code and
    /// its empty store.
    fn held(sysroot: &Path, pin: &atomos_sysroot::pin::Pin) -> Result<Self, Unlaid> {
        if let Some(file) = [CODE, VARIABLES]
            .into_iter()
            .find(|file| !matches!(pin.entries.get(*file), Some(Entry::File { .. })))
        {
            return Err(Unlaid::Unheld(file));
        }
        atomos_sysroot::laid::check(sysroot, pin).map_err(Unlaid::Stale)?;
        Ok(Self {
            code: sysroot.join(CODE),
            variables: sysroot.join(VARIABLES),
        })
    }

    /// Another build of OVMF for Secure Boot -- Debian's, which the lab of
    /// the start-up IPI compares atomos's with -- its code and its empty
    /// store each held to the SHA-256 given.
    ///
    /// # Errors
    ///
    /// [`Unlaid`]: a file that cannot be read, or one that is not pinned.
    pub fn pinned(
        (code, code_sha256): (&Path, &[u8; 32]),
        (variables, variables_sha256): (&Path, &[u8; 32]),
    ) -> Result<Self, Unlaid> {
        for (path, pinned) in [(code, code_sha256), (variables, variables_sha256)] {
            let bytes = std::fs::read(path).map_err(|source| Unlaid::Unread {
                path: path.to_owned(),
                source,
            })?;
            let found = atomos_cryptography::digest::content(&bytes);
            if found != *pinned {
                return Err(Unlaid::Other {
                    path: path.to_owned(),
                    found: atomos_hexadecimal::encode(found),
                    pinned: atomos_hexadecimal::encode(pinned),
                });
            }
        }
        Ok(Self {
            code: code.to_owned(),
            variables: variables.to_owned(),
        })
    }

    /// The code, read-only to a machine.
    #[must_use]
    pub fn code(&self) -> &Path {
        &self.code
    }

    /// The empty variable store every machine's own is enrolled from.
    #[must_use]
    pub fn variables(&self) -> &Path {
        &self.variables
    }
}

#[cfg(test)]
mod tests {
    use super::{CODE, Firmware, Unlaid, VARIABLES};

    /// Requirement: a firmware other than atomos's starts only where each
    /// of its files is the one pinned (ovmfsipi addendum R128-6 (2): the
    /// comparison arm laid as a pinned input with its digest checked).
    /// Technique: equivalence classes -- both held, one changed, one
    /// missing. Oracle: the SHA-256 of each file's bytes, as the one
    /// cryptography crate computes it.
    #[test]
    fn another_firmware_starts_only_where_each_file_is_its_pin() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (code, variables) = (
            directory.path().join("code.fd"),
            directory.path().join("vars.fd"),
        );
        std::fs::write(&code, b"code").expect("written");
        std::fs::write(&variables, b"variables").expect("written");
        let (code_sha256, variables_sha256) = (
            atomos_cryptography::digest::content(b"code"),
            atomos_cryptography::digest::content(b"variables"),
        );
        let firmware = Firmware::pinned((&code, &code_sha256), (&variables, &variables_sha256))
            .expect("both pinned");
        assert_eq!(
            (firmware.code(), firmware.variables()),
            (code.as_path(), variables.as_path())
        );
        let other = Firmware::pinned((&code, &variables_sha256), (&variables, &variables_sha256))
            .expect_err("the code is not its pin");
        assert!(
            matches!(&other, Unlaid::Other { path, pinned, .. }
                if *path == code && *pinned == atomos_hexadecimal::encode(variables_sha256)),
            "{other:?}"
        );
        let gone = directory.path().join("gone.fd");
        let unread = Firmware::pinned((&code, &code_sha256), (&gone, &variables_sha256))
            .expect_err("no store");
        assert!(
            matches!(&unread, Unlaid::Unread { path, .. } if *path == gone),
            "{unread:?}"
        );
    }

    /// Requirement: atomos's OVMF starts only where the sysroot lays it as
    /// its pin, and says the command that lays it where not (decision 0300
    /// point 12, P5). Technique: a sysroot with nothing, then one with the
    /// pinned paths of other bytes. Oracle: the component's pin.
    #[test]
    fn atomos_s_ovmf_starts_only_where_the_sysroot_lays_it_as_its_pin() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let refused = Firmware::laid_in(&directory.path().join("nothing")).expect_err("no sysroot");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("atomos's OVMF is not laid as its pin: `cargo xtask setup` lays it")
                && said.contains("there is no sysroot at"),
            "{said}"
        );
        for path in [CODE, VARIABLES] {
            let laid = directory.path().join(path);
            std::fs::create_dir_all(laid.parent().expect("a directory")).expect("made");
            std::fs::write(&laid, b"not the build pinned").expect("written");
        }
        let refused = Firmware::laid_in(directory.path()).expect_err("other bytes");
        assert!(matches!(refused, Unlaid::Stale(_)), "{refused:?}");
        // A pin that names neither file holds nothing, and starts nothing.
        let pin = atomos_sysroot::pin::Pin {
            component: super::COMPONENT.to_owned(),
            version: "a release".to_owned(),
            step_address: [0; 32],
            entries: std::collections::BTreeMap::new(),
        };
        let refused = Firmware::held(directory.path(), &pin).expect_err("nothing pinned");
        assert_eq!(
            atomos_error::said(&refused),
            format!("the sysroot's pin of ovmf names no file {CODE}")
        );
    }
}
