// SPDX-License-Identifier: Apache-2.0

//! What a call into ZFS answers when it fails: libzfs's error, by its name
//! in `zfs_error_t` and the description libzfs gives it; or the kernel's,
//! by its errno or its name in `zfs_errno_t` -- never a text to match.

use atomos_zfs_model::nvlist::{Malformed, Unencodable};
use atomos_zfs_model::state::Incomplete;

use crate::codes;
use crate::raw::ffi;

/// Why a call into ZFS failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// ZFS is not there to be called: its module is not loaded, or
    /// `/dev/zfs` cannot be opened.
    #[error("ZFS cannot be reached: {0}")]
    Unreachable(String),
    /// The library or the kernel module is not of the release atomos pins:
    /// a machine changed by hand, never one atomos built.
    #[error(
        "the {what} is of OpenZFS {said:?}, not of {} that atomos built it with: the machine was changed outside atomos",
        atomos_zfs_model::pin::VERSION
    )]
    Release {
        /// The library or the kernel module.
        what: &'static str,
        /// What it says it is.
        said: String,
    },
    /// libzfs refused: what was done, its error and what it said.
    #[error("{doing}: {description} ({code})")]
    Library {
        /// What was done.
        doing: String,
        /// Its error.
        code: LibraryCode,
        /// What libzfs said of it.
        description: String,
    },
    /// The kernel refused a call of `libzfs_core`, or a device the search
    /// for a pool read: its errno.
    #[error("{doing}: {code}")]
    Kernel {
        /// What was done.
        doing: String,
        /// Its error.
        code: KernelCode,
    },
    /// A pool found on its devices that another host holds, as `zpool
    /// import` without `-f` refuses it: never imported.
    #[error("the pool {pool} is another host's: {claim}")]
    Claimed {
        /// The pool.
        pool: String,
        /// Why it is another host's.
        claim: atomos_zfs_model::state::Claim,
    },
    /// A raw key that is not [`crate::WRAPPING_KEY`] bytes, its length:
    /// refused before the kernel sees it.
    #[error("a raw key is {0} bytes, not {expected}", expected = crate::WRAPPING_KEY)]
    KeyLength(usize),
    /// A name or a value holds a NUL, which C reads as its end.
    #[error("{0:?} holds a NUL and cannot be handed to ZFS")]
    Nul(String),
    /// A list could not be packed for the library.
    #[error("a list for ZFS could not be packed")]
    Unencodable(#[from] Unencodable),
    /// libnvpair refused a list the model packed: the error number it
    /// answered.
    #[error("libnvpair refused a list the binding packed (error {0})")]
    Unpackable(i32),
    /// A list the library answered could not be read.
    #[error("a list ZFS answered could not be read")]
    Malformed(#[from] Malformed),
    /// A pool's configuration lacks what a pool's holds.
    #[error("a pool's configuration could not be read")]
    Incomplete(#[from] Incomplete),
}

/// An error of libzfs, `zfs_error_t` (`<libzfs.h>`, OpenZFS 2.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryCode(pub(crate) ffi::zfs_error_t);

impl LibraryCode {
    /// Its name, `EZFS_NOENT`; none for a number 2.4.5 does not have.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        named(&codes::LIBRARY, self.0)
    }

    /// Its number.
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for LibraryCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word}"),
            None => write!(
                formatter,
                "libzfs's error {}, which OpenZFS 2.4.5 does not have",
                self.0
            ),
        }
    }
}

/// An error of the kernel's, as `libzfs_core` answers it: an errno, or one
/// of `zfs_errno_t` (`<sys/fs/zfs.h>`, OpenZFS 2.4.5), which begin at
/// 1024.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCode(pub(crate) i32);

impl KernelCode {
    /// Its name, `ZFS_ERR_WRONG_PARENT`, where it is one of
    /// `zfs_errno_t`.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        u32::try_from(self.0)
            .ok()
            .and_then(|number| named(&codes::KERNEL, number))
    }

    /// Its number.
    #[must_use]
    pub fn number(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for KernelCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word}"),
            None if self.0 < 1024 => write!(
                formatter,
                "{}",
                atomos_error::said(&std::io::Error::from_raw_os_error(self.0))
            ),
            None => write!(
                formatter,
                "the kernel's error {}, which OpenZFS 2.4.5 does not have",
                self.0
            ),
        }
    }
}

/// The name of `number` in `table`.
pub(crate) fn named<const N: usize>(
    table: &[(u32, &'static str); N],
    number: u32,
) -> Option<&'static str> {
    table
        .iter()
        .find(|(value, _)| *value == number)
        .map(|(_, word)| *word)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{KernelCode, LibraryCode};
    use crate::codes;

    /// The names of the constants of `prefix`, of the type `kind`, the
    /// generated binding declares.
    fn generated(prefix: &str, kind: &str) -> BTreeSet<String> {
        include_str!("raw/ffi.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("pub const "))
            .filter_map(|rest| rest.split_once(": "))
            .filter(|(name, rest)| {
                name.starts_with(prefix) && rest.starts_with(&format!("{kind} ="))
            })
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    /// Verifies: REQ-ZFS-6. Technique: exhaustive over the three
    /// enumerations. Oracle: the generated binding (OpenZFS 2.4.5's
    /// headers): every constant is a row, and every row a constant.
    #[test]
    fn every_value_of_the_three_enumerations_is_mapped_by_its_name() {
        for (table, prefix, kind) in [
            (codes::LIBRARY.to_vec(), "EZFS_", "zfs_error"),
            (codes::KERNEL.to_vec(), "ZFS_ERR_", "zfs_errno_t"),
            (codes::STATUS.to_vec(), "ZPOOL_STATUS_", "zpool_status_t"),
        ] {
            let rows: BTreeSet<String> = table.iter().map(|(_, word)| (*word).to_owned()).collect();
            assert_eq!(rows, generated(prefix, kind), "{prefix}");
            let numbers: BTreeSet<u32> = table.iter().map(|(number, _)| *number).collect();
            assert_eq!(numbers.len(), table.len(), "{prefix}: a number twice");
        }
    }

    /// Verifies: REQ-ZFS-6. Technique: equivalence partitioning, a named
    /// error, an unnamed one, an errno. Oracle: specification.
    #[test]
    fn an_error_is_said_by_its_name_or_its_number() {
        assert_eq!(LibraryCode(2009).to_string(), "EZFS_NOENT");
        assert_eq!(LibraryCode(2009).number(), 2009);
        assert_eq!(
            LibraryCode(1).to_string(),
            "libzfs's error 1, which OpenZFS 2.4.5 does not have"
        );
        assert_eq!(KernelCode(1024).to_string(), "ZFS_ERR_CHECKPOINT_EXISTS");
        assert_eq!(KernelCode(1024).number(), 1024);
        assert_eq!(KernelCode(2).word(), None);
        assert!(
            KernelCode(2)
                .to_string()
                .contains("No such file or directory")
        );
        assert_eq!(
            KernelCode(5000).to_string(),
            "the kernel's error 5000, which OpenZFS 2.4.5 does not have"
        );
        assert_eq!(KernelCode(-1).word(), None);
    }
}
