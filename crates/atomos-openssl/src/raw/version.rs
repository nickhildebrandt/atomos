// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/version.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The version of the OpenSSL linked.

use crate::raw::sys as ffi;

/// The version of the libcrypto linked, as `OpenSSL_version_num` answers
/// it: `0xMNN00PP0`, major, minor and patch (3.5.4 is `0x30500040`).
#[must_use]
pub fn number() -> u64 {
    // SAFETY: OS-1: the call takes nothing and reads a constant of the
    // library.
    unsafe { ffi::OpenSSL_version_num() }
}

#[cfg(test)]
mod tests {
    use super::number;

    #[test]
    fn the_version_linked_is_3_5_or_newer() {
        assert!(number() >= 0x3050_0000, "{:#x}", number());
    }
}
