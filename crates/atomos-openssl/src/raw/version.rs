// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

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
