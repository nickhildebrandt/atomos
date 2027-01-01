// SPDX-License-Identifier: Apache-2.0

//! What `atomos-device-signer` is linked against: Debian's libraries, as
//! shared objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It is one of the programs that link the
//! TPM Software Stack (decision 0074 as amended 2026-12-23, REQ-TPM-11),
//! with the keyring, which opens the vault's seal itself, the updater, and
//! `atomos test`'s stand-in for atomos Setup: every other program's own
//! list, built in the same workspace with `atomos-cryptography`'s feature
//! `tpm` on, holds that it does not.

/// Verifies: REQ-TPM-11. Technique: partition. Oracle: observation.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-device-signer"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library, OpenSSL for a key's public half and a signature's
    // form, and the TPM Software Stack: ESAPI, its marshalling and its
    // words for a response code -- no loader of TCTIs: the way to the TPM
    // is atomos-tss2's own.
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3",
            "libtss2-esys.so.0",
            "libtss2-mu.so.0",
            "libtss2-rc.so.0"
        ]
    );
}
