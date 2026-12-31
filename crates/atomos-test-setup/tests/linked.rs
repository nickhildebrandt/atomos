// SPDX-License-Identifier: Apache-2.0

//! What `atomos-test-setup` is linked against: Debian's libraries, as
//! shared objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It is one of the programs that link the
//! TPM Software Stack (REQ-TPM-11), laid in a test image's layer alone; a
//! `-sys` crate that found no library falls back to compiling its own copy,
//! which would leave its name out of this list.

/// Verifies: REQ-TPM-11. Technique: partition. Oracle: observation.
#[test]
fn the_stand_in_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-test-setup"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library, OpenSSL for the vault's keys and the escrow, and the
    // TPM Software Stack it seals the device's key through: ESAPI, its
    // marshalling and its loader of TCTIs.
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3",
            "libtss2-esys.so.0",
            "libtss2-mu.so.0",
            "libtss2-tctildr.so.0"
        ]
    );
}
