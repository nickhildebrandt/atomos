// SPDX-License-Identifier: Apache-2.0

//! What `atomos-time` is linked against: Debian's libraries, as shared
//! objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs, which
//! the `time` module installs (`atomos_modules::time`).

/// Verifies: REQ-TIME-270. Technique: scenario. Oracle: specification.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-time")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library and its mathematics, OpenSSL, which NTS's key exchange
    // and its AEAD are made with, and the TPM Software Stack the steerer
    // keeps the latest time the machine vouches for in: ESAPI, its
    // marshalling, its words for a response code and its loader of TCTIs.
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libm.so.6",
            "libssl.so.3",
            "libtss2-esys.so.0",
            "libtss2-mu.so.0",
            "libtss2-rc.so.0",
            "libtss2-tctildr.so.0"
        ]
    );
}
