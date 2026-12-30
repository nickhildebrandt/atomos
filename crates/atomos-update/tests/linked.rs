// SPDX-License-Identifier: Apache-2.0

//! What `atomos-update` is linked against: Debian's libraries, as shared
//! objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

/// Verifies: REQ-TPM-11. Technique: partition. Oracle: observation.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-update")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library and OpenSSL, which every image carries for its HTTPS,
    // and the TPM Software Stack it keeps the minimum and the brake's
    // anchor in the TPM through: ESAPI, its marshalling, its words for a
    // response code and its loader of TCTIs.
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3",
            "libtss2-esys.so.0",
            "libtss2-mu.so.0",
            "libtss2-rc.so.0",
            "libtss2-tctildr.so.0"
        ]
    );
}
