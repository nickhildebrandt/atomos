// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node` is linked against: Debian's libraries, as shared
//! objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-node"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library, OpenSSL, the two decompressors of journald's fields,
    // and zlib, whose gzip a receiver outside the project's domain is sent:
    // the packages the telemetry module installs.
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "liblzma.so.5",
            "libssl.so.3",
            "libz.so.1",
            "libzstd.so.1"
        ]
    );
}
