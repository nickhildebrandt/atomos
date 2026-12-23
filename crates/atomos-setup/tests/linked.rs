// SPDX-License-Identifier: Apache-2.0

//! What `atomos-setup` is linked against: Debian's libraries, as shared
//! objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-setup")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library, OpenSSL -- whose generator the machine's ID is drawn
    // from (decision 0074), started with its TLS half -- and zlib, which
    // the image crate reads a disk written back with: what the `setup`
    // module installs into every image beside the program
    // (`atomos_modules::setup::LINKS`).
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3",
            "libz.so.1"
        ]
    );
}
