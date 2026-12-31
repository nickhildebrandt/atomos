// SPDX-License-Identifier: Apache-2.0

//! What `atomos-keyring` is linked against: Debian's libraries, as shared objects, by
//! the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

/// Verifies: REQ-TPM-11. Technique: partition. Oracle: observation.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-keyring"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library and OpenSSL, the vault's: the packages the keyring
    // module installs (atomos_modules::keyring::LINKS). No libdbus:
    // NetworkManager is answered through atomos-dbus (decision 0150).
    assert_eq!(linked.libraries, atomos_keyring::LINKED);
}
