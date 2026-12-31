// SPDX-License-Identifier: Apache-2.0

//! What `atomos-search` is linked against: Debian's libraries, as shared
//! objects, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A library added is one more package
//! the image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-search"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library alone: the person's search service speaks D-Bus by
    // atomos-dbus and links no GLib.
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
