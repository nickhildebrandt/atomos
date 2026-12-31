// SPDX-License-Identifier: Apache-2.0

//! What `atomos-session-manager` is linked against: Debian's C library, as
//! a shared object, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It speaks D-Bus by atomos-dbus, never by
//! libdbus, libsystemd or GLib.

/// Verifies: R23.15. Technique: partition. Oracle: observation.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-session-manager"))
            .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
