// SPDX-License-Identifier: GPL-3.0-or-later

//! What `atomos-settingsd` is linked against: Debian's C library, as a
//! shared object, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It speaks D-Bus by atomos-dbus, Varlink
//! by atomos-varlink and Wayland by wayland-client's own Rust backend, never
//! by libdbus, libsystemd or libwayland-client.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-settingsd"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
