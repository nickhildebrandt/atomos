// SPDX-License-Identifier: Apache-2.0

//! What `atomos-unbound-reload` is linked against: Debian's C library, as
//! a shared object, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It speaks to Unbound over a local socket
//! by atomos's own client, and to the kernel by its system calls alone.

/// Verifies: decision 0039. Technique: partition. Oracle: observation.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-unbound-reload"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
