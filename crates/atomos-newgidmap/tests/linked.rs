// SPDX-License-Identifier: Apache-2.0

//! What `atomos-newgidmap` is linked against: Debian's libraries, as shared
//! objects, by the names [decision
//! 0039](../../../docs/decisions/0039-linked-against-debian.md) gives them
//! -- and nothing else.

/// Verifies: REQ-DEP-6. Technique: scenario, the program's dynamic
/// section. Oracle: specification, decision 0039's names.
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-newgidmap")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The C library alone, and its unwinder.
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
