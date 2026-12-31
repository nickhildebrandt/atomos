// SPDX-License-Identifier: Apache-2.0

//! What `atomos-reflect` is linked against: Debian's C library, as a
//! shared object, by the names [decision
//! 0039](../../../docs/decisions/0039-linked-against-debian.md) gives them --
//! and nothing else. A process that parses multicast from every client
//! network carries no library it does not need (decision 0284).

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    // Oracle: decision 0039 and the reflector's least privilege -- no TLS,
    // no PAM in a process that reads what any client sends.
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-reflect"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
