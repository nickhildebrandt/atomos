// SPDX-License-Identifier: Apache-2.0

//! What `atomos-resident` is linked against: Debian's C library, as a
//! shared object, by the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. It speaks to the kernel by its system
//! calls alone (`atomos-syscall`); and the libraries it loads are its own
//! share of what an image's way to sleep holds.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-resident")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
