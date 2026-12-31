// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node-health` is linked against: Debian's C library, as a
//! shared object, by the names [decision
//! 0039](../../../docs/decisions/0039-linked-against-debian.md) gives them
//! -- and nothing else. It speaks to the kernel by its system calls alone
//! (`atomos-syscall`); unlike the agent's shipper, `atomos-node`, it links
//! no TLS, so that an image without telemetry carries none for it.

/// Verifies: REQ-OBSERVE-6. Technique: partition. Oracle: specification.
/// Inspection of the program's dynamic section; decision 0039's names: a
/// library added is one more that can keep the watch from starting.
#[test]
fn it_links_debian_s_c_library_and_no_other() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-node-health"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, ["libc.so.6", "libgcc_s.so.1"]);
}
