// SPDX-License-Identifier: Apache-2.0

//! What `atomos-login` is linked against: Debian's libraries, as shared
//! objects, by the names decision 0039 gives them -- PAM's among them
//! (DQ-12) -- and nothing else.

/// Verifies: REQ-DEP-6. Technique: scenario. Oracle: observation (the program's dynamic section).
#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit::linked::read(env!("CARGO_BIN_EXE_atomos-login")).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(linked.libraries, atomos_login::LINKED);
}
