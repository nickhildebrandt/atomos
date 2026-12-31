// SPDX-License-Identifier: Apache-2.0

//! What `atomos-testd` is linked against: Debian's libraries, as shared objects, by
//! the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked = atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-testd"))
        .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    // The libraries every image keeps, each with Debian's package of it
    // (atomos_test_image::LINKS): a test image is not made of one whose
    // build's record does not keep them (REQ-TESTIMAGE-11).
    assert_eq!(
        linked.libraries,
        atomos_test_image::LINKS.map(|(library, _)| library)
    );
}
