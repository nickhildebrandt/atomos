// SPDX-License-Identifier: Apache-2.0

//! What `atomos` is linked against: Debian's libraries, as shared objects, by
//! the names [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. A `-sys` crate that found no library
//! falls back to compiling its own copy, which would leave its name out of
//! this list; a library added is one more package the image needs.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_atomos")).expect("the program");
    let program = atomos_image::elf::read(&binary).expect("a program for this machine");
    // A debug build names the loader among its libraries as well; it is the
    // interpreter either way.
    let loader = program
        .interpreter
        .as_deref()
        .and_then(|path| path.rsplit('/').next());
    let mut needed: Vec<&str> = program
        .needed
        .iter()
        .map(String::as_str)
        .filter(|name| Some(*name) != loader)
        .collect();
    needed.sort_unstable();
    assert_eq!(loader, Some("ld-linux-x86-64.so.2"));
    // The C library, compression three ways, the allocator, OpenSSL -- and
    // libseccomp, through which the build sandbox answers for the kernel
    // (decision 0045, proposed).
    assert_eq!(
        needed,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libjemalloc.so.2",
            "liblzma.so.5",
            "libm.so.6",
            "libseccomp.so.2",
            "libssl.so.3",
            "libz.so.1",
            "libzstd.so.1"
        ]
    );
}
