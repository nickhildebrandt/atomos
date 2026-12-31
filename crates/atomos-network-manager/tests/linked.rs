// SPDX-License-Identifier: Apache-2.0

//! What `atomos-network-manager` is linked against: Debian's libraries, as
//! shared objects, by the names
//! [decision 0039](../../../docs/decisions/0039-linked-against-debian.md)
//! gives them -- and nothing else. Route netlink is spoken in Rust, over
//! atomos-syscall: no C library of netlink's (libnl, libmnl) is linked.
//! OpenSSL's libcrypto is ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)):
//! the program holds persons' profiles, and a profile's secret is compared
//! in constant time by atomos-cryptography (decision 0245 point 2), and
//! the support snapshot's pseudonyms are its MACs and the plan's name its
//! digest. OpenSSL's libssl is too: the binding initialises OpenSSL
//! through `OPENSSL_init_ssl` before a MAC or a digest is made.

#[test]
fn it_links_debian_s_libraries_and_no_others() {
    let linked =
        atomos_testkit_programs::linked::read(env!("CARGO_BIN_EXE_atomos-network-manager"))
            .expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3"
        ]
    );
}
