// SPDX-License-Identifier: Apache-2.0

//! A program that only digests, through the binding's digests fetched
//! once (`sha`, `md`) or its digest interface (`hash`), links libcrypto alone: no libssl among the
//! libraries it needs. This test program is such a program, and reads its
//! own `DT_NEEDED`. What keeps libssl out is that nothing a digest runs
//! calls `init`, whose `OPENSSL_init_ssl` is libssl's: a digest's fetch
//! initialises libcrypto alone (`init_crypto`, OS-2). A change that makes
//! a digest reach libssl -- a fetch that calls `init` -- makes this test
//! fail (seen 2026-12-28). Where the code of `init_crypto` lies does not
//! decide it: the linker rustc links with (LLD 23) takes in the object
//! that holds `init` all the same, and counts no library as needed for a
//! reference in code it drops as unused (`raw::libcrypto`'s comment).

use atomos_openssl::hash::{Hasher, MessageDigest};

/// Verifies: OS-2. Technique: partition. Oracle: observation.
///
/// SHA-256's digest is taken, and MD5's through the digest interface
/// piece by piece (CHAP's, RFC 1994), and the program needs libcrypto and
/// not libssl.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-openssl's own tests of the digests it binds, in the layer no crate but atomos-cryptography links (decision 0261, C-CRYPTO-1; CONTRIBUTING.md §13)"
)]
fn a_program_that_only_digests_needs_no_libssl() {
    assert_eq!(
        atomos_hexadecimal::encode(atomos_openssl::sha::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut pieces = Hasher::new(MessageDigest::md5()).expect("a hasher");
    pieces.update(b"a").expect("fed");
    pieces.update(b"bc").expect("fed");
    assert_eq!(
        atomos_hexadecimal::encode(&*pieces.finish().expect("MD5 by pieces")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    let image = std::fs::read("/proc/self/exe").expect("the test program's own image");
    let needed = atomos_elf::read(&image).expect("an ELF program").needed;
    assert!(
        needed.iter().any(|library| library == "libcrypto.so.3"),
        "{needed:?}"
    );
    assert!(
        !needed.iter().any(|library| library == "libssl.so.3"),
        "a program that only digests needs libssl: {needed:?}"
    );
}
