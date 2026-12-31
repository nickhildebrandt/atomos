// SPDX-License-Identifier: Apache-2.0

//! A program that decompresses through the binding needs the shared
//! `libbz2.so.1.0`, the system's one libbzip2 (decision 0300's plan of
//! 2026-12-24, form A), and no copy of libbzip2's built into it. This test
//! program is such a program, and reads its own `DT_NEEDED` and dynamic
//! symbols: each function of libbzip2's it calls is one it takes from
//! another object, and none is one it defines, as a copy built in would.

/// The functions of libbzip2's the test's streams call: the compressor's
/// and the decompressor's, each begun, run and ended.
const CALLED: [&str; 6] = [
    "BZ2_bzCompress",
    "BZ2_bzCompressEnd",
    "BZ2_bzCompressInit",
    "BZ2_bzDecompress",
    "BZ2_bzDecompressEnd",
    "BZ2_bzDecompressInit",
];

/// Verifies: BZ-1. Technique: partition. Oracle: observation.
///
/// A stream compressed and decompressed through the binding, and the
/// program needs `libbz2.so.1.0` and takes each function it called from
/// it, defining none of them.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own test of the library it links: the owner table grants this file"
)]
fn a_program_that_decompresses_needs_the_shared_libbz2() {
    let mut compress = atomos_bzip2::Compress::new(9).expect("a compressor");
    let mut stream = [0_u8; 128];
    let step = compress.compress(b"linked", &mut stream, true);
    assert_eq!(step.ended, Ok(true));
    let mut decompress = atomos_bzip2::Decompress::new(u64::MAX).expect("a decompressor");
    let mut out = [0_u8; 64];
    let decompressed = decompress.decompress(&stream[..step.written], &mut out);
    assert_eq!(&out[..decompressed.written], b"linked");
    let image = std::fs::read("/proc/self/exe").expect("the test program's own image");
    let needed = atomos_elf::read(&image).expect("an ELF program").needed;
    assert!(
        needed.iter().any(|library| library == "libbz2.so.1.0"),
        "a program that decompresses needs no shared libbz2: {needed:?}"
    );
    let symbols = atomos_elf::symbols(&image).expect("the program's dynamic symbols");
    let named =
        |list: &[atomos_elf::Symbol], name: &str| list.iter().any(|symbol| symbol.name == name);
    for function in CALLED {
        assert!(
            named(&symbols.undefined, function) && !named(&symbols.defined, function),
            "the program does not take {function} from the shared libbz2"
        );
    }
}
