// SPDX-License-Identifier: Apache-2.0

//! A program that inflates through the binding needs the shared
//! `libz.so.1`, the system's one zlib (decision 0300's plan of 2026-12-24,
//! form A), and no copy of zlib's built into it. This test program is such
//! a program, and reads its own `DT_NEEDED` and dynamic symbols: each
//! function of zlib's it calls is one it takes from another object, and
//! none is one it defines, as a copy built in would.

/// The functions of zlib's the test's streams call: the deflater's and the
/// inflater's, each begun, run and ended.
const CALLED: [&str; 6] = [
    "deflate",
    "deflateEnd",
    "deflateInit2_",
    "inflate",
    "inflateEnd",
    "inflateInit2_",
];

/// Verifies: ZL-1. Technique: partition. Oracle: observation.
///
/// A stream deflated and inflated through the binding, and the program
/// needs `libz.so.1` and takes each function it called from it, defining
/// none of them.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own test of the library it links: the owner table grants this file"
)]
fn a_program_that_inflates_needs_the_shared_libz() {
    let mut deflate = atomos_zlib::Deflate::new(atomos_zlib::Framing::Zlib, 6).expect("a deflater");
    let mut stream = [0_u8; 64];
    let step = deflate.deflate(b"linked", &mut stream, true);
    assert_eq!(step.ended, Ok(true));
    let mut inflate =
        atomos_zlib::Inflate::new(atomos_zlib::Framing::Zlib, u64::MAX).expect("an inflater");
    let mut out = [0_u8; 64];
    let inflated = inflate.inflate(&stream[..step.written], &mut out);
    assert_eq!(&out[..inflated.written], b"linked");
    let image = std::fs::read("/proc/self/exe").expect("the test program's own image");
    let needed = atomos_elf::read(&image).expect("an ELF program").needed;
    assert!(
        needed.iter().any(|library| library == "libz.so.1"),
        "a program that inflates needs no shared libz: {needed:?}"
    );
    let symbols = atomos_elf::symbols(&image).expect("the program's dynamic symbols");
    let named =
        |list: &[atomos_elf::Symbol], name: &str| list.iter().any(|symbol| symbol.name == name);
    for function in CALLED {
        assert!(
            named(&symbols.undefined, function) && !named(&symbols.defined, function),
            "the program does not take {function} from the shared libz"
        );
    }
}
