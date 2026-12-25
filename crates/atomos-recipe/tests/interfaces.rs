// SPDX-License-Identifier: Apache-2.0

//! The interface gate: a recipe that stands in for another project's C
//! library -- zlib-rs's `libz.so.1` for zlib's, libbz2-rs's
//! `libbz2.so.1.0` for bzip2's -- exports what the
//! library it replaces exports, each symbol at the version it binds to
//! there, so that a program linked against the one loads and runs against
//! the other (roadmap M24.18; the debianexit plan's part 4, step 3).
//!
//! Both sides are read as the loader reads them, by the one ELF reader
//! (`atomos_elf::symbols`, held to REQ-IMAGE-3 of
//! `docs/specification/image.md`): the replacing library as the recipe's
//! plan built it, and the replaced one built from its own release with the
//! profile's flags as far as its build takes them (bzip2's makefile takes
//! no link flags), each kept as a header skeleton -- every byte the loader
//! does not read for its symbols, versions and protections zeroed, the
//! section headers dropped (`tests/fixtures/interfaces/README.md` says how
//! each was made).

use std::collections::BTreeSet;

use atomos_elf::Symbols;
use atomos_recipe::line;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// A library a recipe builds in place of another project's, and the symbols
/// the replaced one exports that the replacement does not, each with where
/// the release says why.
struct Replacement {
    /// The recipe.
    recipe: &'static str,
    /// The recipe's version the fixture of what it builds was made from.
    version: &'static str,
    /// The file its plan builds, as `tests/fixtures/outputs/` keeps it.
    built: &'static str,
    /// The release it replaces, whose library `tests/fixtures/interfaces/`
    /// keeps under the release's name and the soname.
    release: &'static str,
    /// Its soname, the same for both.
    soname: &'static str,
    /// The symbols of the replaced library the replacement does not export.
    absent: &'static [(&'static str, &'static str)],
}

/// Why zlib-rs leaves `gzprintf` and `gzvprintf` unbuilt.
const NIGHTLY: &str =
    "libz-rs-sys/src/lib.rs:1@v0.6.10: the gzprintf feature needs a nightly compiler's c_variadic";

/// Why bzip2 1.0.8's library exports its internals.
const INTERNAL: &str = "bzlib_private.h:58,131,155,273-285,478-491@bzip2-1.0.8, not bzlib.h: an internal of bzip2, exported by \
                        Makefile-libbz2_so, which links without a version script";

/// zlib-rs 0.6.10's `libz.so.1` for zlib 1.4's.
const ZLIB: Replacement = Replacement {
    recipe: "zlib-rs",
    version: "0.6.10",
    built: "outputs/libz.so.1",
    release: "zlib-1.4",
    soname: "libz.so.1",
    absent: &[("gzprintf", NIGHTLY), ("gzvprintf", NIGHTLY)],
};

/// libbz2-rs 0.2.8's `libbz2.so.1.0` for bzip2 1.0.8's.
const BZIP2: Replacement = Replacement {
    recipe: "libbz2-rs",
    version: "0.2.8",
    built: "outputs/libbz2.so.1.0",
    release: "bzip2-1.0.8",
    soname: "libbz2.so.1.0",
    absent: &[
        ("BZ2_blockSort", INTERNAL),
        ("BZ2_bsInitWrite", INTERNAL),
        ("BZ2_bz__AssertH__fail", INTERNAL),
        ("BZ2_compressBlock", INTERNAL),
        ("BZ2_crc32Table", INTERNAL),
        ("BZ2_decompress", INTERNAL),
        ("BZ2_hbAssignCodes", INTERNAL),
        ("BZ2_hbCreateDecodeTables", INTERNAL),
        ("BZ2_hbMakeCodeLengths", INTERNAL),
        ("BZ2_indexIntoF", INTERNAL),
        ("BZ2_rNums", INTERNAL),
    ],
};

impl Replacement {
    /// The replaced library's fixture, under `tests/fixtures/`.
    fn replaced(&self) -> String {
        format!("interfaces/{}/{}", self.release, self.soname)
    }
}

/// The symbols `symbols` defines for others: each name, the version it
/// binds to by default (none for the base), and whether only a version
/// asked by name reaches it.
fn interface(symbols: &Symbols) -> BTreeSet<(String, Option<String>, bool)> {
    symbols
        .defined
        .iter()
        .filter(|symbol| symbol.binding != atomos_elf::Binding::Local)
        .filter(|symbol| {
            matches!(
                symbol.visibility,
                atomos_elf::Visibility::Default | atomos_elf::Visibility::Protected
            )
        })
        .map(|symbol| {
            (
                symbol.name.clone(),
                symbol.version.as_ref().map(|version| version.name.clone()),
                symbol
                    .version
                    .as_ref()
                    .is_some_and(|version| version.hidden),
            )
        })
        .collect()
}

/// The symbols of the fixture at `path`, under `tests/fixtures/`.
fn read(path: &str) -> Symbols {
    let bytes = std::fs::read(std::path::Path::new(HERE).join("tests/fixtures").join(path))
        .expect("the fixture");
    atomos_elf::symbols(&bytes).expect("an ELF file with its dynamic symbols")
}

/// Requirement: a replacement serves every program linked against the
/// library it replaces (M24.18: "the ABI gate against zlib 1.4 and bzip2
/// 1.0.8"). Technique: set comparison of the two interfaces, read as the
/// loader reads them. Oracle: the replaced library, built from its signed
/// release with the profile's flags as far as its build takes them (the
/// fixtures' README) -- every symbol it exports is exported by the
/// replacement at the same version, but those listed absent, each truly
/// absent, at no version (so that the list says no more than is so).
#[test]
fn each_replacement_exports_the_replaced_interface_at_its_versions() {
    for replacement in [ZLIB, BZIP2] {
        let built = interface(&read(replacement.built));
        let replaced = interface(&read(&replacement.replaced()));
        assert!(
            replaced.len() > 20,
            "{}: {}",
            replacement.release,
            replaced.len()
        );
        let absent: BTreeSet<&str> = replacement.absent.iter().map(|(name, _)| *name).collect();
        let missing: BTreeSet<&str> = replaced
            .difference(&built)
            .map(|(name, ..)| name.as_str())
            .collect();
        assert_eq!(missing, absent, "{}: what it lacks", replacement.recipe);
        // Absent means absent: not exported at another version either.
        for (name, ..) in &built {
            assert!(
                !absent.contains(name.as_str()),
                "{}: {name} is exported",
                replacement.recipe
            );
        }
    }
}

/// Requirement: a program linked against zlib asks for its symbols by
/// version, and every version zlib's library defines is one zlib-rs's
/// defines; bzip2 defines none, and libbz2-rs's none either (M24.18).
/// Technique: set comparison of the version definitions, and of the
/// sonames. Oracle: the replaced libraries.
#[test]
fn each_replacement_defines_the_replaced_versions_under_its_soname() {
    let names = |symbols: &Symbols| -> BTreeSet<String> {
        symbols
            .definitions
            .iter()
            .filter(|definition| !definition.base)
            .map(|definition| definition.name.clone())
            .collect()
    };
    for replacement in [ZLIB, BZIP2] {
        assert_eq!(
            names(&read(replacement.built)),
            names(&read(&replacement.replaced())),
            "{}",
            replacement.recipe
        );
        for path in [replacement.built.to_owned(), replacement.replaced()] {
            let bytes = std::fs::read(
                std::path::Path::new(HERE)
                    .join("tests/fixtures")
                    .join(&path),
            )
            .expect("the fixture");
            let object = atomos_elf::read(&bytes).expect("an ELF file");
            assert_eq!(object.soname.as_deref(), Some(replacement.soname), "{path}");
        }
    }
    assert!(names(&read(&ZLIB.replaced())).contains("ZLIB_1.3.2"));
    assert!(names(&read(&BZIP2.replaced())).is_empty());
}

/// Requirement: the gate is held to the recipe that builds the library, at
/// the version its fixture was made from, and an absence's reason to the
/// release it names (M24.18). Technique: the fixture is the recipe's
/// declared runtime output, of the recipe's version -- a bump fails here
/// until the fixtures are made again (`tests/fixtures/interfaces/README.md`)
/// -- and each reason is cited at the recipe's own tag or the replaced
/// release's. Oracle: the recipes.
#[test]
fn each_gated_library_is_its_recipe_s_own_output() {
    for replacement in [ZLIB, BZIP2] {
        let recipe = line::recipes()
            .expect("the line's recipes")
            .into_iter()
            .find(|recipe| recipe.name.as_str() == replacement.recipe)
            .expect("the recipe");
        let file = format!("/usr/lib/{}", replacement.soname);
        assert!(
            recipe
                .outputs
                .runtime
                .iter()
                .any(|output| output.path.to_string() == file),
            "{} ships {file}",
            replacement.recipe
        );
        assert_eq!(
            recipe.version.as_str(),
            replacement.version,
            "{}: make its fixtures again",
            replacement.recipe
        );
        for (_, why) in replacement.absent {
            assert!(
                why.contains(&format!("@{}", recipe.tag))
                    || why.contains(&format!("@{}", replacement.release)),
                "{why}"
            );
        }
    }
}
