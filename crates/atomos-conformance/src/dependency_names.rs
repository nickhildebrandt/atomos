// SPDX-License-Identifier: Apache-2.0

//! Section 4 of CONTRIBUTING.md, a crate's dependencies (C-DEPS-4): every
//! key of a manifest's tables of dependencies is named by the code it is
//! for. A dependency nothing names goes; one only the tests name is a
//! development dependency, one only the build script names a build
//! dependency; a development dependency no test names and a build
//! dependency the build script does not name go.
//!
//! cargo-machete, which the `deps` stage runs beside it, holds less than
//! that: it reads every file of a crate alike, so a
//! dependency of the program that only a test names passes it, and it
//! reads no build script, so a build dependency it names is listed in its
//! ignore list. Measured on 2026-12-29 on atomos-build18 at develop
//! 921fb0daf4: atomos-cli's and atomos-modules' `atomos-text-location`,
//! named by their test modules alone, stood in their `[dependencies]`.
//!
//! A crate's code is every Rust file under its directory, read by the
//! lexer, its comments, its documentation and its strings left out, so
//! that a name in a comment or a string names nothing. Its build script is
//! the file its manifest's `package.build` names, or its `build.rs` where
//! it names none; its tests are the files under its `tests/`, `benches/`
//! and `examples/`, and the files only test code declares -- the
//! `tests.rs` of a `#[cfg(test)] mod tests;` ([`TestCode`]); its product is
//! every other file, outside the items and modules `#[test]` and
//! `#[cfg(test)]` make the tests' (the helpers' `production_lexemes`). The product's files read whole, their tests
//! among them, count as the tests' too, so a development dependency may be
//! named by either. A key is named where an
//! identifier is the key with each `-` made `_`: what the code calls the
//! dependency, which is the key even where `package` renames the package.
//! The fuzz targets' manifest is read the same way: each key of its
//! `[dependencies]` is named by a file under `fuzz/src/` or
//! `fuzz/targets/`, but its link to `atomos-hardware`, which C-PROCESSOR-2
//! asks of it for the processor level's guards whether a target names the
//! crate or not: the guards hold where cargo builds the crate. The tables are `[dependencies]`, `[dev-dependencies]`
//! and `[build-dependencies]`, and each of the three under every
//! `[target.<cfg>]`.
//!
//! The rule judges by the code alone: a crate's
//! `[package.metadata.cargo-machete] ignored` list excuses nothing here.
//! It reads names, not paths: a dependency named only through another
//! crate's macro, which writes its path where the code does not, it cannot
//! see, and a word the code uses for something else counts as the
//! dependency named; review holds both.
//!
//! The rule is positive (decision 0279, class P): it states what each key
//! of a table of dependencies is for, against the code that names it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::domains::in_crate;
use crate::helpers::{Kind, Lexeme, every_lexeme, production_lexemes};
use crate::manifests::{crate_directories, entries, finding, headers, toml_of};
use crate::syntax::is_rust;
use crate::test_code::TestCode;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-DEPS-4";

/// The fuzz targets' manifest.
const FUZZ: &str = "fuzz/Cargo.toml";

/// Where the fuzz targets' code is: their library and the targets.
const FUZZ_CODE: [&str; 2] = ["fuzz/src/", "fuzz/targets/"];

/// The directories of a crate whose files are its tests'.
const TEST_DIRECTORIES: [&str; 3] = ["tests/", "benches/", "examples/"];

/// The crate the fuzz targets link for the processor level's guards
/// (C-PROCESSOR-2), named by a target or not.
const GUARDS: &str = "atomos-hardware";

/// The build script a crate has where its manifest names none.
const BUILD_SCRIPT: &str = "build.rs";

/// The part of a crate a table of dependencies is for, and a Rust file of
/// it is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The crate's product: its library and its programs.
    Product,
    /// Its tests, benchmarks and examples.
    Tests,
    /// Its build script.
    Build,
}

/// Every part, in the order a manifest's tables of dependencies stand in.
const PARTS: [Part; 3] = [Part::Product, Part::Tests, Part::Build];

impl Part {
    /// The table of dependencies the part is built with, as a manifest
    /// writes it.
    fn word(self) -> &'static str {
        match self {
            Self::Product => "dependencies",
            Self::Tests => "dev-dependencies",
            Self::Build => "build-dependencies",
        }
    }
}

/// A Rust file of a crate.
#[derive(Debug, Clone, Copy)]
struct Source<'t> {
    /// Its path, from the repository's root.
    path: &'t str,
    /// Its path within the crate's directory.
    within: &'t str,
    /// Its bytes.
    bytes: &'t [u8],
}

/// The names a crate's code says, of those its manifest declares, by the
/// code that says them.
#[derive(Debug, Clone, Default)]
struct Named {
    /// Said by the product's code, outside its tests.
    product: BTreeSet<String>,
    /// Said by the tests' files, and by the product's files read whole.
    tests: BTreeSet<String>,
    /// Said by the build script.
    build: BTreeSet<String>,
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every key of a manifest's tables of dependencies is named by the code it is for",
    verifies: &[],
    // Positive (decision 0279): what each key is for, against the code that
    // names it.
    class: Class::Positive,
    set: Set::Deps,
    // A finding in a manifest rests on the crate's Rust files.
    reach: Reach::Tree,
    places: &["crates/", FUZZ, FUZZ_CODE[0], FUZZ_CODE[1]],
    // Its files' tokens, lexed once a run (the helpers' lexemes).
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a test file alone",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\ntempfile = \"3\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-a/tests/files.rs",
                    "//! Files.\n\n#[test]\nfn a_directory_is_made() {\n    \
                     let _ = tempfile::tempdir();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] tempfile is named by the tests alone: move it to [dev-dependencies]",
            }]),
        },
        Breaker {
            name: "a test module alone",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nproptest = \"1\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n\n/// One.\npub fn one() -> u8 { 1 }\n\n\
                     #[cfg(test)]\nmod tests {\n    use proptest::prelude::*;\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] proptest is named by the tests alone: move it to [dev-dependencies]",
            }]),
        },
        Breaker {
            name: "a build script alone",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-epoch = \"0\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-a/build.rs",
                    "//! The build.\n\nfn main() {\n    atomos_epoch::Epochs::new();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] atomos-epoch is named by the build script alone: move it to [build-dependencies]",
            }]),
        },
        Breaker {
            name: "comments and strings",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nitoa = \"1\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library, unlike itoa.\n\n// itoa::Buffer was here.\n\
                     /// The crate.\npub const NAME: &str = \"itoa\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] itoa is named by no code of atomos-a: take it out",
            }]),
        },
        Breaker {
            name: "nothing names it",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nlibc = \"0.2\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] libc is named by no code of atomos-a: take it out",
            }]),
        },
        Breaker {
            name: "no test names it",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\ntempfile = \"3\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-a/tests/files.rs",
                    "//! Files.\n\n#[test]\nfn nothing_is_made() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dev-dependencies] tempfile is named by none of atomos-a's tests: take it out",
            }]),
        },
        Breaker {
            name: "no build script names it",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                     [build-dependencies]\natomos-epoch = \"0\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-a/build.rs",
                    "//! The build.\n\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[build-dependencies] atomos-epoch is named by no build script of atomos-a: take it out",
            }]),
        },
        Breaker {
            name: "a target table's key",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                     [target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] libc is named by no code of atomos-a: take it out",
            }]),
        },
        Breaker {
            name: "no fuzz target names it",
            files: &[
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\nafl = \"0.18\"\n\
                     atomos-json = { path = \"../crates/atomos-json\" }\n",
                ),
                (
                    "fuzz/targets/read_json.rs",
                    "#![no_main]\n\nfn main() {\n    \
                     afl::fuzz!(|input: &[u8]| { let _ = input; });\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 6,
                says: "[dependencies] atomos-json is named by no fuzz target: take it out",
            }]),
        },
        Breaker {
            name: "a test module's file",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\ntempfile = \"3\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n\n#[cfg(test)]\nmod tests;\n",
                ),
                (
                    "crates/atomos-a/src/tests.rs",
                    "#[test]\nfn a_directory_is_made() {\n    let _ = tempfile::tempdir();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[dependencies] tempfile is named by the tests alone: move it to [dev-dependencies]",
            }]),
        },
        Breaker {
            name: "a manifest that is no TOML",
            files: &[
                ("crates/atomos-a/Cargo.toml", "[package\n"),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 1,
                says: "crates/atomos-a/Cargo.toml is no TOML: unclosed table, expected `]`",
            }]),
        },
        Breaker {
            name: "a Rust file the lexer refuses",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\nfn open( {\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 2, column 10: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "no manifest to read",
            files: &[("crates/atomos-a/src/lib.rs", "//! A library.\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no crate's manifest, and fuzz/Cargo.toml is not there: the rule reads every one, and has none to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the fuzz targets' link to the level's guards, named by none",
            files: &[(
                FUZZ,
                "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\n\
                 atomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
            )],
            links: &[],
        },
        Case {
            name: "a dependency its product names, its key with a dash",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\n\
                     atomos-alpha = { workspace = true }\nitoa = \"1\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n\nmod encode;\n\n/// The first.\n\
                     pub fn first() -> u8 { atomos_alpha::FIRST }\n",
                ),
                (
                    "crates/atomos-a/src/encode.rs",
                    "//! Encoding.\n\nuse itoa::Buffer;\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "development dependencies its tests' files and its test module name",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\n\
                     criterion = \"0.5\"\nproptest = \"1\"\ntempfile = \"3\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n\n#[cfg(test)]\nmod tests {\n    \
                     use proptest::prelude::*;\n}\n",
                ),
                (
                    "crates/atomos-a/tests/files.rs",
                    "//! Files.\n\n#[test]\nfn a_directory_is_made() {\n    \
                     let _ = tempfile::tempdir();\n}\n",
                ),
                (
                    "crates/atomos-a/benches/reading.rs",
                    "//! Reading.\n\nfn main() {\n    criterion::black_box(1);\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "build dependencies the build script names, by default and by name",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                     [build-dependencies]\natomos-epoch = \"0\"\n",
                ),
                ("crates/atomos-a/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-a/build.rs",
                    "//! The build.\n\nfn main() {\n    atomos_epoch::Epochs::new();\n}\n",
                ),
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package]\nname = \"atomos-b\"\nbuild = \"generate.rs\"\n\n\
                     [build-dependencies]\natomos-epoch = \"0\"\n",
                ),
                ("crates/atomos-b/src/lib.rs", "//! A library.\n"),
                (
                    "crates/atomos-b/generate.rs",
                    "//! The build.\n\nfn main() {\n    atomos_epoch::Epochs::new();\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a dependency renamed, named by its key",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\n\
                     feed = { package = \"atomos-b\", path = \"../atomos-b\" }\n\n\
                     [target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "//! A library.\n\n/// The page size.\npub fn page() -> u8 { \
                     feed::read(); libc::PAGE }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "fuzz dependencies a target and the fuzz library name",
            files: &[
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\nafl = \"0.18\"\n\
                     atomos-json = { path = \"../crates/atomos-json\" }\n\
                     atomos-syscall-process = { path = \"../crates/atomos-syscall-process\" }\n",
                ),
                (
                    "fuzz/src/lib.rs",
                    "//! The entry.\n\nuse atomos_syscall_process::limit;\n",
                ),
                (
                    "fuzz/targets/read_json.rs",
                    "#![no_main]\n\nfn main() {\n    afl::fuzz!(|input: &[u8]| {\n        \
                     let _ = atomos_json::read(input);\n    });\n}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// The name code calls the dependency of `key` by: the key, each `-` made
/// `_`.
fn in_code(key: &str) -> String {
    key.replace('-', "_")
}

/// The keys of `manifest`'s tables of dependencies for `part` -- the
/// crate's own and each target's -- each once, in order.
fn keys(manifest: &toml::Table, part: Part) -> BTreeSet<&str> {
    entries(manifest, &[part.word()])
        .into_iter()
        .map(|(key, _)| key)
        .collect()
}

/// The path, within its crate, of the build script `manifest` builds: its
/// `package.build`, `build.rs` where it names none, and none where it is
/// `false`.
fn build_script(manifest: &toml::Table) -> Option<String> {
    match manifest
        .get("package")
        .and_then(|package| package.get("build"))
    {
        Some(toml::Value::String(path)) => Some(path.strip_prefix("./").unwrap_or(path).to_owned()),
        Some(toml::Value::Boolean(false)) => None,
        _ => Some(BUILD_SCRIPT.to_owned()),
    }
}

/// The part of its crate the file `within` it is of, where `build` is the
/// crate's build script and `test_code` says whether only test code
/// declares the file.
fn part(within: &str, build: Option<&str>, test_code: bool) -> Part {
    if build == Some(within) {
        Part::Build
    } else if test_code
        || TEST_DIRECTORIES
            .iter()
            .any(|directory| within.starts_with(directory))
    {
        Part::Tests
    } else {
        Part::Product
    }
}

/// The names of `lexemes` that are among `wanted`, put in `into`.
fn gather(lexemes: &[Lexeme], wanted: &BTreeSet<String>, into: &mut BTreeSet<String>) {
    for lexeme in lexemes {
        if let Kind::Name(name) = &lexeme.kind {
            let name = name.strip_prefix("r#").unwrap_or(name);
            if wanted.contains(name) && !into.contains(name) {
                into.insert(name.to_owned());
            }
        }
    }
}

/// The names of `wanted` the crate's `sources` say, by the part that says
/// them, `build` its build script and `code` the tree's test code; each
/// file the lexer refuses pushed to `findings`.
fn named(
    code: &TestCode,
    sources: &[Source<'_>],
    build: Option<&str>,
    wanted: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> Named {
    let mut named = Named::default();
    for source in sources {
        let part = part(source.within, build, code.is_test_code(source.path));
        // Every file read whole; the product's outside its tests too, each
        // reading a finding where the lexer refuses the file.
        let lexed = every_lexeme(source.path, source.bytes, ID).and_then(|every| match part {
            Part::Product => production_lexemes(source.path, source.bytes, ID)
                .map(|production| (every, Some(production))),
            Part::Build | Part::Tests => Ok((every, None)),
        });
        let (every, production) = match lexed {
            Ok(both) => both,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        match part {
            Part::Build => gather(&every, wanted, &mut named.build),
            Part::Tests | Part::Product => gather(&every, wanted, &mut named.tests),
        }
        if let Some(production) = production {
            gather(&production, wanted, &mut named.product);
        }
    }
    named
}

/// What is wrong with the key of `part`'s table whose name in code is
/// `name`, where the crate `krate`'s code says `named`, and what to do; none
/// where the code it is for names it.
fn judged(part: Part, named: &Named, name: &str, krate: &str) -> Option<String> {
    let said = |names: &BTreeSet<String>| names.contains(name);
    match part {
        Part::Product if said(&named.product) => None,
        Part::Product if said(&named.tests) => {
            Some("is named by the tests alone: move it to [dev-dependencies]".to_owned())
        }
        Part::Product if said(&named.build) => {
            Some("is named by the build script alone: move it to [build-dependencies]".to_owned())
        }
        Part::Product => Some(format!("is named by no code of {krate}: take it out")),
        Part::Tests if said(&named.tests) || said(&named.product) => None,
        Part::Tests => Some(format!("is named by none of {krate}'s tests: take it out")),
        Part::Build if said(&named.build) => None,
        Part::Build => Some(format!(
            "is named by no build script of {krate}: take it out"
        )),
    }
}

/// The line of the manifest `text` where `key` of the table `table` -- the
/// crate's own or a target's -- is written: a line that begins with the
/// key inside the table, or the header of the key's own table,
/// `[dependencies.<key>]`; nought where it is written otherwise.
fn line_of(text: &str, table: &str, key: &str) -> usize {
    let lines: Vec<&str> = text.lines().collect();
    let headers = headers(text);
    let target_table = format!(".{table}");
    let within = |header: &str| {
        header == table || (header.starts_with("target.") && header.ends_with(&target_table))
    };
    let of_the_key = |header: &str| {
        header
            .strip_suffix(key)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(within)
    };
    for (at, (header, line)) in headers.iter().enumerate() {
        if of_the_key(header.as_str()) {
            return *line;
        }
        if !within(header.as_str()) {
            continue;
        }
        // The table's lines: those after its header, up to the next one.
        let end = headers
            .get(at + 1)
            .map_or(lines.len(), |(_, next)| next - 1);
        for (index, written) in lines.iter().enumerate().take(end).skip(*line) {
            if written
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with([' ', '\t', '=', '.']))
            {
                return index + 1;
            }
        }
    }
    0
}

/// The text of the manifest at `path`, as `toml_of` has read it.
fn text_of<'t>(tree: &'t Tree, path: &str) -> Cow<'t, str> {
    tree.file(path).map_or_default(String::from_utf8_lossy)
}

/// Every key of the crate `krate`'s tables of dependencies, the crate in
/// `directory`, that the code it is for does not name, by its `sources`;
/// its manifest where it cannot be read, and each of its files the lexer
/// refuses.
fn of_crate(tree: &Tree, krate: &str, directory: &str, sources: &[Source<'_>]) -> Vec<Finding> {
    let code = TestCode::of(tree);
    let manifest = format!("{directory}/Cargo.toml");
    let read = match toml_of(tree, &manifest, ID) {
        Ok(read) => read,
        Err(unread) => return vec![unread],
    };
    let text = text_of(tree, &manifest);
    let wanted: BTreeSet<String> = PARTS
        .iter()
        .flat_map(|part| keys(&read, *part))
        .map(in_code)
        .collect();
    let mut findings = Vec::new();
    let named = named(
        &code,
        sources,
        build_script(&read).as_deref(),
        &wanted,
        &mut findings,
    );
    for part in PARTS {
        for key in keys(&read, part) {
            if let Some(why) = judged(part, &named, &in_code(key), krate) {
                findings.push(finding(
                    &manifest,
                    line_of(&text, part.word(), key),
                    ID,
                    format!("[{}] {key} {why}", part.word()),
                ));
            }
        }
    }
    findings
}

/// Every key of the fuzz targets' `[dependencies]`, a target's among them,
/// that no file of their code names; the manifest where it cannot be read,
/// and each file the lexer refuses.
fn of_fuzz(tree: &Tree) -> Vec<Finding> {
    let read = match toml_of(tree, FUZZ, ID) {
        Ok(read) => read,
        Err(unread) => return vec![unread],
    };
    let text = text_of(tree, FUZZ);
    let declared = keys(&read, Part::Product);
    let wanted: BTreeSet<String> = declared.iter().copied().map(in_code).collect();
    let mut findings = Vec::new();
    let mut named = BTreeSet::new();
    for (path, bytes) in tree.under(&FUZZ_CODE).filter(|(path, _)| is_rust(path)) {
        match every_lexeme(path, bytes, ID) {
            Ok(every) => gather(&every, &wanted, &mut named),
            Err(unread) => findings.push(unread),
        }
    }
    let table = Part::Product.word();
    for key in declared {
        if key != GUARDS && !named.contains(&in_code(key)) {
            findings.push(finding(
                FUZZ,
                line_of(&text, table, key),
                ID,
                format!("[{table}] {key} is named by no fuzz target: take it out"),
            ));
        }
    }
    findings
}

/// Every key of a table of dependencies of the crates' manifests and the
/// fuzz targets' that the code it is for does not name; every manifest
/// that cannot be read and every Rust file the lexer refuses; and a tree
/// that holds no manifest to read.
fn check(tree: &Tree) -> Vec<Finding> {
    // Each crate's Rust files, by its directory.
    let mut sources: BTreeMap<&str, Vec<Source<'_>>> = BTreeMap::new();
    for (path, bytes, krate) in tree
        .under(&["crates/"])
        .filter(|(path, _)| is_rust(path))
        .filter_map(|(path, bytes)| in_crate(path).map(|krate| (path, bytes, krate)))
    {
        sources.entry(krate.directory).or_default().push(Source {
            path,
            within: krate.within,
            bytes,
        });
    }
    let directories = crate_directories(tree);
    let mut findings = Vec::new();
    for (krate, directory) in &directories {
        let of_it = sources.get(directory).map_or(&[][..], Vec::as_slice);
        findings.extend(of_crate(tree, krate, directory, of_it));
    }
    let fuzz = tree.file(FUZZ).is_some();
    if fuzz {
        findings.extend(of_fuzz(tree));
    }
    if directories.is_empty() && !fuzz {
        findings.push(finding(
            "crates/",
            0,
            ID,
            "holds no crate's manifest, and fuzz/Cargo.toml is not there: the rule reads every \
             one, and has none to read"
                .to_owned(),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, line_of};
    use crate::Tree;

    /// What the rule finds in a crate of `manifest`'s tables of
    /// dependencies beside `[package]`, with the files `code`, each by its
    /// path within the crate: each finding's line and message.
    fn found(manifest: &str, code: &[(&str, &str)]) -> Vec<(usize, String)> {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-a/Cargo.toml",
            format!("[package]\nname = \"atomos-a\"\n\n{manifest}"),
        );
        for (within, text) in code {
            tree.insert(format!("crates/atomos-a/{within}"), *text);
        }
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
    }

    /// Verifies: REQ-CI-6188. Technique: decision table, over the table a key
    /// stands in and the parts of the crate that name it -- the product,
    /// the tests alone, the build script alone, none. Oracle: the table:
    /// a key the code it is for names passes, and each other is found at
    /// its line, with what to do.
    #[test]
    fn each_key_is_judged_by_the_code_that_names_it() {
        let library = (
            "src/lib.rs",
            "//! A library.\n\n/// One.\npub fn one() -> u8 { used::ONE }\n",
        );
        let test = (
            "tests/one.rs",
            "//! One.\n\n#[test]\nfn one_is_one() { let _ = tested::ONE; }\n",
        );
        let build = (
            "build.rs",
            "//! The build.\n\nfn main() { built::run(); }\n",
        );
        let code = [library, test, build];
        for (manifest, expected) in [
            // Named by the product.
            ("[dependencies]\nused = \"1\"\n", None),
            // Named by the tests alone.
            (
                "[dependencies]\ntested = \"1\"\n",
                Some(
                    "[dependencies] tested is named by the tests alone: move it to \
                      [dev-dependencies]",
                ),
            ),
            // Named by the build script alone.
            (
                "[dependencies]\nbuilt = \"1\"\n",
                Some(
                    "[dependencies] built is named by the build script alone: move it to \
                      [build-dependencies]",
                ),
            ),
            // Named by nothing.
            (
                "[dependencies]\nunused = \"1\"\n",
                Some("[dependencies] unused is named by no code of atomos-a: take it out"),
            ),
            // A development dependency named by nothing.
            (
                "[dev-dependencies]\nunused = \"1\"\n",
                Some("[dev-dependencies] unused is named by none of atomos-a's tests: take it out"),
            ),
        ] {
            let expected: Vec<(usize, String)> = expected
                .map(|message| (5, message.to_owned()))
                .into_iter()
                .collect();
            assert_eq!(found(manifest, &code), expected, "{manifest}");
        }
        // A manifest that says it has no build script: build.rs is no
        // build script, and names none of its build dependencies.
        assert_eq!(
            found(
                "build = false\n\n[build-dependencies]\nbuilt = \"1\"\n",
                &code
            ),
            [(
                7,
                "[build-dependencies] built is named by no build script of atomos-a: take it \
                 out"
                .to_owned()
            )]
        );
    }

    /// Verifies: REQ-CI-6188. Technique: fault injection, the fuzz
    /// targets' manifest that is no TOML and a target the lexer refuses.
    /// Oracle: specification (the rule fails closed): each is found in its
    /// own file.
    #[test]
    fn a_fuzz_manifest_or_target_the_rule_cannot_read_is_found_in_its_file() {
        let paths = |files: &[(&str, &str)]| {
            let mut tree = Tree::new();
            for (path, text) in files {
                tree.insert(*path, *text);
            }
            (RULE.check)(&tree)
                .into_iter()
                .map(|finding| finding.path)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paths(&[("fuzz/Cargo.toml", "[package\n")]),
            ["fuzz/Cargo.toml"]
        );
        assert_eq!(
            paths(&[
                ("fuzz/Cargo.toml", "[package]\nname = \"atomos-fuzz\"\n"),
                ("fuzz/targets/read_a.rs", "fn open( {\n"),
            ]),
            ["fuzz/targets/read_a.rs"]
        );
    }

    /// Verifies: REQ-CI-6188. Technique: equivalence partitioning over how a
    /// manifest writes a key -- in its table, by dotted keys, in a
    /// target's table, as a table of its own, and not at a line's start.
    /// Oracle: the manifest's text, counted by hand.
    #[test]
    fn a_key_is_found_at_the_line_it_is_written_on() {
        let text = "[package]\nname = \"a\"\n\n[dependencies]\nalpha = \"1\"\n\
                    beta.workspace = true\n\n[target.'cfg(unix)'.dependencies]\ngamma = \"1\"\n\n\
                    [dependencies.delta]\nversion = \"1\"\n\n\
                    [dev-dependencies]\n  epsilon = \"1\"\n";
        assert_eq!(line_of(text, "dependencies", "alpha"), 5);
        assert_eq!(line_of(text, "dependencies", "beta"), 6);
        assert_eq!(line_of(text, "dependencies", "gamma"), 9);
        assert_eq!(line_of(text, "dependencies", "delta"), 11);
        assert_eq!(line_of(text, "dev-dependencies", "epsilon"), 0);
        // A key of another table is not this table's.
        assert_eq!(line_of(text, "dev-dependencies", "alpha"), 0);
    }

    /// Verifies: REQ-CI-6188. Technique: one breaker per kind of finding.
    /// Oracle: the module's documentation: each breaker is found for what
    /// it breaks, at its line.
    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| {
                (RULE.check)(&case.tree())
                    .iter()
                    .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
                    .collect()
            })
            .collect();
        let manifest = "crates/atomos-a/Cargo.toml";
        assert_eq!(
            said[..10],
            [
                vec![format!(
                    "{manifest}:5 [dependencies] tempfile is named by the tests alone: move it \
                     to [dev-dependencies]"
                )],
                vec![format!(
                    "{manifest}:5 [dependencies] proptest is named by the tests alone: move it \
                     to [dev-dependencies]"
                )],
                vec![format!(
                    "{manifest}:5 [dependencies] atomos-epoch is named by the build script \
                     alone: move it to [build-dependencies]"
                )],
                vec![format!(
                    "{manifest}:5 [dependencies] itoa is named by no code of atomos-a: take it out"
                )],
                vec![format!(
                    "{manifest}:5 [dependencies] libc is named by no code of atomos-a: take it out"
                )],
                vec![format!(
                    "{manifest}:5 [dev-dependencies] tempfile is named by none of atomos-a's \
                     tests: take it out"
                )],
                vec![format!(
                    "{manifest}:5 [build-dependencies] atomos-epoch is named by no build script \
                     of atomos-a: take it out"
                )],
                vec![format!(
                    "{manifest}:5 [dependencies] libc is named by no code of atomos-a: take it out"
                )],
                vec![
                    "fuzz/Cargo.toml:6 [dependencies] atomos-json is named by no fuzz target: \
                     take it out"
                        .to_owned()
                ],
                vec![format!(
                    "{manifest}:5 [dependencies] tempfile is named by the tests alone: move it \
                     to [dev-dependencies]"
                )],
            ]
        );
        // The manifest that is no TOML, the file the lexer refuses and the
        // tree with nothing to read, each found once, in its file.
        let places: Vec<Vec<&str>> = said[10..]
            .iter()
            .map(|found| {
                found
                    .iter()
                    .map(|line| line.split(':').next().unwrap_or_default())
                    .collect()
            })
            .collect();
        assert_eq!(
            places,
            [
                vec!["crates/atomos-a/Cargo.toml"],
                vec!["crates/atomos-a/src/lib.rs"],
                vec!["crates/"],
            ]
        );
    }
}
