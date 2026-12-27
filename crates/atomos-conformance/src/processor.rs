// SPDX-License-Identifier: Apache-2.0

//! §5, the processor: `.cargo/config.toml` has everything the workspace
//! compiles, Rust and C alike, assume atomos's baseline, x86-64-v3 --
//! `target-cpu=x86-64-v3` in the target's `rustflags` and `rustdocflags`
//! and `-march=x86-64-v3` in the C flags the `cc` crate reads -- and says
//! nothing else, read by the workspace's one reader of the file,
//! `atomos-cargo`'s `configuration`, held to the baseline as the build of the
//! image programs holds it (decision 0301). The `deps` stage reads every
//! configuration of Cargo's to the keys and their forms alone; this rule
//! (C-PROCESSOR-1) holds the repository's to the processor it names before
//! a build would refuse it.
//!
//! The file reaches no build whose flags leave it out: Cargo ignores a
//! configuration's `rustflags` wherever `RUSTFLAGS` or
//! `CARGO_ENCODED_RUSTFLAGS` is set, as cargo-afl sets it, and rustdoc reads
//! `rustdocflags` alone; and cargo-afl hands rustc `-C target-cpu=native`,
//! the build machine's processor. So the baseline is a fact of the compile
//! itself: `atomos-hardware`'s level module refuses, by a `compile_error!`
//! under `#[cfg(not(all(target_feature = ...)))]`, to compile in any build
//! not made for every instruction set of the level, as rustc's
//! configuration names them, and by a second under
//! `#[cfg(any(target_feature = ...))]` in any build for a processor beyond
//! it -- AES-NI and PCLMULQDQ, which every processor of the level has and
//! x86-64-v3 does not name, and x86-64-v4's AVX-512F. That crate's root
//! declares the module under no condition, it is in the workspace and the
//! fuzz targets link it, so every workspace-wide build and the fuzz build
//! hold it -- a build of one package that does not link the crate does not
//! --, and `compile_error!` is met where rustdoc expands the crate too. The
//! second rule (C-PROCESSOR-2) holds both guards there, whole and under no
//! other attribute, and their module in those builds: the construction that
//! makes a build of another level unbuildable rather than a check that each
//! mode passes the flag.

use std::collections::BTreeSet;

use atomos_cargo::configuration::{Processor, read};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned as _;

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};
use crate::{manifests, syntax};

/// Cargo's configuration.
const CONFIGURATION: &str = ".cargo/config.toml";

/// The processor level everything compiled assumes: atomos's baseline,
/// by the word both compilers name it with (decision 0301).
const LEVEL: &str = "x86-64-v3";

/// The rule's id (decision 0279).
const ID: &str = "C-PROCESSOR-1";

/// The guard's rule's id (decision 0279).
const GUARD_ID: &str = "C-PROCESSOR-2";

/// The module that refuses a build not for the baseline.
const LEVEL_MODULE: &str = "crates/atomos-hardware/src/level.rs";

/// The baseline's instruction sets as rustc's configuration names them
/// (`rustc --print cfg -C target-cpu=x86-64-v3`, Rust 1.101.0), less
/// x86-64's own SSE, SSE2 and FXSR: x86-64-v2's CMPXCHG16B, POPCNT, SSE3,
/// SSSE3, SSE4.1 and SSE4.2, and x86-64-v3's own AVX, AVX2, BMI1, BMI2,
/// F16C, FMA, LZCNT, MOVBE and XSAVE -- every flag of
/// `atomos_hardware::level::Level::of` but LAHF and SAHF, which rustc
/// names no configuration for.
const INSTRUCTION_SETS: [&str; 15] = [
    "avx",
    "avx2",
    "bmi1",
    "bmi2",
    "cmpxchg16b",
    "f16c",
    "fma",
    "lzcnt",
    "movbe",
    "popcnt",
    "sse3",
    "sse4.1",
    "sse4.2",
    "ssse3",
    "xsave",
];

/// The instruction sets a build for a processor beyond the baseline has,
/// as rustc's configuration names them: AES-NI and PCLMULQDQ, which every
/// processor of the level has and x86-64-v3 does not name -- so a build
/// for the machine's own processor (`-C target-cpu=native`) or a named one
/// has them -- and AVX-512F, x86-64-v4's.
const BEYOND: [&str; 3] = ["aes", "pclmulqdq", "avx512f"];

/// The level module's crate's root, which declares it.
const HARDWARE_ROOT: &str = "crates/atomos-hardware/src/lib.rs";

/// The fuzz targets' manifest: the one build of the CI's outside the
/// workspace.
const FUZZ_MANIFEST: &str = "fuzz/Cargo.toml";

/// The level module's crate, by the name a manifest links it under.
const HARDWARE: &str = "atomos-hardware";

/// The processor level said for Rust and for C, and nothing beside it.
fn processor(tree: &Tree) -> Vec<Finding> {
    let finding = |message: String| Finding {
        path: CONFIGURATION.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let Some(bytes) = tree.file(CONFIGURATION) else {
        return vec![finding(format!(
            "{CONFIGURATION} is not there, so nothing says which processor the code assumes"
        ))];
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return vec![finding(format!(
            "{CONFIGURATION} is no UTF-8, so nothing says which processor the code assumes"
        ))];
    };
    match read(text, Processor::Baseline(LEVEL)) {
        Ok(settings) if settings.rustdocflags.is_empty() => vec![finding(format!(
            "the file names no processor for rustdoc, in [target.x86_64-unknown-linux-gnu] \
             rustdocflags, so `cargo doc` and every doctest compile for the oldest x86-64 -- \
             name -C target-cpu={LEVEL} (decision 0301)"
        ))],
        Ok(_) => Vec::new(),
        Err(malformed) => vec![finding(malformed.to_string())],
    }
}

/// What a guard refuses: a build that lacks an instruction set it names,
/// or one that has any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// `#[cfg(not(all(target_feature = ...)))]`: a build lacking any.
    Lacking,
    /// `#[cfg(any(target_feature = ...))]`: a build having any.
    Having,
}

/// What a guard's attribute refuses and the instruction sets it names,
/// where `attribute` is `#[cfg(not(all(...)))]` or `#[cfg(any(...))]` and
/// every condition within it a `target_feature`; none for any other.
fn guarded(attribute: &syn::Attribute) -> Option<(Refused, BTreeSet<String>)> {
    if !attribute.path().is_ident("cfg") {
        return None;
    }
    let syn::Meta::List(outer) = attribute.parse_args::<syn::Meta>().ok()? else {
        return None;
    };
    let (refused, conditions) = if outer.path.is_ident("any") {
        (Refused::Having, outer)
    } else if outer.path.is_ident("not") {
        let syn::Meta::List(all) = outer.parse_args::<syn::Meta>().ok()? else {
            return None;
        };
        if !all.path.is_ident("all") {
            return None;
        }
        (Refused::Lacking, all)
    } else {
        return None;
    };
    let conditions = conditions
        .parse_args_with(Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated)
        .ok()?;
    conditions
        .into_iter()
        .map(|condition| match condition {
            syn::Meta::NameValue(syn::MetaNameValue {
                path,
                value:
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(name),
                        ..
                    }),
                ..
            }) if path.is_ident("target_feature") => Some(name.value()),
            _ => None,
        })
        .collect::<Option<BTreeSet<String>>>()
        .map(|named| (refused, named))
}

/// A finding of the guard's rule at `path`, line `line`.
fn guard_finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: GUARD_ID,
        message,
    }
}

/// Whether `attribute` is a condition of compiling what it stands on:
/// `cfg` or `cfg_attr`.
fn conditional(attribute: &syn::Attribute) -> bool {
    attribute.path().is_ident("cfg") || attribute.path().is_ident("cfg_attr")
}

/// A guard the level module holds: what it refuses, the line of its
/// `compile_error!`, the instruction sets it names, and whether another
/// attribute stands beside its condition.
struct Found {
    /// What it refuses.
    refused: Refused,
    /// The line of its `compile_error!`.
    line: usize,
    /// The instruction sets its condition names.
    named: BTreeSet<String>,
    /// Whether the `compile_error!` carries an attribute beside the one
    /// condition [`guarded`] reads, which may leave it out of a build.
    beside: bool,
}

/// The level module's two guards: a `compile_error!` under each kind of
/// attribute [`guarded`] reads and under no other attribute, the first
/// naming every one of [`INSTRUCTION_SETS`], the second every one of
/// [`BEYOND`]; and no inner condition that may compile the module out.
fn guards(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(LEVEL_MODULE) else {
        return vec![guard_finding(
            LEVEL_MODULE,
            0,
            format!("{LEVEL_MODULE} is not there, so no build is refused for its processor"),
        )];
    };
    let file = match syntax::read(LEVEL_MODULE, bytes, GUARD_ID) {
        Ok(file) => file,
        Err(unread) => return vec![unread],
    };
    let found: Vec<Found> = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Macro(item) if item.mac.path.is_ident("compile_error") => item
                .attrs
                .iter()
                .find_map(guarded)
                .map(|(refused, named)| Found {
                    refused,
                    line: syntax::place(item.mac.path.span()).0,
                    named,
                    beside: item.attrs.len() > 1,
                }),
            _ => None,
        })
        .collect();
    let mut findings: Vec<Finding> = file
        .attrs
        .iter()
        .filter(|attribute| conditional(attribute))
        .map(|attribute| {
            guard_finding(
                LEVEL_MODULE,
                syntax::place(attribute.span()).0,
                "holds an inner #![cfg] or #![cfg_attr], so a build its condition leaves out -- \
                 rustdoc's, the fuzz targets' -- compiles without the baseline's guards \
                 (decision 0301)"
                    .to_owned(),
            )
        })
        .collect();
    for (refused, wanted, none) in [
        (
            Refused::Lacking,
            &INSTRUCTION_SETS[..],
            "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], so a build \
             whose flags left .cargo/config.toml's out -- RUSTFLAGS set, rustdoc without its \
             rustdocflags -- compiles for the oldest x86-64 unrefused (decision 0301)",
        ),
        (
            Refused::Having,
            &BEYOND[..],
            "holds no compile_error! under #[cfg(any(target_feature = ...))], so a build for a \
             processor beyond x86-64-v3 -- cargo-afl's -C target-cpu=native, say -- compiles \
             unrefused, its programs differing by the machine that built them (decision 0301)",
        ),
    ] {
        let Some(guard) = found.iter().find(|guard| guard.refused == refused) else {
            findings.push(guard_finding(LEVEL_MODULE, 0, none.to_owned()));
            continue;
        };
        if guard.beside {
            findings.push(guard_finding(
                LEVEL_MODULE,
                guard.line,
                "the baseline's guard stands under an attribute beside its condition, so a \
                 build that attribute leaves out -- rustdoc's, the fuzz targets' -- is not \
                 refused (decision 0301)"
                    .to_owned(),
            ));
        }
        let missing: Vec<&str> = wanted
            .iter()
            .filter(|set| !guard.named.contains(**set))
            .copied()
            .collect();
        if !missing.is_empty() {
            findings.push(guard_finding(
                LEVEL_MODULE,
                guard.line,
                format!(
                    "the baseline's guard names no {}, so a build {} it is not refused \
                     (decision 0301)",
                    missing.join(", "),
                    if refused == Refused::Lacking {
                        "without"
                    } else {
                        "with"
                    }
                ),
            ));
        }
    }
    findings
}

/// That the level module is in every workspace-wide build and the fuzz
/// build: its crate's root declares it under no attribute but its
/// documentation -- no condition, no other path --, and the fuzz targets'
/// manifest links its crate.
fn reached(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let declared = match tree.file(HARDWARE_ROOT) {
        None => Err(guard_finding(
            HARDWARE_ROOT,
            0,
            format!("{HARDWARE_ROOT} is not there, so no build is known to hold the guard"),
        )),
        Some(bytes) => syntax::read(HARDWARE_ROOT, bytes, GUARD_ID).map(|file| {
            file.items.iter().any(|item| {
                matches!(item, syn::Item::Mod(module)
                if module.ident == "level"
                    && module.content.is_none()
                    && module.attrs.iter().all(|attribute| attribute.path().is_ident("doc")))
            })
        }),
    };
    match declared {
        Err(finding) => findings.push(finding),
        Ok(false) => findings.push(guard_finding(
            HARDWARE_ROOT,
            0,
            "declares no module level under no condition and at its own path, so a build may \
             leave the baseline's guard out (decision 0301)"
                .to_owned(),
        )),
        Ok(true) => {}
    }
    match manifests::toml_of(tree, FUZZ_MANIFEST, GUARD_ID) {
        Err(finding) => findings.push(finding),
        Ok(manifest) => {
            if !manifest
                .get("dependencies")
                .and_then(toml::Value::as_table)
                .is_some_and(|linked| linked.contains_key(HARDWARE))
            {
                findings.push(guard_finding(
                    FUZZ_MANIFEST,
                    0,
                    format!(
                        "links no {HARDWARE} in its [dependencies], so the fuzz targets' build \
                         is not held by the baseline's guard (decision 0301)"
                    ),
                ));
            }
        }
    }
    findings
}

/// The guard's rule: [`guards`] and [`reached`].
fn guard(tree: &Tree) -> Vec<Finding> {
    let mut findings = guards(tree);
    findings.extend(reached(tree));
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "everything compiled, Rust and C, assumes x86-64-v3, and Cargo's configuration says \
            nothing else",
    verifies: &["REQ-CI-44"],
    // Positive (decision 0279): the one file that says the level says it,
    // read by its one reader.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CONFIGURATION],
    check: processor,
    breakers: Cases::of(&[
        Breaker {
            name: "the level given to Rust alone",
            files: &[(
                CONFIGURATION,
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "the file names no processor for C",
            }]),
        },
        Breaker {
            name: "the level given to C alone, and Rust's in another table",
            files: &[(
                CONFIGURATION,
                "[build]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "is no setting of Cargo's configuration the repository uses",
            }]),
        },
        Breaker {
            name: "a newer level than the baseline",
            files: &[(
                CONFIGURATION,
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\"]\n\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v4\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "builds for another processor than atomos's baseline",
            }]),
        },
        Breaker {
            name: "the level for rustc and C, none for rustdoc",
            files: &[(
                CONFIGURATION,
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: ".cargo/config.toml",
                line: 0,
                says: "the file names no processor for rustdoc, in [target.x86_64-unknown-linux-gnu] rustdocflags, so `cargo doc` and every doctest compile for the oldest x86-64 -- name -C target-cpu=x86-64-v3 (decision 0301)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the level for rustc, rustdoc and C, and the workspace's tasks",
        files: &[(
            CONFIGURATION,
            "# The processor.\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
             \"target-cpu=x86-64-v3\"]\nrustdocflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n\n\
             [alias]\nxtask = \"run --quiet --profile tooling --package atomos-xtask --\"\n",
        )],
        links: &[],
    }]),
};

/// The guard's rule.
pub(crate) const GUARD: Rule = Rule {
    id: GUARD_ID,
    statement: "every workspace-wide build and the fuzz build, in every mode -- rustc's and \
            rustdoc's -- is built for x86-64-v3, neither for less nor for more, refused at compile \
            time otherwise, by a module those builds hold",
    verifies: &[],
    // A construction (decision 0279): the compiler refuses a build of
    // another level, whatever flags a mode hands it; the rule holds the
    // two refusals in their place and whole, and their module in every
    // workspace-wide build and the fuzz build.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[LEVEL_MODULE, HARDWARE_ROOT, FUZZ_MANIFEST],
    check: guard,
    breakers: Cases::of(&[
        Breaker {
            name: "the level module without its guards",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-hardware/src/level.rs",
                    line: 0,
                    says: "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], so a build whose flags left .cargo/config.toml's out -- RUSTFLAGS set, rustdoc without its rustdocflags -- compiles for the oldest x86-64 unrefused (decision 0301)",
                },
                Expected {
                    path: "crates/atomos-hardware/src/level.rs",
                    line: 0,
                    says: "holds no compile_error! under #[cfg(any(target_feature = ...))], so a build for a processor beyond x86-64-v3 -- cargo-afl's -C target-cpu=native, say -- compiles unrefused, its programs differing by the machine that built them (decision 0301)",
                },
            ]),
        },
        Breaker {
            name: "the first guard without FMA",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"lzcnt\", \
                 target_feature = \"movbe\", target_feature = \"popcnt\", \
                 target_feature = \"sse3\", target_feature = \"sse4.1\", \
                 target_feature = \"sse4.2\", target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 4,
                says: "the baseline's guard names no fma, so a build without it is not refused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the first guard under any of the sets, not all of them",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(any(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 0,
                says: "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], so a build whose flags left .cargo/config.toml's out -- RUSTFLAGS set, rustdoc without its rustdocflags -- compiles for the oldest x86-64 unrefused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the first guard where the sets are there, not where they are missing",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\"))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 0,
                says: "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], so a build whose flags left .cargo/config.toml's out -- RUSTFLAGS set, rustdoc without its rustdocflags -- compiles for the oldest x86-64 unrefused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the first guard on a condition that is not an instruction set",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", target_feature = \"xsave\", \
                 unix)))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 0,
                says: "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], so a build whose flags left .cargo/config.toml's out -- RUSTFLAGS set, rustdoc without its rustdocflags -- compiles for the oldest x86-64 unrefused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the second guard missing",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 0,
                says: "holds no compile_error! under #[cfg(any(target_feature = ...))], so a build for a processor beyond x86-64-v3 -- cargo-afl's -C target-cpu=native, say -- compiles unrefused, its programs differing by the machine that built them (decision 0301)",
            }]),
        },
        Breaker {
            name: "the second guard without AES-NI",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 7,
                says: "the baseline's guard names no aes, so a build with it is not refused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the level module declared under a condition",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (
                    HARDWARE_ROOT,
                    "//! The crate.\n\n#[cfg(feature = \"x\")]\npub mod level;\n",
                ),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/lib.rs",
                line: 0,
                says: "declares no module level under no condition and at its own path, so a build may leave the baseline's guard out (decision 0301)",
            }]),
        },
        Breaker {
            name: "the fuzz targets' build without the level module's crate",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-cargo = { path = \"../crates/atomos-cargo\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "links no atomos-hardware in its [dependencies], so the fuzz targets' build is not held by the baseline's guard (decision 0301)",
            }]),
        },
        Breaker {
            name: "the first guard under a further condition",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(doc))]\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 5,
                says: "the baseline's guard stands under an attribute beside its condition, so a build that attribute leaves out -- rustdoc's, the fuzz targets' -- is not refused (decision 0301)",
            }]),
        },
        Breaker {
            name: "the level module compiled out by an inner condition",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n#![cfg(not(fuzzing))]\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (HARDWARE_ROOT, "//! The crate.\n\npub mod level;\n"),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/level.rs",
                line: 2,
                says: "holds an inner #![cfg] or #![cfg_attr], so a build its condition leaves out -- rustdoc's, the fuzz targets' -- compiles without the baseline's guards (decision 0301)",
            }]),
        },
        Breaker {
            name: "the level module declared at another path",
            files: &[
                (
                    LEVEL_MODULE,
                    "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
                ),
                (
                    HARDWARE_ROOT,
                    "//! The crate.\n\n#[path = \"other.rs\"]\npub mod level;\n",
                ),
                (
                    FUZZ_MANIFEST,
                    "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-hardware/src/lib.rs",
                line: 0,
                says: "declares no module level under no condition and at its own path, so a build may leave the baseline's guard out (decision 0301)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "both guards whole, the module declared and linked by the fuzz targets",
        files: &[
            (
                LEVEL_MODULE,
                "//! The level.\n\n#[cfg(not(all(target_feature = \"avx\", \
                 target_feature = \"avx2\", target_feature = \"bmi1\", \
                 target_feature = \"bmi2\", target_feature = \"cmpxchg16b\", \
                 target_feature = \"f16c\", target_feature = \"fma\", \
                 target_feature = \"lzcnt\", target_feature = \"movbe\", \
                 target_feature = \"popcnt\", target_feature = \"sse3\", \
                 target_feature = \"sse4.1\", target_feature = \"sse4.2\", \
                 target_feature = \"ssse3\", \
                 target_feature = \"xsave\")))]\ncompile_error!(\"not built for x86-64-v3\");\n\n#[cfg(any(target_feature = \"aes\", \
                 target_feature = \"pclmulqdq\", \
                 target_feature = \"avx512f\"))]\ncompile_error!(\"built beyond x86-64-v3\");\n\n/// A level.\npub enum Level {}\n",
            ),
            // A documented module: an attribute that is no condition.
            (
                HARDWARE_ROOT,
                "//! The crate.\n\n/// The level.\npub mod level;\n",
            ),
            (
                FUZZ_MANIFEST,
                "[package]\nname = \"fuzz\"\n\n[dependencies]\natomos-hardware = { path = \"../crates/atomos-hardware\" }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{
        FUZZ_MANIFEST, GUARD, HARDWARE_ROOT, LEVEL_MODULE, RULE, Refused, guarded as read,
    };
    use crate::Tree;

    /// What the rule says of its breaker `case`, a line each.
    fn said(case: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-44. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5: x86-64-v3 for Rust and C; decision 0301).
    /// The level missing for C, a table the reader refuses, a newer level,
    /// a file that is no UTF-8 and one not there, each said by the one
    /// reader's words.
    #[test]
    fn each_configuration_off_the_baseline_is_said() {
        assert_eq!(
            said(0),
            [
                ".cargo/config.toml:0:0: the file names no processor for C, in [env] \
                 CFLAGS_x86_64_unknown_linux_gnu, so its programs would be built for the oldest x86-64, which is not what they are tested on -- \
                 name -march=x86-64-v3 (decision 0301) (C-PROCESSOR-1)"
            ]
        );
        assert!(
            said(1)[0].starts_with(
                ".cargo/config.toml:0:0: line 1, \"[build]\", is no setting of Cargo's \
                 configuration the repository uses"
            ),
            "{:?}",
            said(1)
        );
        assert!(
            said(2)[0].contains("builds for another processor than atomos's baseline, x86-64-v3"),
            "{:?}",
            said(2)
        );
        let found = |tree: &Tree| -> Vec<String> {
            (RULE.check)(tree).iter().map(ToString::to_string).collect()
        };
        let mut unreadable = Tree::new();
        unreadable.insert(".cargo/config.toml", b"[env]\n\xff".to_vec());
        assert_eq!(
            found(&unreadable),
            [
                ".cargo/config.toml:0:0: .cargo/config.toml is no UTF-8, so nothing says which \
                 processor the code assumes (C-PROCESSOR-1)"
            ]
        );
        assert_eq!(
            found(&Tree::new()),
            [
                ".cargo/config.toml:0:0: .cargo/config.toml is not there, so nothing says which \
                 processor the code assumes (C-PROCESSOR-1)"
            ]
        );
    }

    /// What the guard's rule says of `tree`, a line each.
    fn guarded(tree: &Tree) -> Vec<String> {
        (GUARD.check)(tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-44. Technique: partition. Oracle: specification
    /// (decision 0301; CONTRIBUTING §5). rustdoc told no processor, said by
    /// its own line.
    #[test]
    fn a_configuration_that_names_no_processor_for_rustdoc_is_said() {
        assert_eq!(
            said(3),
            [
                ".cargo/config.toml:0:0: the file names no processor for rustdoc, in \
                 [target.x86_64-unknown-linux-gnu] rustdocflags, so `cargo doc` and every \
                 doctest compile for the oldest x86-64 -- name -C target-cpu=x86-64-v3 (decision \
                 0301) (C-PROCESSOR-1)"
            ]
        );
    }

    /// The line the guard's rule says, without its rule.
    fn line(place: &str, message: &str) -> String {
        format!("{place}: {message} (C-PROCESSOR-2)")
    }

    /// The finding of a module without the guard against a lesser build.
    const NO_FIRST: &str = "holds no compile_error! under #[cfg(not(all(target_feature = ...)))], \
                            so a build whose flags left .cargo/config.toml's out -- RUSTFLAGS \
                            set, rustdoc without its rustdocflags -- compiles for the oldest \
                            x86-64 unrefused (decision 0301)";

    /// The finding of a module without the guard against a greater build.
    const NO_SECOND: &str = "holds no compile_error! under #[cfg(any(target_feature = ...))], so \
                             a build for a processor beyond x86-64-v3 -- cargo-afl's -C \
                             target-cpu=native, say -- compiles unrefused, its programs \
                             differing by the machine that built them (decision 0301)";

    /// Verifies: REQ-CI-44. Technique: partition -- each guard missing, an
    /// instruction set missing from each, the first on another condition,
    /// the module declared under a condition, the fuzz targets' build
    /// without its crate, the first guard under a further attribute, the
    /// module under an inner condition, the module declared at another
    /// path, and each file not there or not read. Oracle: specification
    /// (decision 0301).
    #[test]
    fn each_build_another_level_could_make_unrefused_is_said() {
        let breakers = GUARD.breakers.all();
        let case = |index: usize| guarded(&breakers[index].tree());
        let level = |at: usize| format!("{LEVEL_MODULE}:{at}:0");
        assert_eq!(
            case(0),
            [line(&level(0), NO_FIRST), line(&level(0), NO_SECOND)]
        );
        assert_eq!(
            case(1),
            [line(
                &level(4),
                "the baseline's guard names no fma, so a build without it is not refused \
                 (decision 0301)"
            )]
        );
        for index in 2..=4 {
            assert_eq!(case(index), [line(&level(0), NO_FIRST)], "breaker {index}");
        }
        assert_eq!(case(5), [line(&level(0), NO_SECOND)]);
        assert_eq!(
            case(6),
            [line(
                &level(7),
                "the baseline's guard names no aes, so a build with it is not refused (decision \
                 0301)"
            )]
        );
        let undeclared = line(
            &format!("{HARDWARE_ROOT}:0:0"),
            "declares no module level under no condition and at its own path, so a build may \
             leave the baseline's guard out (decision 0301)",
        );
        assert_eq!(case(7), [undeclared.as_str()]);
        assert_eq!(
            case(8),
            [line(
                &format!("{FUZZ_MANIFEST}:0:0"),
                "links no atomos-hardware in its [dependencies], so the fuzz targets' build is \
                 not held by the baseline's guard (decision 0301)"
            )]
        );
        assert_eq!(
            case(9),
            [line(
                &level(5),
                "the baseline's guard stands under an attribute beside its condition, so a build \
                 that attribute leaves out -- rustdoc's, the fuzz targets' -- is not refused \
                 (decision 0301)"
            )]
        );
        assert_eq!(
            case(10),
            [line(
                &level(2),
                "holds an inner #![cfg] or #![cfg_attr], so a build its condition leaves out -- \
                 rustdoc's, the fuzz targets' -- compiles without the baseline's guards (decision \
                 0301)"
            )]
        );
        assert_eq!(case(11), [undeclared.as_str()]);
        assert_eq!(breakers.len(), 12);
        assert_eq!(
            guarded(&Tree::new()),
            [
                line(
                    &level(0),
                    &format!(
                        "{LEVEL_MODULE} is not there, so no build is refused for its processor"
                    )
                ),
                line(
                    &format!("{HARDWARE_ROOT}:0:0"),
                    &format!(
                        "{HARDWARE_ROOT} is not there, so no build is known to hold the guard"
                    )
                ),
                line(
                    &format!("{FUZZ_MANIFEST}:0:0"),
                    &format!("{FUZZ_MANIFEST} is not there")
                ),
            ]
        );
        let mut broken = Tree::new();
        for path in [LEVEL_MODULE, HARDWARE_ROOT] {
            broken.insert(path, b"fn (".to_vec());
        }
        broken.insert(FUZZ_MANIFEST, b"[dependencies".to_vec());
        let said = guarded(&broken);
        assert_eq!(said.len(), 3, "{said:?}");
        for (said, path) in said
            .iter()
            .zip([LEVEL_MODULE, HARDWARE_ROOT, FUZZ_MANIFEST])
        {
            assert!(said.starts_with(&format!("{path}:")), "{said}");
            assert!(said.ends_with("(C-PROCESSOR-2)"), "{said}");
        }
    }

    /// Verifies: REQ-CI-44. Technique: equivalence partitioning over the
    /// attributes a guard may stand under -- each of the two it reads, and
    /// one of no `cfg`, a `cfg` of no list, a `not` of no list or of
    /// another list than `all`, a list of another word, an empty `cfg`.
    /// Oracle: specification -- what each refuses and names, or none.
    #[test]
    fn a_guard_is_read_only_under_the_two_attributes_that_refuse_a_build() {
        let read_of = |text: &str| {
            let file: syn::File =
                syn::parse_str(&format!("{text}\nstruct Guarded;")).expect("an item");
            let Some(syn::Item::Struct(item)) = file.items.first() else {
                panic!("a struct");
            };
            read(item.attrs.first().expect("an attribute"))
        };
        let named = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(
            read_of("#[cfg(not(all(target_feature = \"avx\", target_feature = \"fma\")))]"),
            Some((Refused::Lacking, named(&["avx", "fma"])))
        );
        assert_eq!(
            read_of("#[cfg(any(target_feature = \"aes\"))]"),
            Some((Refused::Having, named(&["aes"])))
        );
        for text in [
            "#[allow(dead_code)]",
            "#[cfg(unix)]",
            "#[cfg(not(unix))]",
            "#[cfg(not(any(target_feature = \"avx\")))]",
            "#[cfg(all(target_feature = \"avx\"))]",
            "#[cfg]",
            "#[cfg(not)]",
            "#[cfg(any(target_feature = \"avx\" target_feature = \"fma\"))]",
        ] {
            assert_eq!(read_of(text), None, "{text}");
        }
    }
}
