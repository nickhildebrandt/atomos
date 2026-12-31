// SPDX-License-Identifier: Apache-2.0

//! The proofs of the libraries the base line ships (roadmap M24.92;
//! D-20261225-0414-8): atomos's own programs, each library's laid with
//! the recipes of the line it needs, every program tracing the requirement
//! it verifies, the golden of their plans -- compiled against the system,
//! run in it -- and their key's properties.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_base_line::PROOFS;
use atomos_recipe::BASE;
use atomos_recipe::key::{Digest, Environment};
use atomos_recipe::plan::Step;
use atomos_recipe::proof::{Given, Language, Program, Proof, Unkeyed};
use atomos_recipe::toolchain::Toolchain;
use atomos_testkit::golden;
use proptest::prelude::*;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The specification's page of the build's requirements.
const BUILD: &str = include_str!("../../../docs/specification/build.md");

fn toolchain() -> Toolchain {
    atomos_base_line::toolchain().expect("the line's toolchain")
}

/// Verifies: REQ-BUILD-745. Technique: exhaustive. Oracle: approved.
///
/// Every proof's two plans -- its programs written and compiled against
/// the system, each with its compile line and libraries, then run in it --
/// are what a reviewer read: the golden `tests/fixtures/plans/proofs.txt`,
/// blessed with `ATOMOS_BLESS=1`.
#[test]
fn every_proof_s_plans_are_the_reviewed_ones() {
    let toolchain = toolchain();
    let mut text = String::new();
    for proof in &PROOFS {
        let _ = writeln!(
            text,
            "== the proof of {}, laid over the root: {}",
            proof.name,
            if proof.laid.is_empty() {
                "nothing".to_owned()
            } else {
                proof.laid.join(", ")
            }
        );
        let _ = writeln!(text, "-- compiled, in the build environment");
        let _ = write!(text, "{}", proof.compiled(&BASE, &toolchain));
        let _ = writeln!(text, "-- run, in the system");
        let _ = write!(text, "{}", proof.ran());
    }
    golden::held(
        std::path::Path::new(HERE).join("tests/fixtures/plans/proofs.txt"),
        &text,
    );
}

/// The requirement each program verifies, by its file: what its trace
/// line, the comment after its licence's, names first.
const TRACED: [(&str, &str); 12] = [
    ("formatting.c", "REQ-BUILD-749"),
    ("conversion.c", "REQ-BUILD-750"),
    ("memory.c", "REQ-BUILD-751"),
    ("locale.c", "REQ-BUILD-752"),
    ("threads.c", "REQ-BUILD-753"),
    ("loader.c", "REQ-BUILD-754"),
    ("format.c", "REQ-BUILD-747"),
    ("rounding.c", "REQ-BUILD-748"),
    ("handed.c", "REQ-BUILD-766"),
    ("list.c", "REQ-BUILD-792"),
    ("algorithms.c", "REQ-BUILD-755"),
    ("handshake.c", "REQ-BUILD-756"),
];

/// Verifies: REQ-BUILD-745. Technique: exhaustive. Oracle: specification.
///
/// The line proves its C library, MPFR, OpenSSL, libpsl and its Clang, in that order; each
/// proof lays recipes of the line's own, every library it needs; each
/// program is C, named once in its proof, under the project's licence,
/// and traces a requirement of the build's page that is in force, as a
/// test does (CONTRIBUTING 7a, rule 4).
#[test]
fn each_proof_lays_the_line_s_recipes_and_each_program_traces_its_requirement() {
    let names: Vec<&str> = PROOFS.iter().map(|proof| proof.name).collect();
    assert_eq!(names, ["glibc", "mpfr", "openssl", "libpsl", "clang"]);
    let recipes: BTreeSet<String> = atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .map(|recipe| recipe.name.to_string())
        .collect();
    let laid: BTreeMap<&str, &[&str]> = PROOFS
        .iter()
        .map(|proof| (proof.name, proof.laid))
        .collect();
    assert_eq!(laid["glibc"], [] as [&str; 0], "the root's own");
    assert_eq!(laid["mpfr"], ["gmp", "mpfr"]);
    assert_eq!(laid["openssl"], ["openssl"]);
    assert_eq!(
        laid["libpsl"],
        ["libpsl", "openssl"],
        "the list and its digest"
    );
    assert_eq!(
        laid["clang"],
        [] as [&str; 0],
        "the compiler's, over the root alone"
    );
    let mut traced = BTreeSet::new();
    for proof in &PROOFS {
        let mut files = BTreeSet::new();
        for recipe in proof.laid {
            assert!(recipes.contains(*recipe), "{}: {recipe}", proof.name);
        }
        for program in proof.programs {
            assert!(
                files.insert(program.file),
                "{}: {}",
                proof.name,
                program.file
            );
            assert_eq!(program.language, Language::C, "{}", program.file);
            assert_eq!(
                std::path::Path::new(program.file)
                    .extension()
                    .and_then(|extension| extension.to_str()),
                Some("c"),
                "{}",
                program.file
            );
            assert_eq!(
                program.text.lines().next(),
                Some("/* SPDX-License-Identifier: Apache-2.0 */"),
                "{}",
                program.file
            );
            let (_, id) = (TRACED.iter())
                .find(|(file, _)| *file == program.file)
                .unwrap_or_else(|| panic!("{}: a program traced", program.file));
            assert!(
                (program.text.lines().nth(2)).is_some_and(
                    |line| line.starts_with(&format!("/* Verifies: {id}. Technique: "))
                ),
                "{}: its trace line names {id}",
                program.file
            );
            let row = BUILD
                .lines()
                .find(|line| line.starts_with(&format!("| {id} |")))
                .unwrap_or_else(|| panic!("{}: {id} is no requirement", program.file));
            // In force -- where the line does not meet it yet, until the row named.
            assert!(
                row.contains("| in force |") || row.contains("| in force; not met until "),
                "{}: {id} is not in force",
                program.file
            );
            traced.insert((*id).to_owned());
        }
    }
    let expected: BTreeSet<String> = (747..=756)
        .chain([766, 792])
        .map(|number| format!("REQ-BUILD-{number}"))
        .collect();
    assert_eq!(
        traced.len(),
        TRACED.len(),
        "every program of the table proved"
    );
    assert_eq!(
        traced, expected,
        "every library's requirement traced by its programs"
    );
}

/// Verifies: REQ-BUILD-745, REQ-BUILD-795. Technique: partition. Oracle:
/// specification.
///
/// A proof's programs are compiled as every program of atomos's against
/// the root is -- by the official Clang for the line's target, against the
/// system laid at `/system` alone, with the line's compile line, the
/// profile's link line and the system's own, its unwinder, the libraries
/// after the source -- each into the destination by its name, and held
/// there as every C build's programs are, to no variadic function LLVM
/// compiled with a probing loop; and run by
/// that name from where the run lays them, in the build directory, with no
/// argument and no variable of the plan's own: as an image's program starts.
#[test]
fn a_proof_is_compiled_against_its_system_and_run_in_it() {
    let toolchain = toolchain();
    let mpfr = &PROOFS[1];
    let compiled = mpfr.compiled(&BASE, &toolchain);
    assert_eq!(
        compiled.environment,
        [("PATH".to_owned(), "/opt/llvm/bin:/usr/bin".to_owned())]
    );
    let line = format!(
        "clang --target=x86_64-pc-linux-gnu --sysroot=/system -march={} -O2 {} {} -fuse-ld=lld \
         --rtlib=compiler-rt -resource-dir=/system/usr/lib/clang/23 --unwindlib=libgcc -pthread",
        BASE.baseline.word(),
        BASE.profile.compile.join(" "),
        BASE.profile.link.join(" ")
    );
    let mut expected = Vec::new();
    for (file, name) in [("format.c", "format-c"), ("rounding.c", "rounding-c")] {
        expected.push(format!("write /build/{file}"));
        expected.push(format!(
            "run in /build: {line} -o /destination/{name} /build/{file} -lmpfr -lgmp"
        ));
    }
    expected.push(Step::Variadic.to_string());
    let steps: Vec<String> = (compiled.steps.iter())
        .map(|step| match step {
            Step::Write { path, .. } => format!("write {path}"),
            other => other.to_string(),
        })
        .collect();
    assert_eq!(steps, expected);
    assert!(
        compiled.outputs.all().next().is_none(),
        "it declares no output"
    );
    assert_eq!(compiled.effective, None);

    let ran = mpfr.ran();
    assert!(ran.environment.is_empty(), "no variable of its own");
    let runs: Vec<String> = ran.steps.iter().map(ToString::to_string).collect();
    assert_eq!(
        runs,
        [
            "run in /build: /programs/format-c",
            "run in /build: /programs/rounding-c"
        ]
    );
    assert_eq!(atomos_recipe::proof::Language::Cxx.compiler(), "clang++");
}

/// What a proof is keyed by: each part as a test draws it.
#[derive(Debug, Clone)]
struct Parts {
    protocol: Digest,
    environment: Environment,
    compiler: Digest,
    root: Digest,
    laid: BTreeMap<String, Digest>,
}

impl Parts {
    fn key(&self, proof: &Proof, toolchain: &Toolchain) -> Result<[u8; 32], Unkeyed> {
        proof.key(
            &BASE,
            toolchain,
            &Given {
                protocol: &self.protocol,
                environment: &self.environment,
                compiler: &self.compiler,
                root: &self.root,
                laid: &self.laid,
            },
        )
    }
}

/// One part of a proof's key, by its name, changed to another's.
type Change<'a> = (&'static str, Box<dyn Fn(&mut Parts) + 'a>);

/// Parts for MPFR's proof, each drawn.
fn parts() -> impl Strategy<Value = Parts> {
    (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(protocol, output, description, compiler, root, gmp, mpfr)| Parts {
                protocol,
                environment: Environment {
                    output,
                    description,
                },
                compiler,
                root,
                laid: BTreeMap::from([("gmp".to_owned(), gmp), ("mpfr".to_owned(), mpfr)]),
            },
        )
}

proptest! {
    // 64 cases, fewer than the tier's: each case reads the toolchain and
    // keys MPFR's proof, its plans written out, nine times.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-BUILD-746. Technique: property. Oracle: relation.
    ///
    /// A proof's key is a function of its parts, and each part changes
    /// it: the protocol, the environment's output and description, the
    /// official Clang, the toolchain's root and each recipe it lays.
    #[test]
    fn a_proof_s_key_changes_with_each_part(one in parts(), other in parts()) {
        let toolchain = toolchain();
        let mpfr = &PROOFS[1];
        let key = one.key(mpfr, &toolchain).expect("keyed");
        prop_assert_eq!(&key, &one.key(mpfr, &toolchain).expect("keyed"));
        let changes: [Change<'_>; 7] = [
            ("protocol", Box::new(|parts: &mut Parts| parts.protocol = other.protocol)),
            ("output", Box::new(|parts: &mut Parts| parts.environment.output = other.environment.output)),
            ("description", Box::new(|parts: &mut Parts| {
                parts.environment.description = other.environment.description;
            })),
            ("compiler", Box::new(|parts: &mut Parts| parts.compiler = other.compiler)),
            ("root", Box::new(|parts: &mut Parts| parts.root = other.root)),
            ("gmp", Box::new(|parts: &mut Parts| {
                parts.laid.insert("gmp".to_owned(), other.laid["gmp"]);
            })),
            ("mpfr", Box::new(|parts: &mut Parts| {
                parts.laid.insert("mpfr".to_owned(), other.laid["mpfr"]);
            })),
        ];
        for (part, change) in changes {
            let mut changed = one.clone();
            change(&mut changed);
            let same = format!("{changed:?}") == format!("{one:?}");
            prop_assert_eq!(
                changed.key(mpfr, &toolchain).expect("keyed") == key,
                same,
                "{}", part
            );
        }
    }
}

/// Verifies: REQ-BUILD-746. Technique: partition. Oracle: specification.
///
/// A proof's key changes with a program's text, its libraries and the
/// recipes it lays; a proof is keyed only with each recipe it lays given,
/// and none it does not lay.
#[test]
fn a_proof_s_key_follows_its_programs_and_refuses_what_it_was_not_given() {
    let toolchain = toolchain();
    let given = Parts {
        protocol: [1; 32],
        environment: Environment {
            output: [2; 32],
            description: [3; 32],
        },
        compiler: [4; 32],
        root: [5; 32],
        laid: BTreeMap::from([("gmp".to_owned(), [6; 32]), ("mpfr".to_owned(), [7; 32])]),
    };
    let mpfr = PROOFS[1];
    let key = given.key(&mpfr, &toolchain).expect("keyed");
    let program = mpfr.programs[0];
    // A proof's programs are the line's data, compiled in for the whole
    // run: a test's own lives as long.
    let texts: &'static [Program] = Vec::leak(vec![Program {
        text: "/* another program */",
        ..program
    }]);
    let libraries: &'static [Program] = Vec::leak(vec![Program {
        libraries: &["mpfr"],
        ..program
    }]);
    for (what, programs) in [("a text", texts), ("its libraries", libraries)] {
        let changed = Proof { programs, ..mpfr };
        assert_ne!(
            given.key(&changed, &toolchain).expect("keyed"),
            key,
            "{what}"
        );
    }

    let mut missing = given.clone();
    missing.laid.remove("gmp");
    assert_eq!(
        missing.key(&mpfr, &toolchain),
        Err(Unkeyed::Unlaid {
            proof: "mpfr".to_owned(),
            recipe: "gmp".to_owned()
        })
    );
    let mut more = given.clone();
    more.laid.insert("openssl".to_owned(), [8; 32]);
    let refused = more.key(&mpfr, &toolchain);
    assert_eq!(
        refused,
        Err(Unkeyed::Unasked {
            proof: "mpfr".to_owned(),
            recipe: "openssl".to_owned()
        })
    );
    let said = refused.err().map(|error| error.to_string());
    assert_eq!(
        said.as_deref(),
        Some("the proof of mpfr was given openssl, which it does not lay")
    );
    let fewer = Proof {
        laid: &["mpfr"],
        ..mpfr
    };
    let mut only = given.clone();
    only.laid.remove("gmp");
    assert_ne!(
        only.key(&fewer, &toolchain).expect("keyed"),
        key,
        "the recipes it lays"
    );
}
