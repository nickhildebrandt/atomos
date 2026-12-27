// SPDX-License-Identifier: Apache-2.0

//! A recipe's typed inputs, its key and its check's key, the places its
//! build is laid with, and what a changed key says: each held to what its
//! build reads and to nothing else (02-recipekeys; basebuildplan §3.1).

use std::collections::BTreeMap;

use atomos_base_line::BASE;
use atomos_recipe::input::{Undeclared, Use};
use atomos_recipe::key::{
    Change, Compilers, Digests, Environment, Given, Issued, Keyed, ModuleCertificate, Unkeyed,
};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::{Recipe, read};
use proptest::prelude::*;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The text of the line's recipe `name`.
fn text_of(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(HERE)
            .join("data/recipes")
            .join(format!("{name}.yaml")),
    )
    .expect("the recipe")
}

/// The inputs xz is given in these tests: zlib-rs linked, expat run.
const INPUTS: &str = "inputs:\n  - link: zlib-rs\n    verified_in: [configure.ac:1]\n  - run: \
                      expat\n    verified_in: [configure.ac:2]\n";

/// The line's xz recipe, with `more` written after it.
fn xz_with(more: &str) -> Result<Recipe, atomos_recipe::Refused> {
    read("xz", &format!("{}{more}", text_of("xz")))
}

/// What a key is given besides a recipe, each part its own value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct World {
    protocol: [u8; 32],
    environment: Environment,
    compilers: Compilers,
    inputs: BTreeMap<String, Digests>,
    module_certificate: Option<ModuleCertificate>,
}

impl World {
    /// Each part a value of its own; zlib-rs and expat built.
    fn new() -> Self {
        let digests = |output, interface| Digests { output, interface };
        Self {
            protocol: [1; 32],
            environment: Environment {
                output: [2; 32],
                description: [3; 32],
            },
            compilers: Compilers {
                clang: [4; 32],
                gcc: [5; 32],
                rust: [6; 32],
            },
            inputs: BTreeMap::from([
                ("zlib-rs".to_owned(), digests([7; 32], [8; 32])),
                ("expat".to_owned(), digests([9; 32], [10; 32])),
            ]),
            // A test's certificate, trusted by no product kernel.
            module_certificate: Some(ModuleCertificate {
                issued: Issued::Test,
                sha256: [11; 32],
            }),
        }
    }

    /// `recipe` keyed in this world.
    fn keyed(&self, recipe: &Recipe) -> Result<Keyed, Unkeyed> {
        recipe.keyed(
            &BASE,
            &Given {
                protocol: &self.protocol,
                environment: &self.environment,
                compilers: &self.compilers,
                inputs: &self.inputs,
                module_certificate: self.module_certificate.as_ref(),
            },
        )
    }
}

/// Verifies: REQ-BUILD-704. Technique: syntax -- the page's example of a
/// recipe's inputs, read as a recipe writes it. Oracle: the line -- each
/// input the example names is a recipe of it, as the line demands of a
/// recipe's (the review of 02-recipekeys, finding 8).
#[test]
fn the_page_s_example_of_inputs_names_recipes_of_the_line() {
    let page =
        std::fs::read_to_string(std::path::Path::new(HERE).join("../../docs/build/recipes.md"))
            .expect("the recipes' page");
    let example = page
        .split("```yaml\n")
        .filter_map(|block| block.split_once("```").map(|(yaml, _)| yaml))
        .find(|yaml| yaml.starts_with("inputs:\n"))
        .expect("the page's example of inputs");
    let recipe = xz_with(example).expect("the example, read");
    let line: Vec<String> = (atomos_base_line::recipes().expect("the line").iter())
        .map(|each| each.name.to_string())
        .collect();
    assert!(recipe.inputs.iter().count() >= 2, "{example}");
    for input in &recipe.inputs {
        assert!(line.contains(&input.recipe.to_string()), "{}", input.recipe);
    }
}

/// Verifies: REQ-BUILD-704. Technique: partition -- each way an input is
/// written, and each way it is not. Oracle: the format's specification:
/// an input is `link` or `run`, exactly one, cited, named once, and never
/// the recipe itself.
#[test]
fn an_input_is_linked_or_run_once_and_cited() {
    let recipe = xz_with(INPUTS).expect("a recipe with inputs");
    let read: Vec<(&str, Use, usize)> = recipe
        .inputs
        .iter()
        .map(|input| {
            (
                input.recipe.as_str(),
                input.used,
                input.verified_in.iter().count(),
            )
        })
        .collect();
    assert_eq!(read, [("zlib-rs", Use::Link, 1), ("expat", Use::Run, 1)]);
    assert_eq!((Use::Link.word(), Use::Run.word()), ("link", "run"));
    assert!(recipe.inputs.of("expat").is_some() && recipe.inputs.of("pcre2").is_none());
    assert!(!text_of("xz").contains("inputs:"), "the line's xz has none");
    let refused = |more: &str| atomos_error::said(&xz_with(more).expect_err("refused"));
    let both = "inputs:\n  - link: zlib-rs\n    run: zlib-rs\n    verified_in: [a:1]\n";
    let neither = "inputs:\n  - verified_in: [a:1]\n";
    for written in [both, neither] {
        assert!(
            refused(written).contains(&Undeclared::NotOneUse.to_string()),
            "{written}"
        );
    }
    let twice = format!("{INPUTS}  - run: zlib-rs\n    verified_in: [a:3]\n");
    assert!(refused(&twice).contains(&Undeclared::Twice("zlib-rs".to_owned()).to_string()));
    assert!(refused("inputs:\n  - link: zlib-rs\n").contains("verified_in"));
    assert!(
        refused("inputs:\n  - link: xz\n    verified_in: [a:1]\n").contains("xz is its own input")
    );
}

/// Verifies: REQ-BUILD-704. Technique: partition -- a switch's value
/// naming the place of a declared input, of an undeclared one, and no
/// input's place, each as the whole value, as one entry of a list and
/// behind a flag. Oracle: the specification: a build is given its inputs
/// at `/inputs/<recipe>` and nothing else there, so a path into an
/// undeclared input's place, wherever in the value, would name nothing.
#[test]
fn a_switch_names_the_place_of_a_declared_input_alone() {
    let with = |value: &str, inputs: &str| {
        let text = text_of("xz").replacen(
            "    switches:\n",
            &format!(
                "    switches:\n      - variable: ac_cv_place\n        value: {value}\n        \
                 verified_in: [configure.ac:1]\n        reason: {{row: M24.18}}\n        \
                 output: ac_cv_place\n"
            ),
            1,
        );
        read("xz", &format!("{text}{inputs}"))
    };
    with("/inputs/zlib-rs/usr", INPUTS).expect("a declared input's place");
    with("/usr/lib", "").expect("no input's place");
    let refused = atomos_error::said(
        &with("/inputs/pcre2/usr", INPUTS).expect_err("an undeclared input's place"),
    );
    assert!(
        refused.contains("ac_cv_place=/inputs/pcre2/usr: its value names /inputs/pcre2,"),
        "{refused}"
    );
    with("/usr;/inputs/zlib-rs/usr", INPUTS).expect("a declared input's place in a list");
    with("-I/inputs/zlib-rs/usr/include", INPUTS).expect("a declared input's place by a flag");
    for (value, place) in [
        ("/usr;/inputs/pcre2/usr", "/inputs/pcre2"),
        ("-I/inputs/pcre2/usr/include", "/inputs/pcre2"),
        ("/inputs/zlib-rs/usr;/inputs/pcre2/usr", "/inputs/pcre2"),
    ] {
        let refused = atomos_error::said(&with(value, INPUTS).expect_err("an undeclared place"));
        assert!(
            refused.contains(&format!("ac_cv_place={value}: its value names {place},")),
            "{refused}"
        );
    }
}

/// Verifies: REQ-BUILD-704. Technique: state transition -- an input not
/// built yet, then built, then one more given than declared. Oracle: the
/// invariant that what is laid for a build is what its key holds: each
/// declared input at its own place, a `link` input where nothing runs,
/// and the compilers it is given -- no more, no fewer.
#[test]
fn a_build_is_laid_with_exactly_what_its_key_holds() {
    let recipe = xz_with(INPUTS).expect("a recipe");
    let mut world = World::new();
    let laid = world.keyed(&recipe).expect("keyed");
    let places: Vec<(&str, &str, bool, [u8; 32])> = laid
        .places()
        .iter()
        .map(|place| {
            (
                place.path.as_str(),
                place.recipe.as_str(),
                place.executable,
                place.artefact,
            )
        })
        .collect();
    assert_eq!(
        places,
        [
            ("/inputs/zlib-rs", "zlib-rs", false, [7; 32]),
            ("/inputs/expat", "expat", true, [9; 32]),
        ]
    );
    assert_eq!(laid.compilers(), [("clang", [4; 32])]);
    assert_eq!(laid.environment(), &world.environment);
    let parts: Vec<&str> = laid
        .key()
        .parts()
        .iter()
        .map(|part| part.name.as_str())
        .collect();
    assert_eq!(
        parts,
        [
            "source",
            "plan",
            "line",
            "protocol",
            "environment",
            "description",
            "compiler clang",
            "input zlib-rs",
            "input expat",
        ]
    );
    // A cargo recipe is given Rust beside its C compiler.
    let zlib = atomos_base_line::recipes()
        .expect("the line")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "zlib-rs")
        .expect("zlib-rs");
    assert!(
        world.keyed(&zlib).is_err(),
        "zlib-rs declares no input, and two are given"
    );
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let laid = lone.keyed(&zlib).expect("keyed");
    let compilers: Vec<&str> = laid.compilers().iter().map(|(name, _)| *name).collect();
    assert_eq!(compilers, ["clang", "rust"]);
    // An input not built has no key yet; one given and not declared is
    // refused, never laid unkeyed.
    world.inputs.remove("expat");
    assert_eq!(
        world.keyed(&recipe),
        Err(Unkeyed::Unbuilt {
            recipe: "xz".to_owned(),
            input: "expat".to_owned(),
        })
    );
    let refused = World::new()
        .keyed(&xz_with("").expect("the line's xz"))
        .expect_err("refused");
    assert_eq!(
        refused,
        Unkeyed::Undeclared {
            recipe: "xz".to_owned(),
            input: "expat".to_owned(),
        }
    );
    for said in [
        Unkeyed::Unbuilt {
            recipe: "xz".to_owned(),
            input: "expat".to_owned(),
        }
        .to_string(),
        refused.to_string(),
    ] {
        assert!(said.starts_with("xz: ") && said.contains("expat"), "{said}");
    }
}

/// The digest of a keyed recipe's key and its check's.
fn digests(keyed: &Keyed) -> ([u8; 32], Option<[u8; 32]>) {
    (
        *keyed.key().digest(),
        keyed.check().map(|check| *check.digest()),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-702, REQ-BUILD-705. Requirement: a key holds
    /// of a `link` input its interface and of a `run` input all of it; the
    /// check's key holds all of every input. Technique: metamorphic, each
    /// digest of each input changed alone. Oracle: basebuildplan §3.1 --
    /// an input's code changed under the same interface rebuilds nothing
    /// that links against it and runs its check again; anything else
    /// changed rebuilds.
    #[test]
    fn a_linked_input_s_code_runs_the_check_again_and_rebuilds_nothing(
        output in any::<[u8; 32]>(),
        interface in any::<[u8; 32]>(),
    ) {
        let recipe = xz_with(INPUTS).expect("a recipe");
        let world = World::new();
        let (key, check) = digests(&world.keyed(&recipe).expect("keyed"));
        let changed = |name: &str, output: Option<[u8; 32]>, interface: Option<[u8; 32]>| {
            let mut world = World::new();
            let digests = world.inputs.get_mut(name).expect("an input");
            digests.output = output.unwrap_or(digests.output);
            digests.interface = interface.unwrap_or(digests.interface);
            self::digests(&world.keyed(&recipe).expect("keyed"))
        };
        // zlib-rs, linked: its code alone reruns the check, its interface
        // rebuilds.
        if output != [7; 32] {
            let (now, rechecked) = changed("zlib-rs", Some(output), None);
            prop_assert_eq!(now, key);
            prop_assert_ne!(rechecked, check);
        }
        if interface != [8; 32] {
            prop_assert_ne!(changed("zlib-rs", None, Some(interface)).0, key);
        }
        // expat, run: all of it rebuilds; its interface alone is no part of
        // what a run input is keyed by.
        if output != [9; 32] {
            let (now, rechecked) = changed("expat", Some(output), None);
            prop_assert_ne!(now, key);
            prop_assert_ne!(rechecked, check);
        }
        prop_assert_eq!(changed("expat", None, Some(interface)).0, key);
    }

    /// Verifies: REQ-BUILD-702. Requirement: everything outside the recipe
    /// that its build reads is in its key -- the code that carries a plan
    /// out, the environment and its description, the compiler it is given
    /// -- and a compiler it is not given is not. Technique: metamorphic,
    /// each changed alone. Oracle: the table of a key's parts (`atomos_recipe::key`).
    #[test]
    fn what_a_build_reads_of_its_world_is_in_its_key_and_nothing_else(
        changed in any::<[u8; 32]>(),
        which in 0..5_usize,
    ) {
        let recipe = xz_with(INPUTS).expect("a recipe");
        let world = World::new();
        let (key, check) = digests(&world.keyed(&recipe).expect("keyed"));
        let mut other = world.clone();
        let before = match which {
            0 => &mut other.protocol,
            1 => &mut other.environment.output,
            2 => &mut other.environment.description,
            3 => &mut other.compilers.clang,
            _ => &mut other.compilers.gcc,
        };
        let differs = *before != changed;
        *before = changed;
        let (now, rechecked) = digests(&other.keyed(&recipe).expect("keyed"));
        // GCC builds nothing of xz, which Clang builds.
        prop_assert_eq!(now != key, differs && which != 4);
        // The check reads the environment's output and runs what the build
        // made, so whatever rebuilds reruns it.
        prop_assert_eq!(rechecked != check, differs && which != 4);
    }
}

/// Verifies: REQ-BUILD-702. Technique: metamorphic -- Rust's release
/// changed alone, under a meson build that adds Rust (the line's Mesa, its
/// recipe's `rust`) and under one that does not (the line's libdrm).
/// Oracle: the table of a key's parts -- Rust is laid, and so keyed, where
/// a build compiles Rust: Mesa's NVK and compiler crates
/// (`meson.build:954-990@mesa-26.3.3`), whose results a new rustc changes.
#[test]
fn rust_keys_a_meson_build_that_compiles_rust_alone() {
    let world = |recipe: &Recipe| World {
        inputs: (recipe.inputs.iter().zip(1u8..))
            .map(|(input, at)| {
                let digests = Digests {
                    output: [at; 32],
                    interface: [at.wrapping_add(100); 32],
                };
                (input.recipe.to_string(), digests)
            })
            .collect(),
        ..World::new()
    };
    let key = |world: &World, recipe: &Recipe| digests(&world.keyed(recipe).expect("keyed")).0;
    let mesa = read("mesa", &text_of("mesa")).expect("the line's mesa");
    let laid = world(&mesa).keyed(&mesa).expect("keyed");
    let compilers: Vec<&str> = laid.compilers().iter().map(|(name, _)| *name).collect();
    assert_eq!(compilers, ["clang", "rust"]);
    let mut other = world(&mesa);
    other.compilers.rust = [11; 32];
    assert_ne!(key(&world(&mesa), &mesa), key(&other, &mesa));
    let libdrm = read("libdrm", &text_of("libdrm")).expect("the line's libdrm");
    let laid = world(&libdrm).keyed(&libdrm).expect("keyed");
    assert_eq!(laid.compilers(), [("clang", [4; 32])]);
    let mut other = world(&libdrm);
    other.compilers.rust = [11; 32];
    assert_eq!(key(&world(&libdrm), &libdrm), key(&other, &libdrm));
}

/// Verifies: REQ-BUILD-702. Technique: metamorphic -- Rust's release
/// changed alone, under a cargo build and under a C build. Oracle: the
/// table of a key's parts -- Rust is laid, and so keyed, where cargo builds
/// alone; and a cargo build's check runs in its crate's directory, where
/// cargo finds the crate it tests.
#[test]
fn rust_keys_a_cargo_build_alone_and_its_check_runs_in_its_crate() {
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let mut other = lone.clone();
    other.compilers.rust = [11; 32];
    let key = |world: &World, recipe: &Recipe| digests(&world.keyed(recipe).expect("keyed")).0;
    let zlib = read("zlib-rs", &text_of("zlib-rs")).expect("the line's zlib-rs");
    assert_ne!(key(&lone, &zlib), key(&other, &zlib));
    let xz = xz_with("").expect("the line's xz");
    assert_eq!(key(&lone, &xz), key(&other, &xz));
    let text = text_of("zlib-rs");
    let at = text
        .find("check:\n  none: ")
        .expect("zlib-rs checks nothing");
    let end = at + text[at..].find("\"\n").expect("its reason") + 2;
    let checked = format!(
        "{}check:\n  command: [cargo, test]\n{}",
        &text[..at],
        &text[end..]
    );
    let zlib = read("zlib-rs", &checked).expect("zlib-rs with a check");
    let checks: Vec<String> = plan(&zlib, &BASE)
        .check
        .iter()
        .map(ToString::to_string)
        .collect();
    let [check] = checks.as_slice() else {
        panic!("one check: {checks:?}");
    };
    assert!(
        check.starts_with("run in /source/") && check.ends_with(": cargo test"),
        "{check}"
    );
    assert!(lone.keyed(&zlib).expect("keyed").check().is_some());
}

/// Verifies: REQ-BUILD-702. Technique: metamorphic -- an output's licence,
/// its owner and group, each written alone, and its mode. Oracle: the
/// table of a key's parts -- no build reads who owns an output or its
/// licence, so neither builds the recipe again; its mode is installed.
#[test]
fn an_output_s_owner_and_licence_keep_the_key_and_its_mode_does_not() {
    let world = World::new();
    let key = |text: &str| {
        let recipe = read("xz", &format!("{text}{INPUTS}")).expect("a recipe");
        digests(&world.keyed(&recipe).expect("keyed")).0
    };
    let text = text_of("xz");
    let at = "    - file: /usr/lib/liblzma.so.5.8.5\n      mode: \"0644\"\n";
    assert!(text.contains(at), "xz installs its library");
    let with = |more: &str| text.replace(at, &format!("{at}{more}"));
    let kept = key(&text);
    assert_eq!(key(&with("      licence: MIT\n")), kept);
    assert_eq!(key(&with("      owner: root\n      group: adm\n")), kept);
    let moded = text.replace(
        at,
        "    - file: /usr/lib/liblzma.so.5.8.5\n      mode: \"0640\"\n",
    );
    assert_ne!(key(&moded), kept);
    // What a reviewer reads still says them.
    let recipe = read("xz", &with("      licence: MIT\n")).expect("a recipe");
    assert!(
        plan(&recipe, &BASE)
            .to_string()
            .contains("output runtime file /usr/lib/liblzma.so.5.8.5 0644 licence MIT\n")
    );
}

/// Verifies: REQ-BUILD-705. Technique: metamorphic -- the check's command
/// changed alone, and a recipe without one. Oracle: basebuildplan §3.1 --
/// the check has a key of its own; a test run never changes the artefact,
/// so a changed check runs again and rebuilds nothing.
#[test]
fn a_check_is_keyed_apart_from_the_build() {
    let world = World::new();
    let recipe = xz_with(INPUTS).expect("a recipe");
    let (key, check) = digests(&world.keyed(&recipe).expect("keyed"));
    let text = format!("{}{INPUTS}", text_of("xz"));
    assert!(text.contains("  command: [make, check]\n"));
    let verbose = read(
        "xz",
        &text.replace(
            "  command: [make, check]\n",
            "  command: [make, check, V=1]\n",
        ),
    )
    .expect("a recipe");
    let (same, other) = digests(&world.keyed(&verbose).expect("keyed"));
    assert_eq!(same, key);
    assert_ne!(other, check);
    let check = world.keyed(&recipe).expect("keyed");
    let parts: Vec<&str> = check
        .check()
        .expect("a check")
        .parts()
        .iter()
        .map(|part| part.name.as_str())
        .collect();
    assert_eq!(
        parts,
        [
            "build",
            "check",
            "environment",
            "input zlib-rs",
            "input expat"
        ]
    );
    assert_eq!(check.check().expect("a check").parts()[0].digest, key);
    // The plan's build is what the key holds; the check is printed after
    // it.
    let planned = plan(&recipe, &BASE);
    assert!(!planned.build_text().contains("make check"));
    assert!(
        planned
            .to_string()
            .ends_with("check: run in /source: make check\n"),
        "{planned}"
    );
    // A recipe that runs no check has no check's key.
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let brotli = read("brotli", &text_of("brotli")).expect("brotli");
    assert_eq!(plan(&brotli, &BASE).check, Vec::<Step>::new());
    assert!(lone.keyed(&brotli).expect("keyed").check().is_none());
}

/// Verifies: REQ-BUILD-702. Technique: metamorphic -- the recipe's file
/// written otherwise with the same value: a comment, its fields in another
/// order, a citation. Oracle: the invariant that a key is a function of
/// what the build reads, never of how its file is written.
#[test]
fn a_recipe_written_otherwise_with_the_same_value_keeps_its_key() {
    let world = World::new();
    let key = |text: &str| {
        *world
            .keyed(&read("xz", text).expect("a recipe"))
            .expect("keyed")
            .key()
            .digest()
    };
    let text = format!("{}{INPUTS}", text_of("xz"));
    let base = key(&text);
    assert_eq!(key(&format!("# A comment of no meaning.\n{text}")), base);
    assert_eq!(key(&format!("{INPUTS}{}", text_of("xz"))), base);
    assert_eq!(
        key(&text.replace(
            "verified_in: [configure.ac:1]",
            "verified_in: [configure.ac:9]"
        )),
        base
    );
    // The inputs in another order are another plan: what each build finds
    // first is the first place it looks.
    let swapped = format!(
        "{}inputs:\n  - run: expat\n    verified_in: [configure.ac:2]\n  - link: zlib-rs\n    \
         verified_in: [configure.ac:1]\n",
        text_of("xz")
    );
    assert_ne!(key(&swapped), base);
}

/// Verifies: REQ-BUILD-704. Technique: partition -- a recipe with inputs,
/// and one without, of each kind of build. Oracle: basebuildplan §3.2 --
/// each input at its own place, found through pkg-config's directories,
/// `CMake`'s prefixes and the compile and link lines, in the order the
/// recipe names them; and pkg-config and `CMake` look nowhere else, so
/// that an input a recipe forgets is not found in the environment (the
/// review of 02-recipekeys, finding 1).
#[test]
fn each_input_is_found_at_its_own_place() {
    let planned = plan(&xz_with(INPUTS).expect("a recipe"), &BASE);
    let variable = |name: &str| {
        planned
            .environment
            .iter()
            .find(|(each, _)| each == name)
            .map_or_else(String::new, |(_, value)| value.clone())
    };
    assert_eq!(
        variable("PKG_CONFIG_LIBDIR"),
        "/inputs/zlib-rs/usr/lib/pkgconfig:/inputs/zlib-rs/usr/share/pkgconfig:/inputs/expat/usr/\
         lib/pkgconfig:/inputs/expat/usr/share/pkgconfig"
    );
    assert_eq!(
        variable("CMAKE_PREFIX_PATH"),
        "/inputs/zlib-rs/usr:/inputs/expat/usr"
    );
    for compile in ["CFLAGS", "CXXFLAGS"] {
        assert!(
            variable(compile)
                .ends_with(" -I/inputs/zlib-rs/usr/include -I/inputs/expat/usr/include"),
            "{}",
            variable(compile)
        );
    }
    assert!(
        variable("LDFLAGS").ends_with(" -L/inputs/zlib-rs/usr/lib -L/inputs/expat/usr/lib"),
        "{}",
        variable("LDFLAGS")
    );
    assert!(
        planned
            .environment
            .iter()
            .all(|(name, _)| name != "PKG_CONFIG_PATH")
    );
    // Without inputs: no directory at all, the environment's none; with
    // them, the declared inputs' places alone.
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let alone = plan(&recipe, &BASE);
        let declared: Vec<String> = (recipe.inputs.iter())
            .map(|input| format!("/inputs/{}/", input.recipe))
            .collect();
        let searched: Vec<&str> = (alone.environment.iter())
            .filter(|(name, _)| name.starts_with("PKG_CONFIG"))
            .map(|(name, value)| {
                assert_eq!(name, "PKG_CONFIG_LIBDIR", "{}", recipe.name);
                value.as_str()
            })
            .collect();
        if declared.is_empty() {
            assert_eq!(searched, [""], "{}", recipe.name);
        } else {
            let places: Vec<&str> = searched.iter().flat_map(|value| value.split(':')).collect();
            assert!(
                places.iter().all(|place| declared
                    .iter()
                    .any(|input| place.starts_with(input.as_str()))),
                "{}: {places:?}",
                recipe.name
            );
        }
        let named_places = (alone.environment.iter())
            .flat_map(|(_, value)| value.match_indices("/inputs/").map(|(at, _)| &value[at..]));
        for named in named_places {
            assert!(
                declared
                    .iter()
                    .any(|input| named.starts_with(input.as_str())),
                "{}: {named}",
                recipe.name
            );
        }
        let cmake = alone
            .steps
            .iter()
            .map(ToString::to_string)
            .find(|step| step.contains(": cmake -S "));
        if let Some(configure) = cmake {
            assert!(
                configure.contains(" -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF"),
                "{configure}"
            );
        }
    }
}

/// The number of libraries pkg-config lists, run with `searched` -- the
/// `PKG_CONFIG*` variables a plan sets, or none -- and nothing else of
/// this process's environment but its `PATH`.
fn listed(searched: &[(String, String)]) -> usize {
    let out = atomos_testkit::run::cleared("pkg-config")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs(searched.iter().map(|(name, value)| (name, value)))
        .arg("--list-all")
        .output()
        .expect("pkg-config is installed; the mechanism stage checks for it");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).lines().count()
}

/// The `PKG_CONFIG*` variables of `recipe`'s plan.
fn searched_by(recipe: &Recipe) -> Vec<(String, String)> {
    (plan(recipe, &BASE).environment.into_iter())
        .filter(|(name, _)| name.starts_with("PKG_CONFIG"))
        .collect()
}

/// Verifies: REQ-BUILD-704. Technique: differential. Oracle: reference --
/// pkg-config itself, run with what each plan of the line sets: the
/// machine's own libraries, which pkg-config lists unasked, are found by
/// no recipe without inputs, nor by one whose inputs are not laid; while
/// adding the inputs' directories to the search (`PKG_CONFIG_PATH`), as
/// the plan did before, leaves every one of them found -- so a recipe that
/// forgets an input is not built against the environment's library (the
/// review of 02-recipekeys, finding 1).
#[test]
#[ignore = "an oracle: needs pkg-config, and the mechanism stage runs it"]
fn pkg_config_finds_no_library_but_the_inputs_a_plan_lays() {
    let own = listed(&[]);
    assert!(own > 0, "the machine's own libraries");
    assert_eq!(
        listed(&[(
            "PKG_CONFIG_PATH".to_owned(),
            "/inputs/zlib-rs/usr/lib/pkgconfig".to_owned()
        )]),
        own
    );
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let searched = searched_by(&recipe);
        assert_eq!(listed(&searched), 0, "{}: {searched:?}", recipe.name);
    }
    let with = searched_by(&xz_with(INPUTS).expect("a recipe"));
    assert_eq!(listed(&with), 0, "{with:?}");
}

/// Verifies: REQ-BUILD-706. Technique: state transition -- a key, then
/// each of its parts changed, and a part gone or new. Oracle: the
/// cioneworld addendum's form, "its input `toolchain` changed: <old> ->
/// <new>": each part that differs, by its name, with both digests.
#[test]
fn a_changed_key_names_each_part_that_changed_with_both_digests() {
    let recipe = xz_with(INPUTS).expect("a recipe");
    let world = World::new();
    let earlier = world.keyed(&recipe).expect("keyed");
    assert_eq!(earlier.key().changed(earlier.key()), Vec::<Change>::new());
    let mut moved = World::new();
    moved.inputs.get_mut("zlib-rs").expect("an input").interface = [11; 32];
    moved.protocol = [12; 32];
    let now = moved.keyed(&recipe).expect("keyed");
    let said: Vec<String> = now
        .key()
        .changed(earlier.key())
        .iter()
        .map(ToString::to_string)
        .collect();
    let part = |name: &str, keyed: &Keyed| {
        hex::encode(
            keyed
                .key()
                .parts()
                .iter()
                .find(|part| part.name == name)
                .expect("a part")
                .digest,
        )
    };
    assert_eq!(
        said,
        [
            format!(
                "its protocol changed: {} -> {}",
                part("protocol", &earlier),
                part("protocol", &now)
            ),
            format!(
                "its input `zlib-rs` changed: {} -> {}",
                part("input zlib-rs", &earlier),
                part("input zlib-rs", &now)
            ),
        ]
    );
    // An input gone, and one new: each said with none on its other side.
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let without = lone
        .keyed(&xz_with("").expect("the line's xz"))
        .expect("keyed");
    let said: Vec<String> = without
        .key()
        .changed(earlier.key())
        .iter()
        .filter(|change| change.part.starts_with("input"))
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [
            format!(
                "its input `zlib-rs` changed: {} -> none",
                part("input zlib-rs", &earlier)
            ),
            format!(
                "its input `expat` changed: {} -> none",
                part("input expat", &earlier)
            ),
        ]
    );
    let back: Vec<String> = earlier
        .key()
        .changed(without.key())
        .iter()
        .filter(|change| change.part == "input expat")
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        back,
        [format!(
            "its input `expat` changed: none -> {}",
            part("input expat", &earlier)
        )]
    );
}

/// Requirement: a kernel is built trusting the certificate its modules are
/// signed for, built into its trusted keys as the kernel's reproducible
/// signing has it -- so a kernel's key holds who issued that certificate
/// and its SHA-256, a kernel given none is not keyed, and no other recipe
/// reads it (the review of kernelline, finding 1, and the coordinator's
/// ruling on it: the release's ephemeral module certificate an input of
/// the recipe, roadmap M24.11 and M24.14; refused without it, a test's
/// certificate said as such). Technique: metamorphic -- the certificate
/// taken away, its digest changed, its issuer changed, each alone; the
/// same for a recipe of another kind. Oracle:
/// `Documentation/kbuild/reproducible-builds.rst:93-95@v7.3.10`.
#[test]
fn a_kernel_s_key_holds_the_module_certificate_and_none_is_refused() {
    let linux = atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "linux")
        .expect("the line's kernel");
    let world = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let key = |world: &World, recipe: &Recipe| digests(&world.keyed(recipe).expect("keyed")).0;
    let kernel = world
        .keyed(&linux)
        .expect("keyed with a test's certificate");
    assert!(
        kernel
            .key()
            .parts()
            .iter()
            .any(|part| part.name == "module certificate")
    );
    let without = World {
        module_certificate: None,
        ..world.clone()
    };
    let refused = without.keyed(&linux).expect_err("no certificate");
    assert!(
        matches!(&refused, Unkeyed::Uncertified { recipe } if recipe == "linux"),
        "{refused:?}"
    );
    assert!(atomos_error::said(&refused).contains("roadmap M24.11"));
    let with = |issued, sha256| World {
        module_certificate: Some(ModuleCertificate { issued, sha256 }),
        ..world.clone()
    };
    let base = key(&world, &linux);
    assert_ne!(key(&with(Issued::Test, [12; 32]), &linux), base);
    assert_ne!(key(&with(Issued::Release, [11; 32]), &linux), base);
    // No other recipe reads it.
    let xz = xz_with("").expect("the line's xz");
    assert_eq!(key(&without, &xz), key(&world, &xz));
    assert_eq!(key(&with(Issued::Release, [12; 32]), &xz), key(&world, &xz));
}
