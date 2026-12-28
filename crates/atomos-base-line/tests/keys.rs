// SPDX-License-Identifier: Apache-2.0

//! A recipe's typed inputs, its key, what its build is laid with -- its
//! inputs and theirs, its closure -- and what a changed key says: each held
//! to what its build reads and to nothing else (02-recipekeys;
//! basebuildplan §3.1; 00-oneinputroot).

use std::collections::{BTreeMap, BTreeSet};

use atomos_recipe::BASE;
use atomos_recipe::input::{Undeclared, Use};
use atomos_recipe::key::{
    Change, Compilers, Digests, Environment, Given, Issued, Keyed, ModuleCertificate, Tool,
    Unkeyed, closure,
};
use atomos_recipe::plan::{Against, MESON_MACHINE, plan, planned_against};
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
    root: [u8; 32],
    compilers: Compilers,
    recipes: Vec<Recipe>,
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
            root: [13; 32],
            compilers: Compilers {
                clang: [4; 32],
                rust: Some([6; 32]),
            },
            recipes: atomos_base_line::recipes().expect("the line's recipes"),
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
                root: Some(&self.root),
                compilers: &self.compilers,
                recipes: &self.recipes,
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
/// the recipe itself; and the line's `run` inputs are those its releases'
/// builds load.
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
    // The line's inputs a build loads: Mesa runs wayland-scanner and
    // mesa_clc, wayland-protocols runs wayland-scanner, and MPFR's
    // configure runs a program printing libgmp's version (the review of
    // 02-giacfamily, finding 1); and every meson recipe runs the line's
    // ninja (REQ-BUILD-783).
    let line = atomos_base_line::recipes().expect("the line");
    let loaded: Vec<(&str, &str)> = (line.iter())
        .flat_map(|each| {
            (each.inputs.iter())
                .filter(|input| input.used == Use::Run)
                .map(|input| (each.name.as_str(), input.recipe.as_str()))
        })
        .collect();
    assert_eq!(
        loaded,
        [
            ("dav1d", "ninja"),
            ("libdrm", "ninja"),
            ("libglvnd", "ninja"),
            ("libpsl", "ninja"),
            ("libva", "ninja"),
            ("mesa-clc", "ninja"),
            ("mesa", "wayland"),
            ("mesa", "mesa-clc"),
            ("mesa", "ninja"),
            ("mpfr", "gmp"),
            ("openh264", "ninja"),
            ("opus", "ninja"),
            ("systemd", "ninja"),
            ("wayland-protocols", "wayland"),
            ("wayland-protocols", "ninja"),
            ("wayland", "ninja")
        ]
    );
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

/// Verifies: REQ-BUILD-704. Technique: state transition -- an input not
/// built yet, then built, then one more given than its closure holds.
/// Oracle: the invariant that what is laid for a build is what its key
/// holds: each recipe of its closure, a `link` input where nothing runs,
/// and the compilers it is given -- no more, no fewer.
#[test]
fn a_build_is_laid_with_exactly_what_its_key_holds() {
    let recipe = xz_with(INPUTS).expect("a recipe");
    let mut world = World::new();
    let laid = world.keyed(&recipe).expect("keyed");
    // The run input at a place of its own, the linked one in the one root.
    let places: Vec<(&str, &str, [u8; 32])> = (laid.places().iter())
        .map(|place| (place.path.as_str(), place.recipe.as_str(), place.artefact))
        .collect();
    assert_eq!(places, [("/inputs/expat", "expat", [9; 32])]);
    let members: Vec<(&str, [u8; 32])> = (laid.closure().iter())
        .map(|member| (member.recipe.as_str(), member.artefact))
        .collect();
    assert_eq!(members, [("zlib-rs", [7; 32])]);
    assert_eq!(
        laid.tools(),
        [Tool {
            name: "llvm",
            path: "/opt/llvm",
            identity: [4; 32],
        }]
    );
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
            "root",
            "tool llvm",
            "input expat",
            "input zlib-rs",
        ],
        "each input in the order of their names"
    );
    // A cargo recipe is given Rust beside its C compiler.
    let zlib = atomos_base_line::recipes()
        .expect("the line")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "zlib-rs")
        .expect("zlib-rs");
    assert!(
        world.keyed(&zlib).is_err(),
        "zlib-rs reads no recipe, and two are given"
    );
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let laid = lone.keyed(&zlib).expect("keyed");
    let tools: Vec<(&str, &str)> = (laid.tools().iter())
        .map(|tool| (tool.name, tool.path))
        .collect();
    assert_eq!(tools, [("llvm", "/opt/llvm"), ("rust", "/opt/rust")]);
    // An input not built has no key yet; one given that is none of the
    // closure is refused, never laid unkeyed.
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

/// The digest of a keyed recipe's key.
fn digest(keyed: &Keyed) -> [u8; 32] {
    *keyed.key().digest()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-702. Requirement: a key holds of a `link` input
    /// its interface and of a `run` input all of it. Technique:
    /// metamorphic, each digest of each input changed alone. Oracle:
    /// basebuildplan §3.1 -- an input's code changed under the same
    /// interface rebuilds nothing that links against it; anything else
    /// changed rebuilds.
    #[test]
    fn a_linked_input_s_code_rebuilds_nothing_and_its_interface_rebuilds(
        output in any::<[u8; 32]>(),
        interface in any::<[u8; 32]>(),
    ) {
        let recipe = xz_with(INPUTS).expect("a recipe");
        let world = World::new();
        let key = digest(&world.keyed(&recipe).expect("keyed"));
        let changed = |name: &str, output: Option<[u8; 32]>, interface: Option<[u8; 32]>| {
            let mut world = World::new();
            let digests = world.inputs.get_mut(name).expect("an input");
            digests.output = output.unwrap_or(digests.output);
            digests.interface = interface.unwrap_or(digests.interface);
            digest(&world.keyed(&recipe).expect("keyed"))
        };
        // zlib-rs, linked: its code alone rebuilds nothing, its interface
        // rebuilds.
        prop_assert_eq!(changed("zlib-rs", Some(output), None), key);
        if interface != [8; 32] {
            prop_assert_ne!(changed("zlib-rs", None, Some(interface)), key);
        }
        // expat, run: all of it rebuilds; its interface alone is no part of
        // what a run input is keyed by.
        if output != [9; 32] {
            prop_assert_ne!(changed("expat", Some(output), None), key);
        }
        prop_assert_eq!(changed("expat", None, Some(interface)), key);
    }

    /// Verifies: REQ-BUILD-702. Requirement: everything outside the recipe
    /// that its build reads is in its key -- the code that carries a plan
    /// out, the environment and its description, the toolchain's root it is
    /// built against, the compiler it is given
    /// -- and a compiler it is not given is not. Technique: metamorphic,
    /// each changed alone. Oracle: the table of a key's parts (`atomos_recipe::key`).
    #[test]
    fn what_a_build_reads_of_its_world_is_in_its_key_and_nothing_else(
        changed in any::<[u8; 32]>(),
        which in 0..6_usize,
    ) {
        let recipe = xz_with(INPUTS).expect("a recipe");
        let world = World::new();
        let key = digest(&world.keyed(&recipe).expect("keyed"));
        let mut other = world.clone();
        let before = match which {
            0 => &mut other.protocol,
            1 => &mut other.environment.output,
            2 => &mut other.environment.description,
            3 => &mut other.compilers.clang,
            4 => &mut other.root,
            _ => other.compilers.rust.as_mut().expect("Rust's digest"),
        };
        let differs = *before != changed;
        *before = changed;
        let now = digest(&other.keyed(&recipe).expect("keyed"));
        // Rust builds nothing of xz, which Clang builds against the root.
        prop_assert_eq!(now != key, differs && which != 5);
    }
}

/// Verifies: REQ-BUILD-702 (buildspeed-r12-4). Requirement: a recipe built
/// by GCC is keyed by the environment its GCC is a package of, and by the
/// LLVM laid for it, never by a GCC laid beside it: GCC is never built or
/// fetched apart (D-20261227-0946; brief toolchaindebian, item 2).
/// Technique: metamorphic -- the official LLVM's identity and the
/// environment each changed alone, under GMP, which GCC builds. Oracle: the
/// table of a key's parts -- LLVM is laid in every build, whose debug
/// information its `llvm-objcopy` splits off, and so keys every build,
/// GCC's too; no compiler part keys GCC.
#[test]
fn a_recipe_gcc_builds_is_keyed_by_the_environment_and_the_llvm_laid_for_it() {
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let key = |world: &World| digest(&world.keyed(&gmp_of()).expect("keyed"));
    let gmp = gmp_of();
    assert!(
        matches!(gmp.compiler, atomos_recipe::compiler::Compiler::Gcc(_)),
        "GCC compiles gmp"
    );
    let parts: Vec<String> = (lone.keyed(&gmp).expect("keyed").key().parts().iter())
        .map(|part| part.name.clone())
        .filter(|name| name.starts_with("compiler") || name.starts_with("tool"))
        .collect();
    assert_eq!(parts, ["tool llvm"]);
    assert_eq!(key(&lone), key(&lone.clone()), "the same LLVM");
    let mut llvm = lone.clone();
    llvm.compilers.clang = [12; 32];
    assert_ne!(key(&lone), key(&llvm), "another LLVM");
    let mut environment = lone.clone();
    environment.environment.output = [13; 32];
    assert_ne!(key(&lone), key(&environment), "another environment");
}

/// Verifies: REQ-BUILD-702. Technique: metamorphic -- each recipe of
/// FFmpeg's closure changed alone, by the digest its laying reads and by
/// the other. Oracle: brief 00-oneinputroot -- the key names every recipe
/// of the closure, so a change of an input's input (libogg, which FFmpeg
/// reads through libvorbis) moves the key of the recipe at its top, and a
/// change a linked recipe's code alone makes rebuilds nothing.
#[test]
fn each_recipe_of_a_closure_changed_alone_moves_the_key_at_its_top() {
    let world = World::new();
    let ffmpeg = (world.recipes.iter())
        .find(|recipe| recipe.name.as_str() == "ffmpeg")
        .expect("the line's FFmpeg")
        .clone();
    let members: Vec<(String, Use)> = (closure(&ffmpeg, &world.recipes).expect("its closure"))
        .into_iter()
        .map(|(name, used)| (name.to_string(), used))
        .collect();
    assert!(
        members.iter().any(|(name, _)| name == "libogg") && ffmpeg.inputs.of("libogg").is_none(),
        "an input's input among them: {members:?}"
    );
    let world = World {
        inputs: (members.iter().zip(1_u8..))
            .map(|((name, _), at)| {
                let digests = Digests {
                    output: [at; 32],
                    interface: [at.wrapping_add(100); 32],
                };
                (name.clone(), digests)
            })
            .collect(),
        ..world
    };
    let key = digest(&world.keyed(&ffmpeg).expect("keyed"));
    for (name, used) in &members {
        let moved = |read: bool| {
            let mut moved = world.clone();
            let digests = moved.inputs.get_mut(name).expect("a recipe of the closure");
            let changed = if read == (*used == Use::Link) {
                &mut digests.interface
            } else {
                &mut digests.output
            };
            *changed = [0xff; 32];
            digest(&moved.keyed(&ffmpeg).expect("keyed"))
        };
        assert_ne!(moved(true), key, "{name}: what its laying reads");
        assert_eq!(moved(false), key, "{name}: what its laying does not read");
    }
}

/// The line's GMP, which GCC builds.
fn gmp_of() -> Recipe {
    read("gmp", &text_of("gmp")).expect("the line's gmp")
}
/// Verifies: REQ-BUILD-702. Technique: metamorphic -- Rust's release
/// changed alone, under a cargo build and under a C build. Oracle: the
/// table of a key's parts -- Rust is laid, and so keyed, where cargo builds
/// alone.
#[test]
fn rust_keys_a_cargo_build_alone() {
    let lone = World {
        inputs: BTreeMap::new(),
        ..World::new()
    };
    let mut other = lone.clone();
    other.compilers.rust = Some([11; 32]);
    let key = |world: &World, recipe: &Recipe| digest(&world.keyed(recipe).expect("keyed"));
    let zlib = read("zlib-rs", &text_of("zlib-rs")).expect("the line's zlib-rs");
    assert_ne!(key(&lone, &zlib), key(&other, &zlib));
    let xz = xz_with("").expect("the line's xz");
    assert_eq!(key(&lone, &xz), key(&other, &xz));
    // A line that holds no Rust release keys no cargo build: refused by
    // its name, never keyed by a stand-in; a C build is keyed as before.
    let mut unreleased = lone.clone();
    unreleased.compilers.rust = None;
    let refused = unreleased.keyed(&zlib).expect_err("no Rust release");
    assert_eq!(
        refused,
        Unkeyed::Unreleased {
            recipe: "zlib-rs".to_owned()
        }
    );
    assert_eq!(
        atomos_error::said(&refused),
        "zlib-rs: cargo builds it, and the line holds no official Rust release to lay at \
         /opt/rust: the line's Rust toolchain lays one (01-linerust)"
    );
    assert_eq!(key(&unreleased, &xz), key(&lone, &xz));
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
        digest(&world.keyed(&recipe).expect("keyed"))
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
    // The inputs in another order are the same root: each lies at the
    // paths it was built for, and nothing a build finds depends on the
    // order they are written in.
    let swapped = format!(
        "{}inputs:\n  - run: expat\n    verified_in: [configure.ac:2]\n  - link: zlib-rs\n    \
         verified_in: [configure.ac:1]\n",
        text_of("xz")
    );
    assert_eq!(key(&swapped), base);
}

/// Verifies: REQ-BUILD-704. Requirement: a recipe another recipe names as
/// an input lays no libtool archive, which would give every program linked
/// against it with libtool a run path of the input's place
/// (docs/build/recipes.md, "Its inputs"; `more` was given libmagic's on a
/// build VM, 2026-12-30). Technique: every input of the line's recipes.
/// Oracle: libtool's own warning, "library ... was moved", and the run path
/// readelf read.
#[test]
fn a_recipe_another_is_built_from_lays_no_libtool_archive() {
    let recipes = atomos_base_line::recipes().expect("the line's recipes");
    let inputs: std::collections::BTreeSet<String> = (recipes.iter())
        .flat_map(|recipe| recipe.inputs.iter().map(|input| input.recipe.to_string()))
        .collect();
    let mut left_out = 0;
    for recipe in recipes
        .iter()
        .filter(|recipe| inputs.contains(recipe.name.as_str()))
    {
        let laid = (recipe.outputs.runtime.iter()).chain(recipe.outputs.development.iter());
        for output in laid {
            let path = output.path.to_string();
            assert!(!libtool_archive(&path), "{}: {path}", recipe.name);
        }
        left_out += (recipe.outputs.left_out.iter())
            .filter(|left| libtool_archive(&left.path.to_string()))
            .count();
    }
    // The archives the line's inputs install: libcap-ng's two, libmagic's,
    // libogg's, libtheora's three, libvorbis' three, gsl's two, curl's,
    // expat's, gmp's, kvazaar's, lame's, libffi's, mpfi's and mpfr's, and
    // util-linux's five.
    assert_eq!(left_out, 25);
}

/// Whether `path` names a libtool archive, by its extension.
fn libtool_archive(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "la")
}

/// Verifies: REQ-BUILD-704. Technique: example -- the line's util-linux,
/// whose four `link` inputs lie in its one root, and readline, whose
/// library needs ncurses's in turn, laid in the one root of what links
/// readline. Oracle: brief 00-oneinputroot and the coordinator's ruling of
/// 2027-01-01 on its lay: a recipe's `link` inputs and theirs lie at the
/// paths they were built for, below the toolchain's root; and GNU ld's
/// manual on `-rpath-link`: a library a shared input needs is looked for
/// along it, never along `-L` (util-linux's configure found no readline
/// without it, atomos-build19, 2026-12-30).
#[test]
fn the_line_s_inputs_and_theirs_are_found_in_the_one_root() {
    let recipes = atomos_base_line::recipes().expect("the line's recipes");
    let named = |name: &str| {
        (recipes.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .expect("the line's recipe")
    };
    let laid = |name: &str| -> BTreeSet<String> {
        (closure(named(name), &recipes)
            .expect("a closure")
            .into_iter())
        .filter(|(_, used)| *used == Use::Link)
        .map(|(each, _)| each.to_string())
        .collect()
    };
    let util_linux = laid("util-linux");
    for input in ["ncurses", "libcap-ng", "readline", "libmagic"] {
        assert!(util_linux.contains(input), "{input}: {util_linux:?}");
    }
    // readline's own input, ncurses, lies in the one root of a build that
    // links readline alone.
    let readline = laid("readline");
    assert!(readline.contains("ncurses"), "{readline:?}");
    let planned = plan(named("util-linux"), &BASE);
    assert!(
        planned.environment.contains(&(
            "PKG_CONFIG_LIBDIR".to_owned(),
            "/sysroot/usr/lib/pkgconfig:/sysroot/usr/share/pkgconfig".to_owned()
        )),
        "{:?}",
        planned.environment
    );
    // Where GNU ld looks for libtinfow, which libreadline needs: the one
    // root's libraries, and no input's place.
    for name in ["util-linux", "readline"] {
        let planned = plan(named(name), &BASE);
        assert!(
            (planned.environment.iter()).any(|(variable, value)| variable == "LDFLAGS"
                && value.ends_with(" -Wl,-rpath-link=/sysroot/usr/lib")
                && !value.contains("/inputs/")),
            "{name}: {:?}",
            planned.environment
        );
    }
}

/// Verifies: REQ-BUILD-704. Technique: partition -- every recipe of the
/// line whose plan has a link line, with inputs and without. Oracle:
/// the interdiff review of oneinputroot, decision 2 (a): GNU ld looks
/// for what a library it links needs in the directories `-rpath-link`
/// names before its own list (`ld.so.conf`'s directories, the
/// environment's multiarch one among them), so the link line names the
/// line's libraries there, below the toolchain's root where its closure
/// lies -- once, after the profile's own flags, the root's and the run
/// inputs' places -- where libselinux's utilities linked the
/// environment's `libpcre2-8.so.0` without it; and a switch held to the
/// link line a build's record keeps is held to that line, LAME's, whose
/// build refused itself otherwise on atomos-build8 (2026-12-31).
#[test]
fn the_linker_looks_for_a_library_s_needs_in_the_line_s_libraries() {
    let wanted = format!(
        "{}{}{}",
        atomos_recipe::plan::RPATH_LINK,
        atomos_recipe::plan::ROOT,
        BASE.layout.libraries
    );
    assert_eq!(wanted, "-Wl,-rpath-link=/sysroot/usr/lib");
    let (mut linked, mut held_to_it) = (BTreeSet::new(), BTreeSet::new());
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let planned = plan(&recipe, &BASE);
        let Some((_, line)) = (planned.environment.iter()).find(|(name, _)| name == "LDFLAGS")
        else {
            continue;
        };
        let words: Vec<&str> = line.split(' ').collect();
        let named: Vec<usize> = (words.iter().enumerate())
            .filter(|(_, word)| **word == wanted)
            .map(|(at, _)| at)
            .collect();
        assert_eq!(named.len(), 1, "{}: {line}", recipe.name);
        // The profile's own link flags come first, then the toolchain's
        // root's and each run input's place: every word before it is one
        // of them.
        let mut profile: Vec<String> = (BASE.profile.applied(recipe.language(), &recipe.profile))
            .into_iter()
            .filter(|(phase, _)| *phase == atomos_recipe::profile::Phase::Link)
            .flat_map(|(_, setting)| setting.split(' ').map(str::to_owned).collect::<Vec<_>>())
            .collect();
        profile.extend(atomos_recipe::plan::against_the_root(&recipe, &BASE).link);
        profile.extend(
            (recipe.inputs.iter())
                .filter(|input| input.used == Use::Run)
                .flat_map(|input| {
                    let libraries = format!("/inputs/{}/usr/lib", input.recipe);
                    [
                        format!("-L{libraries}"),
                        format!("-Wl,-rpath-link,{libraries}"),
                    ]
                }),
        );
        assert!(
            (words.iter().take_while(|word| **word != wanted))
                .all(|word| profile.iter().any(|flag| flag == word)),
            "{}: {line}",
            recipe.name
        );
        // A switch held to the link line its record keeps is held to the
        // whole of the plan it was measured by, a part's against its
        // environment, whose line libraries lie at `/usr/lib` (LAME's
        // `--disable-hardening`, held by FFmpeg's sysroot component).
        let part = planned_against(&recipe, &BASE, Against::Environment);
        let part_line = (part.environment.iter())
            .find(|(name, _)| name == "LDFLAGS")
            .map(|(_, line)| line.as_str());
        for switch in recipe.build.switches() {
            if let Ok(held) = switch.held()
                && held.key.ends_with("LDFLAGS")
            {
                assert_eq!(
                    held.value.as_deref(),
                    part_line,
                    "{}: {}",
                    recipe.name,
                    held.switch
                );
                assert!(
                    part_line.is_some_and(|line| line.ends_with(" -Wl,-rpath-link=/usr/lib")),
                    "{}: {part_line:?}",
                    recipe.name
                );
                held_to_it.insert(recipe.name.to_string());
            }
        }
        linked.insert(recipe.name.to_string());
    }
    assert!(linked.contains("libselinux"), "{linked:?}");
    assert!(held_to_it.contains("lame"), "{held_to_it:?}");
}

/// Verifies: REQ-BUILD-704. Technique: partition -- a recipe with a `link`
/// input, a `run` input, both and none, of each kind of build, placed
/// against the toolchain's root and against its environment. Oracle: brief
/// 00-oneinputroot: a recipe's `link` inputs and theirs lie at the paths
/// they were built for, the line's layout, over the root it is compiled
/// against, found where pkg-config's and `CMake`'s own files say they are --
/// pkg-config in the line's two directories and `CMake` under the line's
/// prefix, below the toolchain's root where it is compiled against it, and
/// nowhere else, so that an input a recipe forgets is not found in the
/// environment (the review of 02-recipekeys, finding 1) -- and the
/// coordinator's ruling of 2027-01-01 on its lay on cut 8: a `run` input
/// at its own place, named by that path.
#[test]
fn inputs_are_found_where_the_line_lays_them() {
    let recipe = xz_with(INPUTS).expect("a recipe");
    let variable = |planned: &atomos_recipe::plan::Plan, name: &str| {
        (planned.environment.iter())
            .find(|(each, _)| each == name)
            .map(|(_, value)| value.clone())
    };
    let rooted = plan(&recipe, &BASE);
    assert_eq!(
        variable(&rooted, "PKG_CONFIG_LIBDIR").as_deref(),
        Some(
            "/sysroot/usr/lib/pkgconfig:/sysroot/usr/share/pkgconfig:\
             /inputs/expat/usr/lib/pkgconfig:/inputs/expat/usr/share/pkgconfig"
        )
    );
    assert_eq!(
        variable(&rooted, "PKG_CONFIG_SYSROOT_DIR").as_deref(),
        Some("/sysroot")
    );
    assert_eq!(
        variable(&rooted, "CMAKE_PREFIX_PATH").as_deref(),
        Some("/sysroot/usr:/inputs/expat/usr")
    );
    let alone = planned_against(&recipe, &BASE, Against::Environment);
    assert_eq!(
        variable(&alone, "PKG_CONFIG_LIBDIR").as_deref(),
        Some(
            "/usr/lib/pkgconfig:/usr/share/pkgconfig:\
             /inputs/expat/usr/lib/pkgconfig:/inputs/expat/usr/share/pkgconfig"
        )
    );
    assert_eq!(variable(&alone, "PKG_CONFIG_SYSROOT_DIR"), None);
    // A `link` input moves no compile line; a `run` input's place is named
    // on each.
    let none = plan(&xz_with("").expect("the line's xz"), &BASE);
    let linked = plan(
        &xz_with("inputs:\n  - link: zlib-rs\n    verified_in: [configure.ac:1]\n")
            .expect("a recipe"),
        &BASE,
    );
    for compile in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
        assert_eq!(
            variable(&linked, compile),
            variable(&none, compile),
            "{compile}: no link input moves it"
        );
        // A `run` input's libraries where the linker looks for a library
        // the link names (-L), and for one such a library needs in turn
        // (-rpath-link).
        let named = variable(&rooted, compile).expect("the variable");
        let place = if compile == "LDFLAGS" {
            " -L/inputs/expat/usr/lib -Wl,-rpath-link,/inputs/expat/usr/lib"
        } else {
            " -I/inputs/expat/usr/include"
        };
        assert!(named.contains(place), "{compile}: {named}");
    }
    assert!(
        rooted
            .environment
            .iter()
            .all(|(name, _)| name != "PKG_CONFIG_PATH")
    );
    // Every recipe of the line: without inputs no directory at all, the
    // environment's none; with them the one root's, below the toolchain's
    // root, and each run input's place -- and no variable names a place of
    // an input it does not declare, and every meson plan writes its
    // machine file.
    let mut mesons = 0;
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        if searched_where_laid(&recipe) {
            mesons += 1;
        }
    }
    assert_ne!(mesons, 0, "the line has meson recipes");
}

/// Whether `recipe`'s plan against the toolchain's root searches its `link`
/// inputs' one root below it and each `run` input's place, and nowhere
/// else, no variable naming the place of an input it does not declare
/// ([`inputs_are_found_where_the_line_lays_them`]); and, for a meson
/// build, whether its setup is given the machine file that turns `CMake`'s
/// system paths off: whether it is one.
fn searched_where_laid(recipe: &atomos_recipe::Recipe) -> bool {
    let planned = plan(recipe, &BASE);
    let searched: Vec<(&str, &str)> = (planned.environment.iter())
        .filter(|(name, _)| name.starts_with("PKG_CONFIG") || name == "CMAKE_PREFIX_PATH")
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let link = (recipe.inputs.iter()).any(|input| input.used == Use::Link);
    let places: Vec<String> = (recipe.inputs.iter())
        .filter(|input| input.used == Use::Run)
        .map(|input| format!("/inputs/{}", input.recipe))
        .collect();
    let roots: Vec<String> = (link.then(|| "/sysroot".to_owned()).into_iter())
        .chain(places.iter().cloned())
        .collect();
    let libdir: Vec<String> = (roots.iter())
        .flat_map(|at| {
            [
                format!("{at}/usr/lib/pkgconfig"),
                format!("{at}/usr/share/pkgconfig"),
            ]
        })
        .collect();
    let libdir = libdir.join(":");
    let mut wanted = vec![("PKG_CONFIG_LIBDIR", libdir.as_str())];
    if link {
        wanted.push(("PKG_CONFIG_SYSROOT_DIR", "/sysroot"));
    }
    let prefixes: Vec<String> = (roots.iter()).map(|at| format!("{at}/usr")).collect();
    let prefixes = prefixes.join(":");
    if !roots.is_empty() {
        wanted.push(("CMAKE_PREFIX_PATH", prefixes.as_str()));
    }
    assert_eq!(searched, wanted, "{}", recipe.name);
    let cmake = (planned.steps.iter())
        .map(ToString::to_string)
        .find(|step| step.contains(": cmake -S "));
    if let Some(configure) = cmake {
        assert!(
            configure.contains(" -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF"),
            "{}: {configure}",
            recipe.name
        );
    }
    let declared: Vec<String> = (recipe.inputs.iter())
        .map(|input| input.recipe.to_string())
        .collect();
    assert_eq!(
        undeclared(&planned.environment, &declared),
        Vec::<String>::new(),
        "{}",
        recipe.name
    );
    // Meson's `CMake` fallback is held the same way: its machine file
    // turns the system's paths off in the toolchain file meson hands
    // `CMake`, and the setup is given it (the coordinator's ruling of
    // 2026-12-28 on the glib block; on a build VM a dependency `zlib` asked
    // of `CMake` was found at the host's `/usr` without it, and not with
    // it).
    let steps: Vec<String> = planned.steps.iter().map(ToString::to_string).collect();
    let Some(setup) = steps.iter().find(|step| step.contains(": meson setup ")) else {
        return false;
    };
    assert!(
        setup.contains(&format!(" --native-file={MESON_MACHINE} ")),
        "{setup}"
    );
    assert!(
        steps.contains(&format!(
            "write {MESON_MACHINE}:\n    [cmake]\n    \
             CMAKE_FIND_USE_CMAKE_SYSTEM_PATH = 'OFF'"
        )),
        "{}: {steps:?}",
        recipe.name
    );
    true
}

/// Verifies: REQ-BUILD-704. Requirement (the coordinator's ruling of
/// 2027-01-01 on oneinputroot's lay on cut 8, (a)): no file of a `run`
/// input's closure is found through the one root -- neither the input nor
/// any recipe it reads in turn, by any way, is of a build's closure unless a
/// `link` way of the build reaches it too. Technique: an independent walk
/// over every recipe of the line. Oracle: the recipes' declared inputs.
#[test]
fn nothing_a_run_input_reads_lies_in_the_one_root() {
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let inputs_of = |name: &str, used: Option<Use>| -> Vec<String> {
        (line.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .map_or_else(Vec::new, |recipe| {
                (recipe.inputs.iter())
                    .filter(|input| used.is_none_or(|used| input.used == used))
                    .map(|input| input.recipe.to_string())
                    .collect()
            })
    };
    // Every recipe reached from `from`, through `used` ways alone or any.
    let reached_from = |from: Vec<String>, used: Option<Use>| -> BTreeSet<String> {
        let (mut reached, mut walk) = (BTreeSet::new(), from);
        while let Some(next) = walk.pop() {
            if reached.insert(next.clone()) {
                walk.extend(inputs_of(&next, used));
            }
        }
        reached
    };
    let mut apart = 0;
    for recipe in &line {
        let name = recipe.name.as_str();
        let linked = reached_from(inputs_of(name, Some(Use::Link)), Some(Use::Link));
        let ran = reached_from(inputs_of(name, Some(Use::Run)), None);
        let closure = closure(recipe, &line).expect("a closure");
        for read in ran.difference(&linked) {
            assert!(
                !(closure.iter()).any(|(each, used)| each.as_str() == read && *used == Use::Link),
                "{name}: {read}, read by a run input alone, is of its one root"
            );
            apart += 1;
        }
    }
    assert!(apart > 0, "a run input reads what no link way reaches");
}

/// Verifies: REQ-BUILD-704. Technique: partition -- an input's inputs
/// reached through `link` inputs alone, through a `run` input, through
/// both, an input of no recipe, and inputs that reach the recipe again.
/// Oracle: brief 00-oneinputroot -- a build is laid with its `link` inputs
/// and, in turn, theirs, each once, never with itself -- and the
/// coordinator's ruling of 2027-01-01 on its lay on cut 8: a `run` input is
/// laid at a place of its own, and nothing it reads in turn is of the
/// closure.
#[test]
fn a_build_s_closure_is_its_inputs_and_theirs_each_laid_as_it_is_reached() {
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let named = |name: &str| {
        (line.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let reached = |recipe: &Recipe| -> Vec<(String, Use)> {
        (closure(recipe, &line).expect("a closure").into_iter())
            .map(|(name, used)| (name.to_string(), used))
            .collect()
    };
    // FFmpeg links libvorbis, which links libogg; libva links libdrm.
    let ffmpeg = reached(named("ffmpeg"));
    for (name, used) in [
        ("libogg", Use::Link),
        ("libvorbis", Use::Link),
        ("libdrm", Use::Link),
        ("libva", Use::Link),
    ] {
        assert!(
            ffmpeg.contains(&(name.to_owned(), used)),
            "{name}: {ffmpeg:?}"
        );
    }
    let mut ordered: Vec<&str> = ffmpeg.iter().map(|(name, _)| name.as_str()).collect();
    let listed = ordered.clone();
    ordered.sort_unstable();
    ordered.dedup();
    assert_eq!(ordered, listed, "each once, in the order of their names");
    // Mesa runs wayland-scanner, which links expat and libffi, and mesa_clc,
    // built from SPIRV-Tools, which reads SPIRV-Headers: each run input at
    // its place, and nothing it reads of the closure. Mesa links expat
    // itself, so expat is of the closure too.
    let mesa = reached(named("mesa"));
    for (name, used) in [
        ("wayland", Use::Run),
        ("mesa-clc", Use::Run),
        ("ninja", Use::Run),
        ("expat", Use::Link),
        ("libdrm", Use::Link),
    ] {
        assert!(mesa.contains(&(name.to_owned(), used)), "{name}: {mesa:?}");
    }
    for name in ["libffi", "spirv-headers", "spirv-tools"] {
        assert!(
            !mesa.iter().any(|(reached, _)| reached == name),
            "{name}, read by a run input alone: {mesa:?}"
        );
    }
    assert!(
        !mesa.contains(&("wayland".to_owned(), Use::Link)),
        "wayland-protocols' run input is not walked: {mesa:?}"
    );
    assert_eq!(reached(named("zlib-rs")), [], "a recipe of no input");
    let unknown = xz_with("inputs:\n  - link: nonesuch\n    verified_in: [configure.ac:1]\n")
        .expect("a recipe");
    assert_eq!(
        closure(&unknown, &line),
        Err(Unkeyed::Unknown {
            recipe: "xz".to_owned(),
            input: "nonesuch".to_owned(),
        })
    );
    assert_eq!(
        atomos_error::said(&closure(&unknown, &line).expect_err("unknown")),
        "xz: nonesuch, an input of its closure, is no recipe of the line"
    );
    let input =
        |name: &str| format!("inputs:\n  - link: {name}\n    verified_in: [configure.ac:1]\n");
    let xz = xz_with(&input("zstd")).expect("xz on zstd");
    let zstd = read("zstd", &format!("{}{}", text_of("zstd"), input("xz"))).expect("zstd on xz");
    let cyclic: Vec<Recipe> = (line.iter())
        .filter(|each| !["xz", "zstd"].contains(&each.name.as_str()))
        .cloned()
        .chain([xz.clone(), zstd])
        .collect();
    assert_eq!(closure(&xz, &cyclic), Err(Unkeyed::Cycle("xz".to_owned())));
    assert_eq!(
        atomos_error::said(&closure(&xz, &cyclic).expect_err("a cycle")),
        "xz: its inputs, in turn, reach it again; a recipe is built from what was built before it"
    );
}

/// Each place of an input that a variable of `environment` names,
/// `/inputs/<recipe>`, of a recipe not among `declared`: the variable's
/// name and the recipe's.
fn undeclared(environment: &[(String, String)], declared: &[String]) -> Vec<String> {
    (environment.iter())
        .flat_map(|(name, value)| {
            (value.split("/inputs/").skip(1))
                .filter_map(|after| after.split(['/', ':', ' ']).next())
                .filter(|input| !declared.iter().any(|each| each == input))
                .map(move |input| format!("{name}: {input}"))
        })
        .collect()
}

/// Verifies: REQ-BUILD-704 -- a plan's variable that names the place of an
/// input the recipe does not declare is found, wherever in its value, so
/// that no build is shown an input its key does not hold. Technique:
/// breakers, one per way a variable names a place. Oracle: the places as
/// the plan writes them.
#[test]
fn a_place_of_an_undeclared_input_is_found() {
    let declared = ["pcre2".to_owned()];
    let environment = [
        (
            "PKG_CONFIG_LIBDIR".to_owned(),
            "/inputs/pcre2/usr/lib/pkgconfig:/inputs/expat/usr/lib/pkgconfig".to_owned(),
        ),
        (
            "CFLAGS".to_owned(),
            "-O2 -I/inputs/zlib-rs/usr/include".to_owned(),
        ),
        (
            "CMAKE_PREFIX_PATH".to_owned(),
            "/inputs/pcre2/usr".to_owned(),
        ),
    ];
    assert_eq!(
        undeclared(&environment, &declared),
        ["PKG_CONFIG_LIBDIR: expat", "CFLAGS: zlib-rs"]
    );
    assert_eq!(
        undeclared(&environment[2..], &declared),
        Vec::<String>::new()
    );
}

/// The number of libraries pkg-config lists, run with `searched` -- the
/// `PKG_CONFIG*` variables a plan sets, or none -- and nothing else of
/// this process's environment but its `PATH`.
fn listed(searched: &[(String, String)]) -> BTreeSet<String> {
    let out = atomos_testkit::run::cleared("pkg-config")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs(searched.iter().map(|(name, value)| (name, value)))
        .arg("--list-all")
        .output()
        .expect("pkg-config is installed; the mechanism stage checks for it");
    assert!(out.status.success(), "{out:?}");
    (String::from_utf8_lossy(&out.stdout).lines())
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// The packages of the `.pc` files in `directories`, by their files'
/// names: what pkg-config reads there.
fn packages_in(directories: &[&str]) -> BTreeSet<String> {
    (directories.iter())
        .filter_map(|directory| std::fs::read_dir(directory).ok())
        .flatten()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.strip_suffix(".pc").map(str::to_owned)
        })
        .collect()
}

/// The `PKG_CONFIG*` variables of `recipe`'s plan as a part of the line
/// builds it, against its environment: its closure laid over this machine's
/// root, as over a build environment's.
fn searched_by(recipe: &Recipe) -> Vec<(String, String)> {
    (planned_against(recipe, &BASE, Against::Environment)
        .environment
        .into_iter())
    .filter(|(name, _)| name.starts_with("PKG_CONFIG"))
    .collect()
}

/// Verifies: REQ-BUILD-704. Technique: differential. Oracle: reference --
/// pkg-config itself, run with what each plan of the line sets: no recipe
/// without inputs finds any library, and one with inputs finds exactly the
/// packages of the line's two directories, where its `link` inputs and
/// theirs lie as a part of the line lays them over its environment -- on
/// this machine, its own of those two -- and none of the machine's
/// other directories, which pkg-config lists unasked; while adding a
/// directory to the search (`PKG_CONFIG_PATH`) leaves every one of those
/// found, and lists a package planted in one of its own -- so a recipe that forgets an input is not built against the
/// environment's library (the review of 02-recipekeys, finding 1), the
/// environment holding nothing in the line's two (`atomos_engine::line`).
#[test]
#[ignore = "an oracle: needs pkg-config, and the mechanism stage runs it"]
fn pkg_config_finds_no_library_but_in_the_line_s_directories() {
    let own = listed(&[]);
    assert!(!own.is_empty(), "the machine's own libraries");
    assert_eq!(
        listed(&[(
            "PKG_CONFIG_PATH".to_owned(),
            "/usr/lib/pkgconfig".to_owned()
        )]),
        own
    );
    // The listing sees a package wherever pkg-config is pointed: one planted
    // in a directory of its own is listed beside the machine's.
    let planted = tempfile::tempdir().expect("a directory");
    std::fs::write(
        planted.path().join("atomos-planted.pc"),
        "Name: atomos-planted\nDescription: planted\nVersion: 1\n",
    )
    .expect("a package");
    let with_planted = listed(&[(
        "PKG_CONFIG_PATH".to_owned(),
        planted.path().display().to_string(),
    )]);
    assert!(with_planted.contains("atomos-planted"), "{with_planted:?}");
    assert!(!own.contains("atomos-planted"));
    let line = packages_in(&["/usr/lib/pkgconfig", "/usr/share/pkgconfig"]);
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let searched = searched_by(&recipe);
        let found = listed(&searched);
        // A `run` input's place is none of this machine's: what lies there
        // is found by nothing here.
        if (recipe.inputs.iter()).any(|input| input.used == Use::Link) {
            assert_eq!(found, line, "{}: {searched:?}", recipe.name);
        } else {
            assert_eq!(found, BTreeSet::new(), "{}: {searched:?}", recipe.name);
        }
    }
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
        atomos_hexadecimal::encode(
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
                "its input `expat` changed: {} -> none",
                part("input expat", &earlier)
            ),
            format!(
                "its input `zlib-rs` changed: {} -> none",
                part("input zlib-rs", &earlier)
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
/// `Documentation/kbuild/reproducible-builds.rst:93-95@v7.3.11`.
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
    let key = |world: &World, recipe: &Recipe| digest(&world.keyed(recipe).expect("keyed"));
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
