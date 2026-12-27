// SPDX-License-Identifier: Apache-2.0

//! The base line's recipes across atomos-recipe's modules: the line's own data
//! files, the golden of their plans, the key's and the compile line's
//! properties, the plans of each build system's kind, a recipe that
//! contradicts itself, and what the recipes' plans made, read back.

use std::fmt::Write as _;

use atomos_recipe::BASE;
use atomos_recipe::compiler::Compiler;
use atomos_recipe::effective::Format;
use atomos_recipe::key::{Compilers, Digests, Environment, Given, Issued, ModuleCertificate};
use atomos_recipe::plan::{Plan, Step, plan};
use atomos_recipe::profile::{BuildProfile, Language, Measurement, PROFILE, Setting};
use atomos_recipe::reason::Reason;
use atomos_recipe::value::{Moment, Version};
use atomos_recipe::{Line, Recipe, Refused, read};
use atomos_testkit::golden;
use proptest::prelude::*;

/// The line's Go recipe planned, and a Go recipe that contradicts itself.
#[path = "recipes/go.rs"]
mod go;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The certificate a kernel's key is given here: a test's, trusted by no
/// product kernel.
const TEST_CERTIFICATE: ModuleCertificate = ModuleCertificate {
    issued: Issued::Test,
    sha256: [9; 32],
};

fn recipe(name: &str) -> Recipe {
    atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == name)
        .expect("the recipe")
}

/// Requirement: the base line is exactly its data files, each a recipe
/// named by its file -- an image's or the toolchain's, every one read in
/// the one form of the format (the coordinator's ruling on recipekinds2,
/// 2026-12-25) -- whose keys, tag objects and kernel configurations the
/// line carries, a configuration as data read at build time, each named
/// by a recipe (brief: "Port three recipes"; M24.18's core libraries
/// since; kernelline: the configuration taken once as data). Technique:
/// reading the repository's own data.
/// Oracle: the directory listing, and each configuration's SHA-256 as its
/// recipe pins it.
#[test]
fn the_line_is_its_data_files_each_a_recipe_whose_keys_it_carries() {
    let data = std::path::Path::new(HERE).join("data");
    let listed = |place: &str| {
        let mut listed: Vec<String> = std::fs::read_dir(data.join(place))
            .expect("the place")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        listed.sort();
        listed
    };
    let [recipes, finished, keys, tags] = atomos_base_line::files();
    let compiled_recipes = recipes.len();
    for (place, compiled) in [
        ("recipes", recipes),
        ("finished", finished),
        ("keys", keys),
        ("tags", tags),
    ] {
        assert_eq!(compiled, listed(place), "data/{place}");
    }
    let mut configurations = Vec::new();
    // Every recipe of the line, an image's and the toolchain's, read by the
    // one reader in the one form of the recipe format.
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    assert_eq!(recipes.len(), compiled_recipes);
    for recipe in &recipes {
        // A project that signs nothing names no key; every key named is
        // carried.
        if let Some(key) = recipe.source.authentication.key() {
            assert!(
                atomos_base_line::key(key.file.as_str()).is_some(),
                "{}",
                key.file
            );
        }
        if let atomos_recipe::source::Authentication::Tag(tag) = &recipe.source.authentication {
            assert!(
                atomos_base_line::tag(tag.file.as_str()).is_some(),
                "{}",
                tag.file
            );
        }
        // A kernel's configuration is carried with the SHA-256 it pins.
        if let atomos_recipe::system::Build::Kernel(kernel) = &recipe.build {
            atomos_base_line::configuration(&data, recipe)
                .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
            configurations.push(kernel.configuration().file.to_string());
        }
    }
    configurations.sort();
    configurations.dedup();
    assert_eq!(
        configurations,
        listed(atomos_base_line::CONFIGURATIONS),
        "data/configurations: each named by a recipe"
    );
    assert!(
        atomos_base_line::key("nothing.asc").is_none()
            && atomos_base_line::tag("nothing.tag").is_none()
    );
    let finished = atomos_base_line::finished().expect("the line's finished releases");
    assert_eq!(finished.len(), 3);
    for release in &finished {
        if let Some(key) = release.source.authentication.key() {
            assert!(
                atomos_base_line::key(key.file.as_str()).is_some(),
                "{}",
                key.file
            );
        }
    }
    assert!(
        atomos_base_line::key("nothing.asc").is_none()
            && atomos_base_line::tag("nothing.tag").is_none()
    );
}

/// Requirement: linux-firmware comes from its signed release, the tar its
/// maintainer signs; Intel's microcode and SOF, which nobody signs, are
/// pinned by atomos's checksum, said so; SOF lays Intel's signed firmware
/// alone, and the microcode Intel's one directory for every processor
/// (brief: "linux-firmware from its signed tag (`.tar.sign`)", "Intel
/// microcode pinned by SHA-256", "SOF from sof-bin pinned by SHA-256,
/// `intel-signed` only"); each is dated by its project's own record (brief
/// kernelfirmware2). Technique: reading the line's own data, a path of
/// each kind. Oracle: the releases' archives as measured on a build VM
/// (docs/measurements/0365), and the projects' records as read on
/// 2026-12-25 (docs/build/recipes.md).
#[test]
fn the_finished_releases_lay_what_their_projects_sign_or_say() {
    use atomos_recipe::finished::{Lays, Licensing};
    use atomos_recipe::source::{Authentication, Signed};
    let finished = atomos_base_line::finished().expect("the line's finished releases");
    let release = |name: &str| {
        finished
            .iter()
            .find(|release| release.name.as_str() == name)
            .expect("the release")
    };
    // Each release's moment as its project's own record says it: the
    // signature over linux-firmware's tar, and the GitHub releases'
    // publication of the two nobody signs (brief kernelfirmware2, item 2;
    // docs/build/recipes.md, "Finished releases").
    for (name, released) in [
        ("intel-microcode", "2026-11-10T17:00:14Z"),
        ("linux-firmware", "2026-11-24T21:19:46Z"),
        ("sof-bin", "2026-10-07T16:10:52Z"),
    ] {
        assert_eq!(release(name).released.to_string(), released, "{name}");
    }
    let firmware = release("linux-firmware");
    assert!(matches!(
        firmware.source.authentication,
        Authentication::Signature {
            over: Signed::Decompressed,
            ..
        }
    ));
    assert!(matches!(firmware.licence, Licensing::Whence(_)));
    assert!(
        matches!(&firmware.lays, Lays::Whence(whence) if whence.to.to_string() == "/usr/lib/firmware")
    );
    assert_eq!(
        firmware.laid("linux-firmware-20261124/iwlwifi-so-a0-gf-a0-89.ucode"),
        None
    );
    let microcode = release("intel-microcode");
    let sof = release("sof-bin");
    for unsigned in [microcode, sof] {
        assert!(matches!(
            &unsigned.source.authentication,
            Authentication::Unsigned { reason, .. } if !reason.is_empty()
        ));
    }
    let top = microcode.directory.as_str();
    for (path, laid) in [
        (
            "intel-ucode/06-ba-03",
            Some("/usr/lib/firmware/intel-ucode/06-ba-03"),
        ),
        ("intel-ucode-with-caveats/06-4f-01", None),
        ("license", None),
    ] {
        assert_eq!(
            microcode.laid(&format!("{top}/{path}")).as_deref(),
            laid,
            "{path}"
        );
    }
    let top = sof.directory.as_str();
    for (path, laid) in [
        (
            "sof/sof-tgl.ri",
            Some("/usr/lib/firmware/intel/sof/sof-tgl.ri"),
        ),
        (
            "sof-ipc4/tgl/intel-signed/sof-tgl.ri",
            Some("/usr/lib/firmware/intel/sof-ipc4/tgl/intel-signed/sof-tgl.ri"),
        ),
        ("sof-ace-tplg", Some("/usr/lib/firmware/intel/sof-ace-tplg")),
        ("sof-ipc4/tgl/community/sof-tgl.ri", None),
        ("sof-ipc4-lib/mtl/community", None),
        ("sof/sof-tgl.ldc", None),
        ("tools/sof-logger", None),
        ("install.sh", None),
    ] {
        assert_eq!(
            sof.laid(&format!("{top}/{path}")).as_deref(),
            laid,
            "{path}"
        );
    }
    assert_eq!(
        sof.text_laid("LICENCE.Intel"),
        "/usr/share/doc/sof-bin/LICENCE.Intel"
    );
}

/// Requirement: a reviewer reads every command and variable a recipe's
/// build runs with before it runs, and every switch with its citation, its
/// reason and what of the build's record it is held to (brief: "a golden of
/// the three recipes' plans"; recipeeffective, items 1 and 2). Technique:
/// golden file, blessed with `ATOMOS_BLESS=1`. Oracle: the reviewed file --
/// each switch held to its citation and its reason by eye.
#[test]
fn the_plans_of_the_line_are_the_reviewed_ones() {
    let mut text = String::new();
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let _ = writeln!(
            text,
            "== {} {} ({}, {} build)",
            recipe.name,
            recipe.version,
            recipe.tag,
            recipe.build.kind(),
        );
        text.push_str(&tuning(&recipe));
        let format = Format::of(&recipe.build).expect("every image recipe's record is read");
        for switch in recipe.build.switches() {
            let cited: Vec<String> = switch
                .verified_in()
                .iter()
                .map(|citation| citation.at(recipe.tag.as_str()))
                .collect();
            let mut held = match switch.held() {
                Ok(requested) => format!("held: {}", requested.said(format)),
                Err(unheld) => format!("not held: {}", atomos_error::said(unheld)),
            };
            if let Some(module) = switch.module() {
                let _ = write!(held, "; {}", module.said(format));
            }
            if let Some(derived) = switch.derived() {
                let _ = write!(held, " -- {derived}");
            }
            let _ = writeln!(
                text,
                "switch {} -- {} -- {} -- {held}",
                switch.spelled(),
                cited.join(" "),
                switch.reason().at(recipe.tag.as_str()),
            );
        }
        text.push_str(&plan(&recipe, &BASE).to_string());
    }
    // The toolchain's recipes are planned by their passes (the toolchain's
    // golden); their tuning rows are read here.
    for recipe in atomos_base_line::toolchain_recipes().expect("the toolchain's recipes") {
        let _ = writeln!(
            text,
            "== {} {} ({}, the toolchain's)",
            recipe.name, recipe.version, recipe.tag
        );
        text.push_str(&tuning(&recipe));
    }
    golden::held(
        std::path::Path::new(HERE).join("tests/fixtures/plans/plans.txt"),
        &text,
    );
}

/// A recipe's tuning row (M24.55), and the flags of its project's release
/// where its build system has no option for them, as the golden of the
/// line's plans prints them.
fn tuning(recipe: &Recipe) -> String {
    let mut text = String::new();
    if let Some(kept) = &recipe.profile.kept {
        let _ = writeln!(text, "tuning: kept -- {kept}");
    } else {
        let departures: Vec<String> = recipe
            .profile
            .departures
            .iter()
            .map(|departure| {
                let removed = departure
                    .remove
                    .as_ref()
                    .map_or(String::new(), |setting| format!("remove {setting} "));
                let added = departure
                    .add
                    .as_ref()
                    .map_or(String::new(), |setting| format!("add {setting} "));
                format!("{removed}{added}by measurement {}", departure.measurement)
            })
            .chain(measured_switches(recipe).map(|(switch, measurement)| {
                format!("switch {switch} by measurement {measurement}")
            }))
            .collect();
        let _ = writeln!(text, "tuning: departs -- {}", departures.join("; "));
    }
    if let Some(release) = &recipe.profile.release {
        let flags: Vec<&str> = release.flags.iter().map(Setting::as_str).collect();
        let cited: Vec<String> = release
            .verified_in
            .iter()
            .map(|citation| citation.at(recipe.tag.as_str()))
            .collect();
        let _ = writeln!(
            text,
            "release flags {} -- {}",
            flags.join(" "),
            cited.join(" ")
        );
    }
    text
}

/// Each switch of `recipe` a measurement chose, spelled, with its
/// measurement.
fn measured_switches(recipe: &Recipe) -> impl Iterator<Item = (&str, Measurement)> {
    recipe
        .build
        .switches()
        .iter()
        .filter_map(|switch| match switch.reason() {
            Reason::Measurement(measurement) => Some((switch.spelled(), *measurement)),
            _ => None,
        })
}

/// Requirement: `read_recipe`'s seeds are the line's own recipes and
/// finished releases, so that
/// the fuzzer starts from what the reader must take (CONTRIBUTING §7: a
/// fuzz target for every parser). Technique: the corpus held to the data,
/// blessed with `ATOMOS_BLESS=1`. Oracle: the data files.
#[test]
fn the_fuzz_target_s_seeds_are_the_line_s_recipes() {
    let corpus = std::path::Path::new(HERE).join("../../fuzz/corpus/read_recipe");
    let [recipes, finished, ..] = atomos_base_line::files();
    for (place, files) in [("recipes", recipes), ("finished", finished)] {
        for file in files {
            let text = std::fs::read_to_string(
                std::path::Path::new(HERE)
                    .join("data")
                    .join(place)
                    .join(&file),
            )
            .expect("the file");
            golden::held(corpus.join(&file), &text);
        }
    }
}

/// The inputs of a key that the tests change one at a time.
/// The data file `recipe` was read from.
fn file_of(recipe: &Recipe) -> String {
    std::fs::read_to_string(
        std::path::Path::new(HERE)
            .join("data/recipes")
            .join(format!("{}.yaml", recipe.name)),
    )
    .expect("the recipe's file")
}

/// Each switch of a recipe's text as the lines it spans, `[from, to)`:
/// from a line `      - ` under `    switches:` to the next such line or
/// the end of the list.
fn switch_blocks(text: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(list) = lines.iter().position(|line| *line == "    switches:") else {
        return Vec::new();
    };
    let end = (list + 1..lines.len())
        .find(|&at| !lines[at].starts_with("      "))
        .unwrap_or(lines.len());
    let starts: Vec<usize> = (list + 1..end)
        .filter(|&at| lines[at].starts_with("      - "))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(index, &from)| (from, starts.get(index + 1).copied().unwrap_or(end)))
        .collect()
}

/// An artefact of each of `recipe`'s inputs, each its own fixed digests:
/// exactly what its key is given.
fn built_inputs(recipe: &Recipe) -> std::collections::BTreeMap<String, Digests> {
    recipe
        .inputs
        .iter()
        .zip(1u8..)
        .map(|(input, at)| {
            (
                input.recipe.to_string(),
                Digests {
                    output: [at; 32],
                    interface: [at.wrapping_add(100); 32],
                },
            )
        })
        .collect()
}

/// The digest of `recipe`'s key in `line`, built in an environment whose
/// output digest is `environment` by code that carries a plan out at
/// `protocol`, from no input.
fn key(recipe: &Recipe, line: &Line, environment: &[u8; 32], protocol: &[u8; 32]) -> [u8; 32] {
    let environment = Environment {
        output: *environment,
        description: [0; 32],
    };
    let compilers = Compilers {
        clang: [1; 32],
        gcc: [2; 32],
        rust: [3; 32],
    };
    let inputs = built_inputs(recipe);
    let given = Given {
        protocol,
        environment: &environment,
        compilers: &compilers,
        inputs: &inputs,
        module_certificate: Some(&TEST_CERTIFICATE),
    };
    *recipe.keyed(line, &given).expect("keyed").key().digest()
}

/// The key of `recipe` in the line, with fixed environments, compilers and
/// protocol.
fn keys(recipe: &Recipe) -> [u8; 32] {
    let environment = Environment {
        output: [0; 32],
        description: [0; 32],
    };
    let compilers = Compilers {
        clang: [1; 32],
        gcc: [2; 32],
        rust: [3; 32],
    };
    let inputs = built_inputs(recipe);
    let given = Given {
        protocol: &[0; 32],
        environment: &environment,
        compilers: &compilers,
        inputs: &inputs,
        module_certificate: Some(&TEST_CERTIFICATE),
    };
    *recipe.keyed(&BASE, &given).expect("keyed").key().digest()
}

/// A profile other than the line's in one setting.
const OTHER_PROFILE: BuildProfile = BuildProfile {
    compile: &["-O3"],
    ..PROFILE
};

/// Verifies: REQ-BUILD-702. Requirement: each recipe of the line has a
/// key of its own, the same each time and another for other code that
/// carries a plan out (decision 0056: "the engine's code that ran it").
/// Technique: examples of the line's own recipes, beside the property
/// test, which the coverage stage does not run. Oracle: equality.
#[test]
fn the_line_s_keys_are_each_recipe_s_own_and_stable() {
    let keys: Vec<[u8; 32]> = atomos_base_line::recipes()
        .expect("the line's recipes")
        .iter()
        .map(|recipe| {
            let kept = key(recipe, &BASE, &[0; 32], &[0; 32]);
            assert_eq!(kept, key(recipe, &BASE, &[0; 32], &[0; 32]));
            assert_ne!(kept, key(recipe, &BASE, &[0; 32], &[1; 32]));
            kept
        })
        .collect();
    let distinct: std::collections::BTreeSet<&[u8; 32]> = keys.iter().collect();
    assert_eq!(distinct.len(), keys.len(), "two recipes share a key");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-702. Requirement: a recipe's key changes with
    /// every input -- source, switch, environment, baseline, build
    /// profile, the code that carries a plan out (brief) -- and with
    /// nothing that makes no other bytes: the watch, a citation, the
    /// licence, a switch's reason (recipeeffective, item 1).
    /// Technique: property, each input changed alone. Oracle: the
    /// invariant that a key names everything its result is made of
    /// (decision 0056).
    #[test]
    fn a_recipe_s_key_changes_with_every_input(
        environment in any::<[u8; 32]>(),
        other_environment in any::<[u8; 32]>(),
        protocol in any::<[u8; 32]>(),
        other_protocol in any::<[u8; 32]>(),
        which in 0..64_usize,
        flip in 0..32_usize,
        drop_switch in 0..16_usize,
    ) {
        let line = atomos_base_line::recipes().expect("the line");
        let recipe = line[which % line.len()].clone();
        let base = key(&recipe, &BASE, &environment, &protocol);
        prop_assert_eq!(base, key(&recipe, &BASE, &environment, &protocol), "a function");
        if other_environment != environment {
            prop_assert_ne!(base, key(&recipe, &BASE, &other_environment, &protocol));
        }
        if other_protocol != protocol {
            prop_assert_ne!(base, key(&recipe, &BASE, &environment, &other_protocol));
        }
        let atomos_recipe::source::Pin::File { sha256, size } = &recipe.source.pin else {
            panic!("the line's releases are pinned by their files: {:?}", recipe.source.pin);
        };
        let mut digest = *sha256.bytes();
        digest[flip] ^= 1;
        let mut source = recipe.clone();
        source.source.pin = atomos_recipe::source::Pin::File {
            sha256: atomos_recipe::value::Sha256::try_from(hex::encode(digest)).expect("a digest"),
            size: *size,
        };
        prop_assert_ne!(base, key(&source, &BASE, &environment, &protocol));
        let mut sized = recipe.clone();
        sized.source.pin = atomos_recipe::source::Pin::File {
            sha256: *sha256,
            size: size + 1,
        };
        prop_assert_ne!(base, key(&sized, &BASE, &environment, &protocol));
        let mut renamed = recipe.clone();
        renamed.name = atomos_recipe::value::Name::try_from("renamed".to_owned()).expect("a name");
        prop_assert_ne!(base, key(&renamed, &BASE, &environment, &protocol));
        let written = file_of(&recipe);
        // A crate a cargo build compiles, by its pin, as written.
        if let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build {
            let pinned = hex::encode(cargo.crates()[0].sha256.bytes());
            let mut digest = *cargo.crates()[0].sha256.bytes();
            digest[flip] ^= 1;
            let repinned = written.replacen(&pinned, &hex::encode(digest), 1);
            prop_assert_ne!(&repinned, &written);
            let repinned = read(recipe.name.as_str(), &repinned).expect("a recipe");
            prop_assert_ne!(base, key(&repinned, &BASE, &environment, &protocol));
        }
        // A switch dropped from the recipe as written, where it sets one --
        // any but a Go build's cgo, which every Go build says.
        let blocks: Vec<(usize, usize)> = switch_blocks(&written)
            .into_iter()
            .filter(|&(from, _)| written.lines().nth(from) != Some("      - enable: cgo"))
            .collect();
        if !blocks.is_empty() {
            let (from, to) = blocks[drop_switch % blocks.len()];
            let lines: Vec<&str> = written.lines().collect();
            let dropped = [&lines[..from], &lines[to..]].concat().join("\n") + "\n";
            let switched = read(recipe.name.as_str(), &dropped).expect("a recipe");
            prop_assert_ne!(base, key(&switched, &BASE, &environment, &protocol));
        }
        // The baseline is framed into every key as its word; with one level
        // decided (decision 0301) there is no second value to vary it by.
        let other = Line { profile: OTHER_PROFILE, ..BASE };
        prop_assert_ne!(base, key(&recipe, &other, &environment, &protocol));
        // What makes no other bytes keeps the key: the watch, citations,
        // the licence.
        let mut unmade = recipe.clone();
        unmade.watch.fixes_in = atomos_recipe::watch::Cadence::Major;
        unmade.licence.verified_in = atomos_recipe::value::Citations::try_from(vec![
            atomos_recipe::value::Citation::try_from("COPYING:1".to_owned()).expect("a citation"),
        ])
        .expect("citations");
        unmade.licence.expression =
            atomos_recipe::value::Licence::try_from("MIT".to_owned()).expect("a licence");
        prop_assert_eq!(base, key(&unmade, &BASE, &environment, &protocol));
        // A switch's reason is the review's text, not the build's: a
        // changed reason rebuilds nothing (brief recipeeffective, item 1).
        let reasoned: String = written
            .lines()
            .map(|line| {
                // A switch's reason, not an unsigned source's.
                if line.starts_with("        reason: ") {
                    "        reason: {open: D-20261223-0640}\n".to_owned()
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        prop_assert_eq!(reasoned != written, !blocks.is_empty());
        let reasoned = read(recipe.name.as_str(), &reasoned).expect("a recipe");
        prop_assert_eq!(base, key(&reasoned, &BASE, &environment, &protocol));
    }

    /// Requirement: every recipe's compile line carries the baseline, its
    /// project's release flags and the default profile plus exactly its
    /// declared departures (brief; decision 0300, point 10). Technique:
    /// property over random departures and constraints. Oracle: the line's
    /// baseline and profile and the recipe's release flags, read apart from
    /// the plan.
    #[test]
    fn every_compile_line_is_the_baseline_the_release_and_the_profile_with_exactly_its_departures(
        removed in proptest::collection::btree_set(0..=PROFILE.compile.len() + PROFILE.link.len(), 0..4),
        // A constraint takes away only the common part's (index 1 on), never
        // the release's own flag.
        constrained in proptest::collection::btree_set(1..=PROFILE.compile.len() + PROFILE.link.len(), 0..3),
        added in proptest::collection::btree_set(0..4_usize, 0..4),
    ) {
        // A departure that removes the release's level puts another (`-O3`)
        // in its place; the refusals of both are the breakers'.
        let mut added = added;
        if removed.contains(&0) {
            added.insert(0);
        }
        // The project's release flag first, then the profile's.
        let release = "-O2";
        let defaults: Vec<&str> = std::iter::once(release).chain(PROFILE.settings(Language::C)).collect();
        let constrained: Vec<usize> = constrained.difference(&removed).copied().collect();
        let extra = ["-O3", "-flto=auto", "-Wl,-z,nodlopen", "-fno-strict-overflow"];
        let mut profile = format!("  release:\n    flags: [{release}]\n    verified_in: [configure:1]\n");
        if removed.is_empty() && added.is_empty() {
            profile.push_str("  kept: none measured\n  departures: []\n");
        } else {
            profile.push_str("  departures:\n");
        }
        for at in &removed {
            let _ = writeln!(profile, "    - remove: \"{}\"\n      measurement: 1", defaults[*at]);
        }
        for at in &added {
            let _ = writeln!(profile, "    - add: \"{}\"\n      measurement: 2", extra[*at]);
        }
        if constrained.is_empty() {
            profile.push_str("  constraints: []\n");
        } else {
            profile.push_str("  constraints:\n");
        }
        for at in &constrained {
            let _ = writeln!(profile, "    - remove: \"{}\"\n      verified_in: [configure.ac:1]",
                defaults[*at]
            );
        }
        let text = reprofiled(include_str!("../data/recipes/util-linux-libraries.yaml"), &profile);
        let recipe = read("util-linux-libraries", &text).expect("a recipe");
        let line = BASE;
        let planned = plan(&recipe, &line);
        let variable = |name: &str| {
            planned
                .environment
                .iter()
                .find(|(of, _)| of == name)
                .map(|(_, value)| value.split(' ').map(str::to_owned).collect::<Vec<_>>())
                .expect("the variable")
        };
        let stays = |at: usize| !removed.contains(&at) && !constrained.contains(&at);
        let adds: Vec<&str> = added.iter().map(|at| extra[*at]).collect();
        let link_flag = |setting: &&str| setting.starts_with("-Wl,") || *setting == "-pie";
        let mut compile = vec![format!("-march={}", BASE.baseline.word())];
        compile.extend(defaults.iter().enumerate().filter(|(at, flag)| stays(*at) && !link_flag(flag)).map(|(_, flag)| (*flag).to_owned()));
        compile.extend(adds.iter().filter(|flag| !link_flag(flag)).map(|flag| (*flag).to_owned()));
        prop_assert_eq!(variable("CFLAGS"), compile.clone());
        prop_assert_eq!(variable("CXXFLAGS"), compile);
        let mut link: Vec<String> = defaults.iter().enumerate().filter(|(at, flag)| stays(*at) && link_flag(flag)).map(|(_, flag)| (*flag).to_owned()).collect();
        link.extend(adds.iter().filter(|flag| link_flag(flag)).map(|flag| (*flag).to_owned()));
        if link.is_empty() {
            prop_assert_eq!(variable("LDFLAGS"), vec![String::new()]);
        } else {
            prop_assert_eq!(variable("LDFLAGS"), link);
        }
    }
}

/// Requirement: the line's Mesa builds the drivers of the hardware atomos
/// supports and no other, for Wayland alone, without LLVM and without a
/// software rasteriser, and makes its internal shaders with the mesa-clc
/// recipe's tools, which ship nothing (D-20261223-0556: graphics before
/// about 2014 left out; D-20261227-1051: no NVIDIA graphics in 1.0, so no
/// NVK, no Gallium nouveau and no zink, which draws on no other hardware
/// atomos supports; D-20261226-1715-2: no processor rendering in anything
/// atomos ships; Q-301: Wayland only). Technique: example of the line's
/// own recipes. Oracle: those decisions' words, as the drivers Mesa 26.3.3
/// names them (meson.options:82-95, 191-202): the exact lists, and no
/// output of a driver they leave out.
#[test]
fn mesa_builds_the_supported_hardware_s_drivers_for_wayland_without_llvm() {
    let mesa = recipe("mesa");
    let spelled: Vec<&str> = mesa
        .build
        .switches()
        .iter()
        .map(atomos_recipe::system::Switch::spelled)
        .collect();
    let drivers: Vec<&str> = spelled
        .iter()
        .copied()
        .filter(|switch| switch.contains("-drivers="))
        .collect();
    assert_eq!(
        drivers,
        [
            "-Dgallium-drivers=iris,radeonsi,virgl",
            "-Dvulkan-drivers=intel,amd"
        ]
    );
    let left_out: Vec<String> = (mesa.outputs.runtime.iter())
        .map(|output| output.path.to_string())
        .filter(|path| path.contains("nouveau") || path.contains("zink"))
        .collect();
    assert_eq!(left_out, Vec::<String>::new());
    for wanted in [
        "-Dplatforms=wayland",
        "-Dllvm=disabled",
        "-Damd-use-llvm=false",
        "-Dmesa-clc=system",
        "-Dglx=disabled",
    ] {
        assert!(spelled.contains(&wanted), "{wanted}");
    }
    let run: Vec<&str> = mesa
        .inputs
        .iter()
        .filter(|input| input.used == atomos_recipe::input::Use::Run)
        .map(|input| input.recipe.as_str())
        .collect();
    assert_eq!(run, ["wayland", "mesa-clc"]);
    let clc = recipe("mesa-clc");
    assert_eq!(clc.source, mesa.source, "the same release");
    assert!(clc.outputs.runtime.is_empty(), "a build tool ships nothing");
}

/// Requirement: the line's Mesa builds the video codecs that play without
/// the proprietary consent and no codec of a patent pool, each named --
/// AV1 and VP9 by Q-650 (c) and D-20261222-2338, knowingly with Sisvel's
/// claims, and JPEG -- while every codec of a pool waits for the owner
/// with Q-650, MPEG-2 with it (the coordinator's ruling of 2026-12-27 on
/// mesarecipe's review). Technique: example of the line's own recipe, and
/// error guessing -- Mesa's default `all_free`, which brings MPEG-2.
/// Oracle: those words, as Mesa 26.3.3 names its codecs
/// (meson.build:457-458): the exact list, and none of its patent list.
#[test]
fn mesa_builds_the_codecs_outside_a_patent_pool_each_named() {
    let mesa = recipe("mesa");
    let codecs: Vec<&str> = (mesa.build.switches().iter())
        .map(atomos_recipe::system::Switch::spelled)
        .filter_map(|switch| switch.strip_prefix("-Dvideo-codecs="))
        .collect();
    assert_eq!(codecs, ["av1dec,av1enc,vp9dec,jpegdec"]);
    let named: Vec<&str> = codecs.iter().flat_map(|list| list.split(',')).collect();
    for left_out in [
        "all",
        "all_free",
        "mpeg12dec",
        "vc1dec",
        "h264dec",
        "h264enc",
        "h265dec",
        "h265enc",
    ] {
        assert!(!named.contains(&left_out), "{left_out}");
    }
}

/// Requirement: a release its project signs is taken by that signature,
/// never as unsigned (brief: signatures checked; mesarecipe's review,
/// finding 1). Technique: example of the line's own recipe, libva, whose
/// signing key's first self-signature had expired before the release was
/// signed. Oracle: the key's renewal, self-signed on 2025-12-23 and lasting
/// to 2028-12-23 (keyserver.ubuntu.com, 2026-12-28), under which gpg
/// verified `libva-2.24.1.tar.bz2.asc` good and valid; the pin is the
/// SHA-256 of its primary key packet, whose version-4 fingerprint is
/// 421E5C3C1148E3DB9372378E8B99990502A81421.
#[test]
fn libva_is_taken_by_its_project_s_signature() {
    let libva = recipe("libva");
    match &libva.source.authentication {
        atomos_recipe::source::Authentication::Signature { key, .. } => assert_eq!(
            (key.file.as_str(), key.sha256.to_string()),
            (
                "libva.asc",
                "0da2aff5c76bec79ff637247bf7db938d23533be9d056d5e924074f43a061df0".to_owned()
            )
        ),
        other => panic!("libva is not taken by its signature: {other:?}"),
    }
}

/// Requirement: no write-and-execute path ships without a user -- the
/// dispatch's entry points are not patched at run time, which only a
/// vendor library that registers patch callbacks asks for (mesarecipe's
/// review, finding 4). Technique: example of the line's own recipe, and
/// error guessing -- the release's own default turns patching on.
/// Oracle: Mesa, the one vendor, whose `__egl_Main` sets no patch callbacks
/// (src/egl/main/eglglvnd.c:83-101@mesa-26.3.3), and libglvnd's option
/// (meson_options.txt:87-91@v1.7.1).
#[test]
fn libglvnd_patches_no_entry_point_and_keeps_its_assembly_stubs() {
    let libglvnd = recipe("libglvnd");
    let spelled: Vec<&str> = (libglvnd.build.switches().iter())
        .map(atomos_recipe::system::Switch::spelled)
        .collect();
    assert!(
        spelled.contains(&"-Dentrypoint-patching=disabled"),
        "{spelled:?}"
    );
    assert!(spelled.contains(&"-Dasm=enabled"), "{spelled:?}");
}

/// Requirement: no recipe of Mesa's chain builds its project's own suite
/// where the release has a switch for it, and none runs it, which a recipe
/// cannot ask for (M24.91) -- foreign projects' own test suites are neither
/// built nor run (D-20261225-0414-8; the coordinator's r93 note,
/// 2026-12-28). Technique: every recipe of the chain, and error guessing --
/// each switched-off suite is its release's default. Oracle: the releases'
/// own options, read at their pinned tags
/// (libdrm's, Wayland's and wayland-protocols' `tests`, the Khronos
/// headers' `*_ENABLE_TESTS`, Mesa's `build-tests` off by its default).
#[test]
fn mesa_s_chain_neither_builds_nor_runs_a_foreign_suite() {
    let chain = [
        "elfutils",
        "libdrm",
        "libglvnd",
        "libva",
        "mesa",
        "mesa-clc",
        "spirv-headers",
        "spirv-llvm-translator",
        "spirv-tools",
        "vulkan-headers",
        "vulkan-loader",
        "wayland",
        "wayland-protocols",
    ];
    let mut spelled = Vec::new();
    for name in chain {
        let recipe = recipe(name);
        spelled.extend(
            (recipe.build.switches().iter())
                .map(|switch| format!("{name} {}", switch.spelled()))
                .filter(|switch| switch.to_lowercase().contains("test")),
        );
    }
    assert_eq!(
        spelled,
        [
            "libdrm -Dtests=false",
            "spirv-headers -DSPIRV_HEADERS_ENABLE_TESTS=OFF",
            "vulkan-headers -DVULKAN_HEADERS_ENABLE_TESTS=OFF",
            "wayland -Dtests=false",
            "wayland-protocols -Dtests=false",
        ]
    );
}

/// Requirement: a cargo recipe builds with the workspace's release profile
/// and the line's baseline as rustc names it, and links its C library with
/// the profile's link flags (brief). Technique: example of the line's own
/// cargo recipe. Oracle: the release profile and `-C target-cpu`.
#[test]
fn a_cargo_recipe_builds_with_the_release_profile_and_the_baseline() {
    let planned = plan(&recipe("zlib-rs"), &BASE);
    let variables: Vec<String> = planned
        .environment
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let mut wanted: Vec<String> = PROFILE
        .rust
        .iter()
        .map(|setting| {
            let (key, value) = setting.split_once('=').expect("key=value");
            format!(
                "CARGO_PROFILE_RELEASE_{}={value}",
                key.replace('-', "_").to_uppercase()
            )
        })
        .collect();
    wanted.push(format!("RUSTFLAGS=-C target-cpu={}", BASE.baseline.word()));
    // Its release's moment first, as every recipe's, then its build
    // scripts' C by its compiler and pkg-config's directories (none, as
    // it has no input), before cargo's own profile.
    let mut compiled = vec![
        format!("SOURCE_DATE_EPOCH={}", recipe("zlib-rs").released.seconds()),
        "CC=clang".to_owned(),
        "CXX=clang++".to_owned(),
        "PKG_CONFIG_LIBDIR=".to_owned(),
    ];
    compiled.extend(wanted);
    assert_eq!(variables, compiled);
    let linked = planned
        .steps
        .iter()
        .find_map(|step| match step {
            // Linked by its compiler, which the plan names.
            Step::Run { command, .. } if command[0] == "clang" => Some(command.clone()),
            _ => None,
        })
        .expect("the library's link");
    for flag in PROFILE.link {
        assert!(linked.iter().any(|word| word == flag), "{flag}");
    }
    assert!(linked.contains(&"-Wl,-soname,libz.so.1".to_owned()));
    // Its crate fetched from crates.io by name and version.
    let atomos_recipe::system::Build::Cargo(cargo) = &recipe("zlib-rs").build else {
        panic!("a cargo recipe");
    };
    assert_eq!(
        cargo.crates()[0].url(),
        "https://static.crates.io/crates/libc/libc-0.2.172.crate"
    );
}

/// Requirement: a C library made by cargo is linked from the static archive
/// of the package's library whatever crate types its manifest declares,
/// and with its symbols' version script only where the project has one
/// (M24.18: libbz2-rs declares a `cdylib` alone, and bzip2 versions no
/// symbol). Technique: the line's two cargo libraries, one of each.
/// Oracle: cargo's `rustc --crate-type` (cargo 1.64) and GNU ld's options.
#[test]
fn a_cargo_library_is_linked_from_its_static_archive_with_its_script_where_it_has_one() {
    for (name, soname, script) in [
        (
            "zlib-rs",
            "libz.so.1",
            Some("libz-rs-sys-cdylib/include/zlib.map"),
        ),
        ("libbz2-rs", "libbz2.so.1.0", None),
    ] {
        let planned = plan(&recipe(name), &BASE);
        let runs: Vec<&Vec<String>> = planned
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Run { command, .. } => Some(command),
                _ => None,
            })
            .collect();
        assert_eq!(
            runs[0][..6],
            [
                "cargo",
                "rustc",
                "--release",
                "--lib",
                "--crate-type",
                "staticlib"
            ],
            "{name}"
        );
        let linked = runs[1];
        assert_eq!(linked[0], "clang", "{name}");
        assert!(linked.contains(&format!("-Wl,-soname,{soname}")), "{name}");
        let scripted: Vec<&String> = linked
            .iter()
            .filter(|word| {
                word.starts_with("-Wl,--version-script=") || *word == "-Wl,--undefined-version"
            })
            .collect();
        match script {
            Some(script) => assert_eq!(
                scripted,
                [
                    &format!("-Wl,--version-script=/source/{script}"),
                    "-Wl,--undefined-version"
                ],
                "{name}"
            ),
            None => assert!(scripted.is_empty(), "{name}: {scripted:?}"),
        }
    }
}

/// Requirement: a cargo recipe without a C library to link is cargo's
/// build alone, its default features off where it disables them (the
/// module's table: `default` only, `--no-default-features`). Technique:
/// the line's cargo recipe varied. Oracle: cargo's own options.
#[test]
fn a_cargo_recipe_without_a_library_is_cargo_s_build_alone() {
    let text = include_str!("../data/recipes/zlib-rs.yaml")
        .replace("      - enable: gz\n", "      - disable: default\n")
        .replace(
            "    library:\n      archive: libz_rs.a\n      soname: libz.so.1\n      version_script: libz-rs-sys-cdylib/include/zlib.map\n      verified_in: [libz-rs-sys-cdylib/README.md:152-174]\n",
            "",
        );
    let planned = plan(&read("zlib-rs", &text).expect("a recipe"), &BASE);
    let runs: Vec<&Vec<String>> = planned
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Run { command, .. } => Some(command),
            _ => None,
        })
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(
        runs[0].contains(&"--no-default-features".to_owned()),
        "{runs:?}"
    );
    assert!(!runs[0].contains(&"--features".to_owned()), "{runs:?}");
}

/// Requirement: what a build is held to is in its plan, so that a
/// recipe's key changes with it (brief recipeeffective, item 2: every
/// requested switch is in the record). Technique: the line's util-linux
/// recipe with one switch's conditional renamed, as written. Oracle: the
/// plan's hold step.
#[test]
fn a_build_is_held_to_what_its_plan_says() {
    let recipe = recipe("util-linux-libraries");
    let environment = [7; 32];
    let base = key(&recipe, &BASE, &environment, &[1; 32]);
    let text = file_of(&recipe);
    assert!(text.contains("conditional: BUILD_LIBUUID\n"));
    let renamed = read(
        "util-linux-libraries",
        &text.replace("conditional: BUILD_LIBUUID\n", "conditional: BUILD_OTHER\n"),
    )
    .expect("a recipe");
    let hold = |recipe: &Recipe| -> String {
        plan(recipe, &BASE)
            .steps
            .iter()
            .find(|step| matches!(step, Step::Hold { .. }))
            .expect("a hold")
            .to_string()
    };
    assert!(
        hold(&renamed).contains("\n    conditional BUILD_OTHER true\n"),
        "{}",
        hold(&renamed)
    );
    assert!(hold(&recipe).contains("\n    conditional BUILD_LIBUUID true\n"));
    assert_ne!(base, key(&renamed, &BASE, &environment, &[1; 32]));
}

/// Requirement: Clang builds a recipe by default; GCC only where the
/// project prefers it, the recipe saying why (D-20261224-0014,
/// D-20261224-0016). Technique: the line's recipes, and one of them with
/// GCC written in, for a reason of two kinds. Oracle: the plan's `CC` and
/// `CXX`, the kernel's make line, and the key: the compiler is in it, its
/// reason is not.
#[test]
fn a_recipe_is_built_by_clang_unless_it_says_why_gcc() {
    for name in ["k3s", "openssl", "util-linux-libraries", "zlib-rs"] {
        let recipe = recipe(name);
        assert_eq!(recipe.compiler, Compiler::Clang, "{name}");
        let environment = plan(&recipe, &BASE).environment;
        for wanted in [("CC", "clang"), ("CXX", "clang++")] {
            assert!(
                environment.contains(&(wanted.0.to_owned(), wanted.1.to_owned())),
                "{name}: {environment:?}"
            );
        }
    }
    let util_linux = recipe("util-linux-libraries");
    let text = file_of(&util_linux);
    let gcc = |reason: &str| -> Recipe {
        read(
            "util-linux-libraries",
            &format!("{text}compiler:\n  gcc: {reason}\n"),
        )
        .expect("a recipe built by GCC")
    };
    let decided = gcc("{decision: D-20261224-0016}");
    let cited = gcc("{upstream: [configure.ac:1]}");
    assert!(matches!(
        decided.compiler.reason(),
        Some(Reason::Decision(_))
    ));
    let environment = plan(&decided, &BASE).environment;
    assert!(environment.contains(&("CC".to_owned(), "gcc".to_owned())));
    assert!(environment.contains(&("CXX".to_owned(), "g++".to_owned())));
    let environment = [7; 32];
    let base = key(&util_linux, &BASE, &environment, &[1; 32]);
    assert_ne!(key(&decided, &BASE, &environment, &[1; 32]), base);
    assert_eq!(
        key(&decided, &BASE, &environment, &[1; 32]),
        key(&cited, &BASE, &environment, &[1; 32])
    );
    // The default is never written; GCC never without why.
    for refused in ["compiler: clang\n", "compiler:\n  gcc: {}\n"] {
        assert!(
            read("util-linux-libraries", &format!("{text}{refused}")).is_err(),
            "{refused:?} read"
        );
    }
    // A cargo recipe's C library is linked by its compiler too.
    let zlib = recipe("zlib-rs");
    let linked = read(
        "zlib-rs",
        &format!(
            "{}compiler:\n  gcc: {{decision: D-20261224-0016}}\n",
            file_of(&zlib)
        ),
    )
    .expect("a cargo recipe built by GCC");
    let link = |recipe: &Recipe| -> Option<String> {
        plan(recipe, &BASE)
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Run { command, .. } if command.contains(&"-shared".to_owned()) => {
                    Some(command[0].clone())
                }
                _ => None,
            })
    };
    assert_eq!(link(&zlib).as_deref(), Some("clang"));
    assert_eq!(link(&linked).as_deref(), Some("gcc"));
    let kernel = read(
        "linux",
        &format!(
            "{}compiler:\n  gcc: {{decision: D-20261224-0016}}\n",
            util_linux_as("kernel")
        ),
    )
    .expect("a kernel recipe built by GCC");
    assert_eq!(
        plan(&kernel, &BASE).steps[2].to_string(),
        "run in /source: make ARCH=x86_64 CC=gcc olddefconfig"
    );
}

/// `text` without the block that opens at the line `key` (`profile:`,
/// `  release:`): that line and every line after it indented deeper.
fn without_block(text: &str, key: &str) -> String {
    let depth = key.len() - key.trim_start().len();
    let mut kept = String::new();
    let mut inside = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        if line == key {
            inside = true;
            continue;
        }
        if inside && (line.trim().is_empty() || indent > depth) {
            continue;
        }
        inside = false;
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// `text`, a recipe, with `profile` -- the lines under `profile:` -- in
/// the place of its own profile.
fn reprofiled(text: &str, profile: &str) -> String {
    format!("{}profile:\n{profile}", without_block(text, "profile:"))
}

/// The line's util-linux recipe as a recipe of `kind`: its `without`
/// switches, which only autotools spells, and the symbols of `config.log`,
/// which only an autotools switch names, taken out -- and for the kernel
/// each switch's `-` written `_`, as a Kconfig symbol is; and its release
/// flags, which only an autotools, a make or a Makefile's build names.
fn util_linux_as(kind: &str) -> String {
    let mut text = String::new();
    let mut without = false;
    for line in include_str!("../data/recipes/util-linux-libraries.yaml").lines() {
        if line.starts_with("      - ") {
            without = line.starts_with("      - without: ");
        }
        let symbol = ["conditional: ", "define: ", "summary: "]
            .iter()
            .any(|key| line.trim_start().starts_with(key));
        if !without && !symbol {
            match line.split_once(": ") {
                Some((toggle, name)) if kind == "kernel" && toggle.starts_with("      - ") => {
                    let _ = writeln!(text, "{toggle}: {}", name.replace('-', "_"));
                }
                _ => {
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
    }
    let header = if kind == "kernel" {
        format!(
            "  kernel:\n    configuration:\n      file: a.config\n      sha256: {}\n      from: a\n",
            "0".repeat(64)
        )
    } else {
        format!("  {kind}:\n")
    };
    let text = text.replace("  autotools:\n", &header);
    if matches!(kind, "autotools" | "make" | "makefile") {
        text
    } else {
        without_block(&text, "  release:")
    }
}

/// Requirement: the kernel is built by its own configuration: no compile
/// line of the profile, the configuration the line carries written first
/// into `.config` and its switches after it, each as Kconfig spells it --
/// a string quoted -- its C at the line's processor level by Kbuild's
/// `KCFLAGS`, and its modules and image installed under the layout's
/// prefix (brief kernelline: "Debian's config imported once as data and cut
/// by fragments"; archreview-r30 item 2). Technique: example. Oracle:
/// Kconfig's `.config` syntax (`scripts/kconfig/confdata.c:336-352` and
/// `:538@v7.3.10`), Kbuild's `KCFLAGS` (`Makefile:1234`) and `MODLIB`
/// (`Makefile:1331`), and its reproducible build's variables
/// (`Documentation/kbuild/reproducible-builds.rst`).
#[test]
fn a_kernel_recipe_is_its_configuration_and_no_compile_line() {
    let text = util_linux_as("kernel").replace(
        "      - disable: all_programs\n        verified_in: [configure.ac:896-897]\n",
        "      - set: LSM\n        value: landlock,lockdown,yama,apparmor,bpf\n        \
         verified_in: [security/Kconfig:1]\n",
    );
    let kernel = read("linux", &text).expect("a kernel recipe");
    let planned = plan(&kernel, &BASE);
    // No compile line: its release's moment, as every recipe's,
    // pkg-config's directories, none as it has no input, the line's level
    // by the variable Kbuild appends after the architecture's flags, and
    // the release's moment and builder as Kbuild writes them into the
    // kernel's version.
    assert_eq!(
        planned.environment,
        [
            (
                "SOURCE_DATE_EPOCH".to_owned(),
                kernel.released.seconds().to_string()
            ),
            ("PKG_CONFIG_LIBDIR".to_owned(), String::new()),
            (
                "KCFLAGS".to_owned(),
                format!("-march={}", BASE.baseline.word())
            ),
            (
                "KBUILD_BUILD_TIMESTAMP".to_owned(),
                kernel.released.to_string()
            ),
            ("KBUILD_BUILD_USER".to_owned(), "atomos".to_owned()),
            ("KBUILD_BUILD_HOST".to_owned(), "atomos".to_owned()),
        ]
    );
    // After the module certificate is laid (its own test, below).
    let steps = &planned.steps[1..];
    let Step::Configure { path, lines, .. } = &steps[0] else {
        panic!("the configuration first: {:?}", steps[0]);
    };
    assert_eq!(path, "/source/.config");
    assert!(
        steps[0].to_string().starts_with(&format!(
            "write /source/.config: the line's configuration a.config (sha256 {}), then:\n    \
             CONFIG_LSM=\"landlock",
            "0".repeat(64)
        )),
        "{}",
        steps[0]
    );
    assert_eq!(
        lines[0],
        "CONFIG_LSM=\"landlock,lockdown,yama,apparmor,bpf\""
    );
    assert_eq!(lines[1], "CONFIG_libuuid=y");
    assert!(lines.contains(&"# CONFIG_nls is not set".to_owned()));
    assert!(!planned.steps.contains(&Step::SeparateDebug));
    // Its configuration after its own defaults is held to its switches
    // before it builds: the record merge_config.sh's strict mode reads.
    // Its make lines name the architecture and Clang's whole toolchain,
    // LLVM=1, which its Makefile takes where the environment's CC would
    // not reach.
    assert_eq!(
        steps[1].to_string(),
        "run in /source: make ARCH=x86_64 LLVM=1 olddefconfig"
    );
    assert!(
        steps[2].to_string().starts_with(
            "hold /source/.config, the kernel's .config, to the switches asked, and keep what \
             it took as /effective/switches:\n    \
             CONFIG_LSM=\"landlock,lockdown,yama,apparmor,bpf\"\n    CONFIG_libuuid=y\n"
        ),
        "{}",
        steps[2]
    );
    assert_eq!(
        steps[3].to_string(),
        "run in /source: make ARCH=x86_64 LLVM=1"
    );
    // Its modules under the layout's prefix, their debug information
    // stripped, and its image beside them, where kernel-install looks.
    assert_eq!(
        steps[4].to_string(),
        "run in /source: make ARCH=x86_64 LLVM=1 modules_install \
         INSTALL_MOD_PATH=/destination/usr INSTALL_MOD_STRIP=1"
    );
    assert_eq!(
        steps[5].to_string(),
        format!(
            "install /source/arch/x86/boot/bzImage as \
             /destination/usr/lib/modules/{}/vmlinuz 0644",
            kernel.version
        )
    );
    // Its effective switches are a field of the plan, its record typed.
    assert_eq!(
        planned.effective,
        Some(atomos_recipe::plan::Record {
            path: "/source/.config".to_owned(),
            format: Format::Kconfig,
            log: None,
            symbols: Vec::new(),
        })
    );
    assert!(
        planned.build_text().ends_with(
            "\neffective /effective/switches read from /source/.config, the kernel's .config\n"
        ),
        "{planned}"
    );
    // Its profile is its configuration: a departure would reach nothing.
    let departed = reprofiled(
        &text,
        "  departures:\n    - remove: -g\n      measurement: 1\n",
    );
    let refused = read("linux", &departed).expect_err("a kernel's departure");
    assert!(atomos_error::said(&refused).contains("its own configuration"));
}

/// Requirement: a kernel's build trusts the certificate its modules are
/// signed for by its trusted keys, laid in its tree before anything is
/// configured, and makes no key of its own -- the kernel's reproducible
/// signing (the review of kernelline, finding 1, and the coordinator's
/// ruling on it: the release's ephemeral module certificate in
/// `SYSTEM_TRUSTED_KEYS`, only `MODULE_SIG_KEY` empty). Technique:
/// example, the line's own kernel recipe. Oracle:
/// `Documentation/kbuild/reproducible-builds.rst:93-95@v7.3.10`: "Set the
/// `CONFIG_SYSTEM_TRUSTED_KEYS` symbol to include the signing key's
/// certificate, set `CONFIG_MODULE_SIG_KEY` to an empty string, and
/// disable `CONFIG_MODULE_SIG_ALL`".
#[test]
fn a_kernel_trusts_the_module_certificate_its_key_was_given() {
    let linux = recipe("linux");
    let planned = plan(&linux, &BASE);
    assert_eq!(
        planned.steps[0],
        Step::Certificate {
            path: format!("/source/{}", atomos_recipe::plan::MODULE_CERTIFICATE)
        }
    );
    assert_eq!(
        planned.steps[0].to_string(),
        "lay the module certificate the key was given as \
         /source/certs/atomos-release-modules.pem"
    );
    let Step::Configure { lines, .. } = &planned.steps[1] else {
        panic!("the configuration next: {:?}", planned.steps[1]);
    };
    for line in [
        format!(
            "CONFIG_SYSTEM_TRUSTED_KEYS=\"{}\"",
            atomos_recipe::plan::MODULE_CERTIFICATE
        ),
        "CONFIG_MODULE_SIG_KEY=\"\"".to_owned(),
        "# CONFIG_MODULE_SIG_ALL is not set".to_owned(),
    ] {
        assert!(lines.contains(&line), "{line}");
    }
}

/// Requirement: the modules only the tests load are built in the one tree
/// and moved apart after the install, and the tree's indexes are made
/// again without them, so that what an image lays names no module it does
/// not hold (the review of kernelline, finding 2, and the coordinator's
/// ruling on it; roadmap M24.16); a kernel without such modules has no
/// such steps (the example kernel of the test above). Technique: example,
/// the line's own kernel recipe. Oracle: `scripts/depmod.sh@v7.3.10`, the
/// `depmod` line `modules_install` itself runs (`-ae -F System.map -b
/// <INSTALL_MOD_PATH> <release>`), and depmod(8): `-b` names the root the
/// tree is below.
#[test]
fn a_kernel_s_test_modules_are_moved_apart_and_the_indexes_made_again() {
    let linux = recipe("linux");
    let planned = plan(&linux, &BASE);
    let said: Vec<String> = planned.steps.iter().map(ToString::to_string).collect();
    let install = said
        .iter()
        .position(|step| step.contains(" modules_install "))
        .expect("the modules' install");
    let tree = "/destination/usr/lib/modules/7.3.10";
    let apart = "/destination/usr/lib/kernel-test-modules/7.3.10/kernel";
    assert_eq!(
        said[install + 1..install + 5],
        [
            format!("run in {tree}: mkdir -p {apart}/drivers/gpu/drm {apart}/drivers/usb"),
            format!("run in {tree}: mv kernel/drivers/gpu/drm/vkms {apart}/drivers/gpu/drm/vkms"),
            format!("run in {tree}: mv kernel/drivers/usb/gadget {apart}/drivers/usb/gadget"),
            "run in /source: depmod -ae -F System.map -b /destination/usr 7.3.10".to_owned(),
        ]
    );
    assert!(said[install + 5].starts_with("install /source/arch/x86/boot/bzImage"));
    // The place apart is no output of any image's, and neither is the
    // build's module order, which still names them.
    let left_out: Vec<String> = linux
        .outputs
        .left_out
        .iter()
        .map(|left| left.path.to_string())
        .collect();
    assert!(left_out.contains(&format!("/usr/lib/{}", atomos_recipe::plan::TEST_MODULES)));
    assert!(left_out.contains(&"/usr/lib/modules/7.3.10/modules.order".to_owned()));
}

/// Requirement: meson and `CMake` build apart from their source, in
/// [`atomos_recipe::plan::BUILD`], into the line's layout, their switches
/// after the configuration (brief: the build system's kind). Technique: one
/// example of each kind. Oracle: meson's and `CMake`'s own manuals (`meson
/// setup`, `cmake -S -B`, `DESTDIR`).
#[test]
fn meson_and_cmake_build_apart_into_the_line_s_layout() {
    let planned = |kind: &str| {
        let recipe = read(kind, &util_linux_as(kind)).expect("a recipe of the kind");
        plan(&recipe, &BASE)
    };
    let runs = |planned: &atomos_recipe::plan::Plan| -> Vec<String> {
        planned
            .steps
            .iter()
            .filter(|step| matches!(step, Step::Run { .. }))
            .map(ToString::to_string)
            .collect()
    };
    let meson = planned("meson");
    let said = runs(&meson);
    assert!(
        said[0].starts_with(
            "run in /source: meson setup /build --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc \
             --localstatedir=/var --buildtype=release --wrap-mode=nodownload \
             -Dauto_features=disabled -Dall-programs=disabled"
        ),
        "{}",
        said[0]
    );
    assert_eq!(
        said[2],
        "run in /source: meson install -C /build --no-rebuild --destdir /destination"
    );
    let cmake = planned("cmake");
    let said = runs(&cmake);
    assert!(
        said[0].starts_with(
            "run in /source: cmake -S /source -B /build --warn-uninitialized \
             -DCMAKE_INSTALL_PREFIX=/usr \
             -DCMAKE_INSTALL_LIBDIR=/usr/lib -DCMAKE_INSTALL_SYSCONFDIR=/etc \
             -DCMAKE_INSTALL_LOCALSTATEDIR=/var -DCMAKE_BUILD_TYPE=Release \
             -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF -Dall-programs=OFF"
        ),
        "{}",
        said[0]
    );
    assert_eq!(said[2], "run in /source: cmake --install /build");
    assert!(
        cmake
            .environment
            .contains(&("DESTDIR".to_owned(), "/destination".to_owned()))
    );
    for each in [&meson, &cmake] {
        assert_eq!(each.steps.last(), Some(&Step::SeparateDebug));
        // The build system's option is the release's level: the compile
        // line is the baseline and the common part, no release flag.
        let mut compile = vec![format!("-march={}", BASE.baseline.word())];
        compile.extend(PROFILE.compile.iter().map(|flag| (*flag).to_owned()));
        assert!(
            each.environment
                .contains(&("CFLAGS".to_owned(), compile.join(" "))),
            "{:?}",
            each.environment
        );
    }
    // Each holds its record once configured, before it compiles.
    // Meson's run-checks held to having run their program, from its log;
    // CMake's try_run is no run-check the plan reads.
    for (each, record) in [
        (
            &meson,
            "/build/meson-info/intro-buildoptions.json, meson's intro-buildoptions.json, to the \
             switches asked, and /build/meson-logs/meson-log.txt, meson's meson-log.txt, to every \
             run-check having run its program",
        ),
        (
            &cmake,
            "/build/CMakeCache.txt, CMake's CMakeCache.txt, to the switches asked",
        ),
    ] {
        assert!(
            each.steps[1].to_string().starts_with(&format!(
                "hold {record}, and keep what it took as /effective/switches:\n    "
            )),
            "{}",
            each.steps[1]
        );
    }
}

/// The line's util-linux recipe with `build` as its build: its release and
/// outputs, another build system's section.
fn util_linux_built_by(build: &str) -> String {
    let text = include_str!("../data/recipes/util-linux-libraries.yaml");
    let start = text.find("\nbuild:\n").expect("its build") + 1;
    // Its tuning row stays: every build these tests give it names its
    // release by flags, as util-linux's autotools build does.
    let end = text.find("\nprofile:\n").expect("its tuning row") + 1;
    format!("{}build:\n{build}{}", &text[..start], &text[end..])
}

/// The line `refused` is reported at, after it says `says`.
fn refused_at(refused: &Refused, says: &str) -> u64 {
    assert!(
        atomos_error::said(refused).contains(says),
        "{says}: {}",
        atomos_error::said(refused)
    );
    match refused {
        Refused::Read { cause, .. } => cause.location().line(),
        Refused::Misnamed { .. }
        | Refused::Toolchain(_)
        | Refused::Unlined(_)
        | Refused::Cyclic(_)
        | Refused::Configuration { .. }
        | Refused::ConfigurationUnread { .. } => 0,
    }
}

/// The line of `text` that `needle` begins in.
fn line_of(text: &str, needle: &str) -> u64 {
    let at = text.find(needle).expect("in the text");
    let lines = text[..at].matches('\n').count() + 1;
    u64::try_from(lines).expect("a line")
}

/// A Makefile configured by its variables, as lz4's: built in `lib`, its
/// prefix and libraries read from `PREFIX` and `LIBDIR`, by a target,
/// installed by one.
const MAKEFILE: &str = "  makefile:\n    directory: lib\n    directories:\n      - variable: \
                        PREFIX\n        directory: prefix\n        verified_in: [lib/Makefile:264]\n      \
                        - variable: LIBDIR\n        directory: libdir\n        verified_in: \
                        [lib/Makefile:274]\n    targets:\n      targets: [lib-release]\n      \
                        verified_in: [lib/Makefile:149-151]\n    install:\n      targets: [install]\n      \
                        verified_in: [lib/Makefile:296-330]\n    switches:\n      - variable: BUILD_STATIC\n        \
                        value: \"no\"\n        verified_in: [lib/Makefile:47]\n        reason: {row: \
                        M24.18}\n";

/// A Makefile configured by its variables is planned as GNU make takes them:
/// each variable on every make line, make's data base printed with them before
/// anything is built and held to them, the targets built, the
/// install targets into the destination -- in its directory where it has one,
/// in the C locale whose words make's data base is read in (brief recipekinds,
/// item 1: "a Makefile driven by variables"; decision 0300). Its inputs:
/// example, and its partition: with and without a directory and build targets;
/// what decides: gNU make's manual (`--directory`, `--print-data-base`,
/// `--dry-run`, `--eval`, 9.5 "Overriding Variables") and the plan's fixed
/// places.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_makefile_build_is_held_to_make_s_data_base_and_installs_by_its_targets() {
    let recipe = read("lz4", &util_linux_built_by(MAKEFILE)).expect("a makefile recipe");
    let planned = plan(&recipe, &BASE);
    let said: Vec<String> = planned.steps.iter().map(ToString::to_string).collect();
    assert_eq!(
        said[0],
        "capture in /source: make --directory=lib --print-data-base --dry-run \
         '--eval=atomos-record: ;' atomos-record CC=clang CXX=clang++ PREFIX=/usr \
         LIBDIR=/usr/lib BUILD_STATIC=no into /effective/make-database"
    );
    assert_eq!(
        said[1],
        "hold /effective/make-database, GNU make's data base, to the switches asked, and keep \
         what it took as /effective/switches:\n    PREFIX /usr\n    LIBDIR /usr/lib\n    \
         BUILD_STATIC no"
    );
    assert_eq!(
        said[2],
        "run in /source: make --directory=lib lib-release CC=clang CXX=clang++ PREFIX=/usr \
         LIBDIR=/usr/lib BUILD_STATIC=no"
    );
    assert_eq!(
        said[3],
        "run in /source: make --directory=lib install CC=clang CXX=clang++ PREFIX=/usr \
         LIBDIR=/usr/lib BUILD_STATIC=no DESTDIR=/destination"
    );
    assert_eq!(planned.steps[4], Step::SeparateDebug);
    assert_eq!(planned.steps.len(), 5);
    assert!(
        planned
            .environment
            .contains(&("LC_ALL".to_owned(), "C".to_owned()))
    );
    assert!(
        planned
            .environment
            .iter()
            .any(|(name, flags)| name == "CFLAGS" && flags.starts_with("-march="))
    );
    assert_eq!(
        planned.effective,
        Some(atomos_recipe::plan::Record {
            path: "/effective/make-database".to_owned(),
            format: Format::MakeDatabase,
            log: None,
            symbols: Vec::new(),
        })
    );
    // In the release's top, by its default goal.
    let top = MAKEFILE.replace("    directory: lib\n", "").replace(
        "    targets:\n      targets: [lib-release]\n      verified_in: \
             [lib/Makefile:149-151]\n",
        "",
    );
    let recipe = read("lz4", &util_linux_built_by(&top)).expect("a makefile recipe");
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said[2],
        "run in /source: make CC=clang CXX=clang++ PREFIX=/usr LIBDIR=/usr/lib BUILD_STATIC=no"
    );
    assert!(said[0].starts_with("capture in /source: make --print-data-base"));
}

/// `configure` is given the line's directories its script takes and nothing
/// more -- no `--runstatedir` for a script of an autoconf older than 2.70 --
/// a release whose Makefile has install targets that leave out what no
/// image needs is installed by them (brief recipekinds, item 1: GMP's refusal
/// of `--runstatedir`, "install steps a Makefile does not give"), and a release
/// that configures itself again in a directory of its own is configured in
/// place ("libffi's builddir reconfigure"). Its inputs: example of each field
/// and the default without them; what decides: gNU Autoconf's option parser,
/// autoconf-archive's `AX_ENABLE_BUILDDIR` and the line's layout.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn configure_is_given_its_script_s_directories_and_installs_by_its_targets() {
    let configured = |build: &str| {
        let recipe = read("gmp", &util_linux_built_by(build)).expect("an autotools recipe");
        plan(&recipe, &BASE)
            .steps
            .iter()
            .filter(|step| matches!(step, Step::Run { .. }))
            .map(ToString::to_string)
            .collect::<Vec<String>>()
    };
    let switch = "    switches:\n      - enable: cxx\n        verified_in: [configure.ac:1]\n        \
                  reason: {row: M24.18}\n        conditional: WANT_CXX\n";
    let given = configured(&format!(
        "  autotools:\n    autoconf:\n      version: \"2.69\"\n      verified_in: [configure:4]\n    \
         install:\n      targets: [install-libLTLIBRARIES, install-includeHEADERS]\n      \
         verified_in: [Makefile.am:10]\n{switch}"
    ));
    assert_eq!(
        given[0],
        "run in /source: ./configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc \
         --localstatedir=/var --enable-option-checking=fatal --enable-cxx"
    );
    assert_eq!(
        given.last().map(String::as_str),
        Some(
            "run in /source: make install-libLTLIBRARIES install-includeHEADERS \
             DESTDIR=/destination"
        )
    );
    let all = configured(&format!("  autotools:\n{switch}"));
    assert_eq!(
        all[0],
        "run in /source: ./configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc \
         --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --enable-cxx"
    );
    assert_eq!(
        all.last().map(String::as_str),
        Some("run in /source: make install DESTDIR=/destination")
    );
    let in_place = configured(&format!(
        "  autotools:\n    builddir:\n      verified_in: [configure.ac:28, \
         m4/ax_enable_builddir.m4:94-131]\n{switch}"
    ));
    assert_eq!(
        in_place[0],
        "run in /source: ./configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc \
         --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal \
         --disable-builddir --enable-cxx"
    );
}

/// A `configure` made by Thomas Dickey's autoconf, which refuses no unknown
/// option, is held before it runs to taking every switch asked, read from the
/// script (never by trying), is given no GNU `--enable-option-checking`, and
/// its own log is its record; a switch held to what that log does not keep is
/// refused at the build's line (brief recipekinds, item 1: "ncurses Dickey
/// autoconf", "the plan passing only what each script accepts, read from the
/// script, never by trying"; decision 0300). Its inputs: example of the form
/// and the partition of symbols a Dickey log keeps and does not; what
/// decides: ncurses 6.6's `configure:244-264,444-464,484-491` and its
/// `config.log`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_dickey_script_is_held_to_its_options_before_it_runs() {
    let switches = "    switches:\n      - enable: widec\n        verified_in: [configure.in:900]\n        \
                    reason: {row: M24.18}\n        define: USE_WIDEC_SUPPORT\n      - without: ada\n        \
                    verified_in: [aclocal.m4:9212]\n        reason: {row: M24.18}\n        checked: if \
                    you want to build with Ada\n        records: \"no\"\n";
    let recipe = read(
        "ncurses",
        &util_linux_built_by(&format!(
            "  autotools:\n    dickey:\n      verified_in: [configure:4]\n{switches}"
        )),
    )
    .expect("a Dickey configure");
    let planned = plan(&recipe, &BASE);
    let said: Vec<String> = planned.steps.iter().map(ToString::to_string).collect();
    assert_eq!(
        said[0],
        "hold /source/configure to taking every option asked:\n    --enable-widec\n    --with-ada"
    );
    assert_eq!(
        said[1],
        "run in /source: ./configure --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc \
         --localstatedir=/var --runstatedir=/run --enable-widec --without-ada"
    );
    let record = planned.effective.as_ref().expect("a record that is read");
    assert_eq!(record.format, Format::Dickey);
    assert_eq!(record.path, "/source/config.log");
    assert!(
        said[2].starts_with(
            "hold /source/config.log, Dickey autoconf's config.log, to the switches asked, and \
             /source/config.log, autoconf's config.log, to every run-check having run its program"
        ),
        "{}",
        said[2]
    );
    // A Dickey log keeps no output variable, conditional or summary.
    for symbol in [
        "output: X\n        records: \"1\"",
        "conditional: X",
        "summary: X",
    ] {
        let text = util_linux_built_by(&format!(
            "  autotools:\n    dickey:\n      verified_in: [configure:4]\n    switches:\n      - \
             enable: widec\n        verified_in: [configure.in:900]\n        reason: {{row: \
             M24.18}}\n        {symbol}\n"
        ));
        let refused = read("ncurses", &text).expect_err(symbol);
        // As the build is read: at its first line.
        assert_eq!(
            refused_at(&refused, "logs no output variables"),
            line_of(&text, "  autotools:\n"),
            "{symbol}"
        );
    }
}

/// A release whose tag lacks its `configure` is bootstrapped by `autoreconf`
/// after the files automake requires are written empty, a file outside the
/// release refused at its line, and a builddir says only where its release
/// says it (brief recipekinds, item 1: "a bootstrap step (libcap-ng)",
/// "libffi's builddir reconfigure"). Its inputs: example of the form and the
/// partition of files within and outside the release; what decides:
/// libcap-ng 1.0's `autogen.sh`, autoconf-archive's `AX_ENABLE_BUILDDIR`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_bare_tag_is_bootstrapped_within_the_release() {
    let switches = "    switches:\n      - enable: widec\n        verified_in: [configure.in:900]\n        \
                    reason: {row: M24.18}\n        define: USE_WIDEC_SUPPORT\n";
    // A bare tag, bootstrapped in the release.
    let recipe = read(
        "libcap-ng",
        &util_linux_built_by(&format!(
            "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
             empty: [NEWS, doc/ChangeLog]\n{switches}"
        )),
    )
    .expect("a bootstrapped configure");
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        &said[..3],
        [
            "create /source/NEWS, empty, where the release has none",
            "create /source/doc/ChangeLog, empty, where the release has none",
            "run in /source: autoreconf --force --install --verbose",
        ]
    );
    assert!(
        said[3].starts_with("run in /source: ./configure --prefix=/usr"),
        "{}",
        said[3]
    );
    assert!(
        said[3].contains(" --enable-option-checking=fatal "),
        "{}",
        said[3]
    );
    let refused = read(
        "libcap-ng",
        &util_linux_built_by(&format!(
            "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
             empty: [../NEWS]\n{switches}"
        )),
    )
    .expect_err("a file outside the release");
    let text = util_linux_built_by(&format!(
        "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
         empty: [../NEWS]\n{switches}"
    ));
    assert_eq!(
        refused_at(&refused, "one within the release"),
        line_of(&text, "      empty: [../NEWS]")
    );
    // Configured in place, where the release says so: no more.
    let text = util_linux_built_by(&format!(
        "  autotools:\n    builddir:\n      verified_in: [configure.ac:28]\n      in: build\n\
         {switches}"
    ));
    let refused = read("libffi", &text).expect_err("a builddir field of none");
    assert_eq!(
        refused_at(&refused, "unknown field `in`"),
        line_of(&text, "      in: build")
    );
}

/// `text`, a recipe of the line, with its tag's tree -- the last section
/// of every recipe that names one -- replaced by `tag_tree`.
fn with_tag_tree(text: &str, tag_tree: &str) -> String {
    let at = text.find("\ntag_tree:\n").map_or(text.len(), |at| at + 1);
    format!("{}{tag_tree}", &text[..at])
}

/// A tag's tree pinned, its files `regenerated` by the build.
fn regenerating(regenerated: &str) -> String {
    format!(
        "tag_tree:\n  object: {}\n  commit: {}\n  tree: {}\n  export_tree: {}\n  url: \
         https://example.org/v1.tar.gz\n  content: {}\n  regenerated: [{regenerated}]\n",
        "a".repeat(40),
        "b".repeat(40),
        "c".repeat(40),
        "e".repeat(40),
        "d".repeat(64)
    )
}

/// Where the measurement below reads the line's tag and commit objects.
const TAG_OBJECTS: &str = "ATOMOS_TAG_OBJECTS";

/// Verifies: M24.86. Technique: reference, over every recipe of the line
/// that pins its tag's tree. Oracle: Git (the objects `git cat-file`
/// printed from each project's repository, and git's names of them).
/// The pinning of a recipe's tag's tree: each recipe's tag object names
/// the commit the recipe pins, and the commit the tree it pins, each by
/// git's name of it -- held where a recipe is pinned, the objects fetched
/// from the project's repository into the directory [`TAG_OBJECTS`] names,
/// `<object>.tag` and `<commit>.commit`; nothing where it names none, as in
/// every ordinary run of the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_TAG_OBJECTS names a directory of \
            the line's tag and commit objects, as git cat-file prints them"]
fn every_recipe_s_tag_names_its_commit_and_the_commit_its_tree() {
    let Some(place) = std::env::var_os(TAG_OBJECTS) else {
        return;
    };
    let place = std::path::Path::new(&place);
    let mut held = Vec::new();
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    for recipe in recipes {
        let Some(pinned) = recipe.tag_tree.as_ref().and_then(|tree| tree.pinned()) else {
            continue;
        };
        let object = |name: String| std::fs::read(place.join(name)).expect("the object");
        let tag =
            (pinned.object != pinned.commit).then(|| object(format!("{}.tag", pinned.object)));
        let commit = object(format!("{}.commit", pinned.commit));
        pinned
            .linked(tag.as_deref(), &commit)
            .unwrap_or_else(|error| panic!("{}: {}", recipe.name, atomos_error::said(&error)));
        held.push(recipe.name.to_string());
    }
    assert!(!held.is_empty(), "no recipe pins its tag's tree");
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A file the release adds that the build needs not is removed before the
/// build begins -- whatever the build, a bootstrap's or none -- so that it
/// reaches neither the build nor the image; a recipe that removes nothing
/// has no such step.
#[test]
fn a_file_the_build_needs_not_is_removed_before_the_build_begins() {
    let kbd = include_str!("../data/recipes/kbd.yaml");
    let removing = |removed: &str| {
        let tag_tree = regenerating("").replace(
            "  regenerated: []\n",
            &format!("  removed:\n    - reason: needed by nothing\n      files: [{removed}]\n"),
        );
        read("kbd", &with_tag_tree(kbd, &tag_tree)).expect("a recipe that removes")
    };
    let recipe = removing("contrib/a.sh, contrib/b.sh");
    let steps = plan(&recipe, &BASE).steps;
    assert_eq!(
        steps[0].to_string(),
        "remove, as the build needs none of them: /source/contrib/a.sh /source/contrib/b.sh"
    );
    let plain = read("kbd", &with_tag_tree(kbd, &regenerating(""))).expect("a recipe");
    assert!(
        plan(&plain, &BASE)
            .steps
            .iter()
            .all(|step| !step.to_string().starts_with("remove")),
    );
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A recipe whose source is a release's file names its tag's tree, and one
/// whose source is the tag's own archive -- a signed tag -- names none:
/// either way otherwise, the recipe does not read, said where.
#[test]
fn a_release_s_file_names_its_tag_s_tree_and_a_tag_s_own_archive_none() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let zlib = include_str!("../data/recipes/zlib-rs.yaml");
    let refused = read("openssl", &with_tag_tree(openssl, "")).expect_err("no tag tree");
    assert!(
        atomos_error::said(&refused).contains("names its tag's tree (tag_tree)"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = read("zlib-rs", &with_tag_tree(zlib, &regenerating("configure")))
        .expect_err("a tag's archive");
    assert!(
        atomos_error::said(&refused).contains("is its tree, and names no tag_tree"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A file the build regenerates is removed from the release before its
/// bootstrap makes the build anew, so that nothing of the tarball's copy
/// reaches the build; a build that makes nothing anew regenerates nothing,
/// and a recipe that says it would is refused, as is one that regenerates
/// a file its bootstrap writes empty where the release has none.
#[test]
fn a_regenerated_file_is_removed_before_the_bootstrap_makes_it_anew() {
    let switches = "    switches:\n      - enable: widec\n        verified_in: [configure.in:900]\n        \
                    reason: {row: M24.18}\n        define: USE_WIDEC_SUPPORT\n";
    let bootstrapped = util_linux_built_by(&format!(
        "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      empty: [NEWS]\n\
         {switches}"
    ));
    let recipe = read(
        "libcap-ng",
        &with_tag_tree(
            &bootstrapped,
            &regenerating("configure, m4/build-to-host.m4"),
        ),
    )
    .expect("a regenerating recipe");
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        &said[..3],
        [
            "remove, as the bootstrap makes them anew: /source/configure \
             /source/m4/build-to-host.m4",
            "create /source/NEWS, empty, where the release has none",
            "run in /source: autoreconf --force --install --verbose",
        ]
    );
    // The same recipe regenerating nothing removes nothing.
    let plain = read(
        "libcap-ng",
        &with_tag_tree(&bootstrapped, &regenerating("")),
    )
    .expect("a recipe regenerating nothing");
    assert!(
        plan(&plain, &BASE).steps[0]
            .to_string()
            .starts_with("create /source/NEWS"),
    );
    let refused = read(
        "libcap-ng",
        &with_tag_tree(&bootstrapped, &regenerating("configure, NEWS")),
    )
    .expect_err("regenerated and written empty");
    assert!(
        atomos_error::said(&refused).contains(
            "NEWS: a file is regenerated where the release has it, and written empty by the \
             bootstrap where the release has none: not both"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let unbootstrapped = util_linux_built_by(&format!("  autotools:\n{switches}"));
    let text = with_tag_tree(&unbootstrapped, &regenerating("configure"));
    let refused = read("libcap-ng", &text).expect_err("nothing regenerates");
    assert!(
        atomos_error::said(&refused).contains(
            "configure: a file is regenerated by a build that makes its build files anew before \
             it builds"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

/// How a Makefile reads its libraries' directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Libdir {
    /// Absolute (zstd's `LIBDIR`).
    Absolute,
    /// Relative to its prefix (libcap's `lib`).
    Relative,
}

/// One of the new forms' fields, generated: what a recipe of the property
/// below sets, each a value drawn apart.
#[derive(Debug, Clone)]
struct Forms {
    /// A makefile build rather than an autotools one.
    makefile: bool,
    /// The directory the makefile build runs in; and whether the autotools
    /// build's script is an older autoconf's (no `--runstatedir`) and is
    /// built apart from its source.
    directory: Option<String>,
    older: [bool; 2],
    /// The targets that build (makefile) and that install (both).
    targets: Option<String>,
    install: Option<String>,
    /// How the makefile reads its libraries' directory.
    libdir: Libdir,
    /// The autotools build's script made by Dickey's autoconf, configured
    /// in place, and bootstrapped with a file written empty.
    dickey: bool,
    builddir: bool,
    bootstrap: Option<String>,
    /// The switches: a name, a value, and for autotools the symbol's form
    /// (0 a define of an enable, which sets no value; 1 a define with the
    /// value it records; 2 an inverse define of a disable; 3 an output
    /// variable with the value it records -- a check's result where Dickey's
    /// autoconf made the script, which logs no output variables; 4 a
    /// check's result) with the value it records.
    switches: Vec<(String, String, u8, String)>,
}

impl Forms {
    /// The recipe as written: util-linux's with this build.
    fn recipe(&self) -> String {
        util_linux_built_by(&self.build())
    }

    /// The recipe's build section as written.
    fn build(&self) -> String {
        let mut text = String::new();
        let targets = |text: &mut String, key: &str, targets: &str| {
            let _ = write!(
                text,
                "    {key}:\n      targets: [{targets}]\n      verified_in: [Makefile:1]\n"
            );
        };
        if self.makefile {
            text.push_str("  makefile:\n");
            if let Some(directory) = &self.directory {
                let _ = writeln!(text, "    directory: {directory}");
            }
            let _ = write!(
                text,
                "    directories:\n      - variable: PREFIX\n        directory: prefix\n        \
                 verified_in: [Makefile:4]\n      - variable: LIBDIR\n        directory: libdir\n        \
                 relative: {}\n        verified_in: [Makefile:5]\n",
                self.libdir == Libdir::Relative
            );
            if let Some(built) = &self.targets {
                targets(&mut text, "targets", built);
            }
            targets(
                &mut text,
                "install",
                self.install.as_deref().unwrap_or("install"),
            );
        } else {
            text.push_str("  autotools:\n");
            if self.dickey {
                text.push_str("    dickey:\n      verified_in: [configure:4]\n");
            }
            if self.builddir {
                text.push_str("    builddir:\n      verified_in: [configure.ac:28]\n");
            }
            if let Some(empty) = &self.bootstrap {
                let _ = write!(
                    text,
                    "    bootstrap:\n      verified_in: [autogen.sh:4]\n      empty: [{empty}]\n"
                );
            }
            let [older, apart] = self.older;
            if older {
                text.push_str(
                    "    autoconf:\n      version: \"2.69\"\n      verified_in: [configure:1]\n",
                );
            }
            if apart {
                text.push_str("    apart:\n      verified_in: [INSTALL:1]\n");
            }
            if let Some(install) = &self.install {
                targets(&mut text, "install", install);
            }
        }
        text.push_str("    switches:\n");
        for (name, value, form, recorded) in &self.switches {
            let symbol = match (self.makefile, form) {
                (true, _) => String::new(),
                (false, 0) => format!("        define: D_{name}\n"),
                (false, 1) => {
                    format!("        define: D_{name}\n        records: \"{recorded}\"\n")
                }
                (false, 2) => format!("        inverse_define: D_{name}\n"),
                (false, 3 | 4) if self.dickey || *form == 4 => format!(
                    "        checked: whether to build {name}\n        records: \"{recorded}\"\n"
                ),
                (false, _) => {
                    format!("        output: V_{name}\n        records: \"{recorded}\"\n")
                }
            };
            let toggle = match (self.makefile, form) {
                (true, _) => format!("variable: {name}\n        value: \"{value}\""),
                (false, 0) => format!("enable: {name}"),
                (false, 2) => format!("disable: {name}"),
                _ => format!("set: {name}\n        value: \"{value}\""),
            };
            let _ = write!(
                text,
                "      - {toggle}\n        verified_in: [Makefile:2]\n        reason: {{row: \
                 M24.18}}\n{symbol}"
            );
        }
        text
    }

    /// The same with the field `which` changed: each change one the
    /// build's bytes depend on.
    fn changed(&self, which: usize) -> Self {
        let mut other = self.clone();
        match which % 10 {
            // A define's switch enables and an inverse define's disables:
            // neither has a value.
            0 if self.makefile || !matches!(self.switches[0].2, 0 | 2) => {
                other.switches[0].1.push('x');
            }
            1 if !self.makefile && !matches!(self.switches[0].2, 0 | 2) => {
                other.switches[0].3.push('x');
            }
            0..=2 => other.switches[0].0.push('x'),
            3 => {
                other.install = Some(format!("{}x", self.install.as_deref().unwrap_or("install")));
            }
            4 if self.makefile => {
                other.directory = Some(format!("{}x", self.directory.as_deref().unwrap_or("lib")));
            }
            5 if self.makefile => {
                other.targets = Some(format!("{}x", self.targets.as_deref().unwrap_or("all")));
            }
            4 | 5 => other.older[0] = !self.older[0],
            6 if !self.makefile => other.older[1] = !self.older[1],
            7 if self.makefile => {
                other.libdir = match self.libdir {
                    Libdir::Absolute => Libdir::Relative,
                    Libdir::Relative => Libdir::Absolute,
                };
            }
            // A makefile has none of configure's: its variable's value.
            _ if self.makefile => other.switches[0].1.push('y'),
            7 => other.dickey = !self.dickey,
            8 => other.builddir = !self.builddir,
            _ => {
                other.bootstrap = Some(format!("{}x", self.bootstrap.as_deref().unwrap_or("NEWS")));
            }
        }
        other
    }
}

fn forms() -> impl Strategy<Value = Forms> {
    (
        any::<bool>(),
        proptest::option::of("[a-z]{1,6}"),
        any::<[bool; 2]>(),
        proptest::option::of("[a-z]{1,8}"),
        proptest::option::of("[a-z]{1,8}"),
        any::<bool>(),
        any::<(bool, bool)>(),
        proptest::option::of("[A-Z]{1,8}"),
        proptest::collection::vec(
            (
                "[A-Z][A-Z0-9_]{0,7}",
                "[a-z0-9/.,]{1,8}",
                0..5_u8,
                "[a-z0-9 ,]{0,8}",
            ),
            1..5,
        )
        .prop_filter("names apart, none the plan's", |switches| {
            let names: std::collections::BTreeSet<&String> =
                switches.iter().map(|(name, ..)| name).collect();
            let plan_s = [
                "CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "PREFIX", "LIBDIR",
            ];
            names.len() == switches.len()
                && names.iter().all(|name| !plan_s.contains(&name.as_str()))
        }),
    )
        .prop_map(
            |(
                makefile,
                directory,
                older,
                targets,
                install,
                relative,
                (dickey, builddir),
                bootstrap,
                switches,
            )| Forms {
                makefile,
                directory,
                older,
                targets,
                install,
                libdir: if relative {
                    Libdir::Relative
                } else {
                    Libdir::Absolute
                },
                dickey,
                builddir,
                bootstrap,
                switches,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// A recipe written with the new forms -- a makefile's directory, its
    /// directory variables absolute or relative, targets and variables;
    /// configure's older autoconf, its build apart and its install
    /// targets; the values a define, an inverse define, an output variable
    /// and a check's result record; a script by Dickey's autoconf,
    /// configured in place, bootstrapped -- is planned to the same key each
    /// time it is read, and a change of any one of them changes the key, so
    /// that a changed field rebuilds and an unchanged recipe is reused (brief
    /// recipekinds, item 3 and its tests;
    /// decision 0056). Its inputs: property over generated
    /// recipes, each changed in one field; what decides: the invariant that a
    /// key names everything its result is made of.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: property. Oracle: invariant.
    #[test]
    fn a_new_form_s_every_field_is_in_the_key(generated in forms(), which in 0..10_usize) {
        let keyed = |forms: &Forms| {
            read("formed", &forms.recipe()).map_or_else(
                |refused| panic!("{}\n{}", forms.recipe(), atomos_error::said(&refused)),
                |recipe| keys(&recipe),
            )
        };
        let key = keyed(&generated);
        prop_assert_eq!(key, keyed(&generated), "the same each time");
        let changed = generated.changed(which);
        prop_assert_ne!(key, keyed(&changed), "{:?}", changed);
    }
}

/// A step's kind, as the recipes page's table of a plan's steps names it
/// (`docs/build/recipes.md`, "A plan's steps, by kind"): every kind of
/// [`Step`], so that a kind the plan gains is named here before it
/// compiles.
fn kind_of(step: &Step) -> &'static str {
    match step {
        Step::Run { .. } => "run",
        Step::Capture { .. } => "capture",
        Step::Hold { .. } => "hold",
        Step::Unpack { .. } => "unpack",
        Step::Remove { .. } => "remove",
        Step::Accepts { .. } => "accepts",
        Step::Create { .. } => "create",
        Step::Certificate { .. } => "certificate",
        Step::Configure { .. } => "configure",
        Step::Write { .. } => "write",
        Step::Install { .. } => "install",
        Step::Link { .. } => "link",
        Step::SeparateDebug => "separate-debug",
    }
}

/// One item of a kind's row in the recipes page's table: a step's kind or
/// a group of items, and how often it comes -- at least and at most.
#[derive(Debug)]
struct Item {
    /// The step's kind, or the group.
    what: Either,
    /// At least, and at most (none: no bound).
    times: (usize, Option<usize>),
}

/// A step's kind, or a group of items in parentheses.
#[derive(Debug)]
enum Either {
    Kind(String),
    Group(Vec<Item>),
}

impl Item {
    /// The item a word of the table writes: `run`, `run?`, `unpack*`,
    /// `run+`, `(create* run)?`.
    fn written(word: &str) -> Self {
        let (body, times) = match word.chars().last() {
            Some('?') => (&word[..word.len() - 1], (0, Some(1))),
            Some('*') => (&word[..word.len() - 1], (0, None)),
            Some('+') => (&word[..word.len() - 1], (1, None)),
            _ => (word, (1, Some(1))),
        };
        let what = match body
            .strip_prefix('(')
            .and_then(|body| body.strip_suffix(')'))
        {
            Some(group) => Either::Group(group.split(' ').map(Self::written).collect()),
            None => Either::Kind(body.to_owned()),
        };
        Self { what, times }
    }

    /// Each length of a beginning of `steps` that the item takes once.
    fn once(&self, steps: &[&str]) -> Vec<usize> {
        match &self.what {
            Either::Kind(kind) => {
                if steps.first() == Some(&kind.as_str()) {
                    vec![1]
                } else {
                    Vec::new()
                }
            }
            Either::Group(items) => (0..=steps.len())
                .filter(|&length| sequence(items, &steps[..length]))
                .collect(),
        }
    }
}

/// Whether `steps` are the sequence `items` write, whole.
fn sequence(items: &[Item], steps: &[&str]) -> bool {
    let Some((item, rest)) = items.split_first() else {
        return steps.is_empty();
    };
    let (least, most) = item.times;
    // Where the item may have ended after `count` times.
    let mut ends = vec![0_usize];
    let mut count = 0;
    loop {
        if count >= least && ends.iter().any(|&end| sequence(rest, &steps[end..])) {
            return true;
        }
        if Some(count) == most {
            return false;
        }
        let mut next: Vec<usize> = (ends.iter())
            .flat_map(|&end| {
                item.once(&steps[end..])
                    .into_iter()
                    .map(move |taken| end + taken)
            })
            .collect();
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return false;
        }
        if next == ends {
            // The item takes nothing more: as often again as it must, it
            // ends where it ends now.
            return ends.iter().any(|&end| sequence(rest, &steps[end..]));
        }
        ends = next;
        count += 1;
    }
}

/// The recipes page's table of a plan's steps, by kind: each build
/// system's kind with its row's items.
fn steps_by_kind() -> std::collections::BTreeMap<String, Vec<Item>> {
    let page =
        std::fs::read_to_string(std::path::Path::new(HERE).join("../../docs/build/recipes.md"))
            .expect("the recipes' page");
    let (_, table) = page
        .split_once("### A plan's steps, by kind\n")
        .expect("the page's table of a plan's steps");
    table
        .lines()
        .skip_while(|line| !line.starts_with("| Kind |"))
        .skip(2)
        .take_while(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.split(" | ").collect();
            let kind = cells[0].trim_start_matches("| ").trim_matches('`');
            let items = (cells[1].trim_end_matches(" |").split("` `"))
                .map(|word| Item::written(word.trim_matches('`')))
                .collect();
            (kind.to_owned(), items)
        })
        .collect()
}

/// The steps of `recipe`'s plan for an image, each by its kind. The plan
/// is taken apart whole, every field named and none passed over by `..`:
/// a part a plan gains -- a list of steps beside its build's, as the
/// release's own tests once had -- is named here before this compiles
/// (REQ-BUILD-738, held by this construction and the plans' golden).
fn kinds(recipe: &Recipe) -> Vec<&'static str> {
    let Plan {
        environment: _,
        steps,
        outputs: _,
        effective: _,
    } = plan(recipe, &BASE);
    steps.iter().map(kind_of).collect()
}

/// Verifies: REQ-BUILD-735. Technique: exhaustive -- every recipe of
/// `data/recipes`, the line's and the toolchain's, each planned for an
/// image. Oracle: specification -- the recipes page's table of a plan's
/// steps by kind: each recipe's plan is its kind's row, in its order
/// (D-20261225-0414-8), and the table names every kind of build. The test
/// holds the order of the steps by their kinds; that none of them runs the
/// release's own tests is REQ-BUILD-738's, held by the construction -- the
/// reader's `deny_unknown_fields`, and `Plan`'s fields and `Step`'s
/// variants named whole here ([`kinds`], [`kind_of`]) -- and by the plans'
/// golden, which shows every step's command.
#[test]
fn every_recipe_s_plan_is_its_kind_s_build_steps_alone() {
    let rows = steps_by_kind();
    let named: Vec<&str> = rows.keys().map(String::as_str).collect();
    assert_eq!(
        named,
        [
            "autotools",
            "cargo",
            "cmake",
            "go",
            "headers",
            "kernel",
            "make",
            "makefile",
            "meson"
        ]
    );
    let mut seen = std::collections::BTreeSet::new();
    let line = atomos_base_line::recipes().expect("the line's recipes");
    let toolchain = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    for recipe in line.iter().chain(&toolchain) {
        let kind = recipe.build.kind();
        let steps = kinds(recipe);
        assert!(
            sequence(&rows[kind], &steps),
            "{}, a {kind} build: {steps:?}",
            recipe.name
        );
        seen.insert(kind);
    }
    // The recipes build by every kind the table names: the kernel's
    // headers are the toolchain's.
    assert_eq!(seen.len(), named.len(), "{seen:?}");
    // The reader of the table is held to it: a step the row does not name,
    // or one it names left out, is no sequence of it.
    let meson = &rows["meson"];
    assert!(sequence(
        meson,
        &["run", "hold", "run", "run", "separate-debug"]
    ));
    assert!(!sequence(
        meson,
        &["run", "hold", "run", "run", "run", "separate-debug"]
    ));
    assert!(!sequence(meson, &["run", "run", "run", "separate-debug"]));
    let autotools = &rows["autotools"];
    let plain = ["run", "hold", "run", "run", "separate-debug"];
    assert!(sequence(autotools, &plain));
    assert!(sequence(
        autotools,
        &[["create", "run"].as_slice(), &plain].concat()
    ));
    assert!(!sequence(
        autotools,
        &[["create"].as_slice(), &plain].concat()
    ));
    // A group that may take nothing, wanted at least once, takes nothing.
    let any_runs = [Item::written("(run*)+")];
    assert!(sequence(&any_runs, &[]));
    assert!(sequence(&any_runs, &["run", "run"]));
    assert!(!sequence(&any_runs, &["hold"]));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-735. Technique: property -- recipes generated
    /// with the new forms (a makefile's directory and targets; configure's
    /// older autoconf, its build apart, Dickey's script, a bootstrap).
    /// Oracle: specification -- the recipes page's table of a plan's steps
    /// by kind: the plan of each is its kind's row, in its order. That no
    /// step runs the release's own tests this does not judge: it is
    /// REQ-BUILD-738's, held by the construction and the plans' golden.
    #[test]
    fn a_generated_recipe_s_plan_is_its_kind_s_build_steps_alone(generated in forms()) {
        let recipe = read("formed", &generated.recipe()).map_err(|refused| {
            TestCaseError::fail(format!("{}\n{}", generated.recipe(), atomos_error::said(&refused)))
        })?;
        let kind = recipe.build.kind();
        let steps = kinds(&recipe);
        prop_assert!(sequence(&steps_by_kind()[kind], &steps), "{kind}: {steps:?}");
    }
}

/// Requirement: a recipe names the upstream project its features are owned
/// by (roadmap M15.65), never its own name in its place: one that names none
/// is refused. Technique: a breaker of the line's own recipe. Oracle: the
/// module's rules.
#[test]
fn a_recipe_that_names_no_upstream_project_is_refused() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let text = openssl.replacen("project: openssl\n", "", 1);
    let refused = read("openssl", &text).expect_err("no project");
    let said = atomos_error::said(&refused);
    assert!(said.contains("missing field `project`"), "{said}");
}

/// Requirement: a recipe is refused where it contradicts itself: a claim
/// about its release with no citation, a `from` outside cargo or missing
/// in it or leaving the release's directory, a directory of cargo's, a mode
/// that is not four octal digits, nothing made (Go's own cases:
/// `go::a_go_recipe_that_contradicts_itself_is_refused_at_its_line`).
/// Technique: breakers of the line's own recipe. Oracle: the module's rules.
#[test]
fn a_recipe_that_contradicts_itself_is_refused_at_its_line() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let zlib = include_str!("../data/recipes/zlib-rs.yaml");
    // Everything before its outputs, which then make nothing.
    let outputs = zlib.find("outputs:\n").expect("zlib-rs's outputs");
    for (text, says) in [
        (openssl.replace("[LICENSE.txt:2-3]", "[]"), "says nowhere"),
        // A switch without its reason (recipeeffective, item 1).
        (
            openssl.replacen("        reason: {decision: D-20261210-0000-2}\n", "", 1),
            "line 47, column 9: missing field `reason`",
        ),
        (
            openssl.replace(
                "    - file: /usr/bin/openssl\n      mode: \"0755\"\n",
                "    - file: /usr/bin/openssl\n      mode: \"0755\"\n      from: apps/openssl\n",
            ),
            "only there",
        ),
        (
            zlib.replace("      from: target/release/libz.so.1\n", ""),
            "only there",
        ),
        // A file taken from outside the release's directory: above it, or
        // by an absolute path.
        (
            zlib.replace("from: target/release/libz.so.1", "from: ../../libz.so.1"),
            "climbs no higher",
        ),
        (
            zlib.replace("from: target/release/libz.so.1", "from: /etc/passwd"),
            "climbs no higher",
        ),
        // Every claim about the release cites it: the platform, the
        // install's targets, a library's link, a constraint.
        (
            openssl.replace("[Configurations/10-main.conf:888-897]", "[]"),
            "says nowhere",
        ),
        (
            openssl.replace("[\"Configurations/unix-Makefile.tmpl:669,707\"]", "[]"),
            "says nowhere",
        ),
        (
            zlib.replace("[libz-rs-sys-cdylib/README.md:152-174]", "[]"),
            "says nowhere",
        ),
        // A directory of a build that installs nothing itself.
        (
            zlib.replace(
                "  development:\n",
                "  development:\n    - directory: /usr/include/z\n",
            ),
            "no directory of their build",
        ),
        (
            openssl.replace("mode: \"0755\"", "mode: \"+755\""),
            "no mode",
        ),
        (
            format!("{}outputs:\n  runtime: []\n", &zlib[..outputs]),
            "a recipe makes something",
        ),
        (
            openssl.replace("released: 2026-12-01T14:25:36Z\n", ""),
            "released",
        ),
        (
            openssl.replace("released: 2026-12-01T14:25:36Z", "released: 2026-12-01"),
            "no moment",
        ),
        // A version the release index cannot write, refused here and not
        // at the release (the review of block baseindex, finding 4).
        (
            openssl.replace("version: 3.5.10\n", "version: \"3.5.10:rc1\"\n"),
            "no version",
        ),
    ] {
        let refused = read("openssl", &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}

/// Requirement: a recipe whose name is not its file's is refused saying
/// both. Technique: a single case. Oracle: the module's rules.
#[test]
fn a_misnamed_recipe_says_both_names() {
    let misnamed = atomos_recipe::Refused::Misnamed {
        name: "a".to_owned(),
        said: "b".to_owned(),
    };
    assert_eq!(
        misnamed.to_string(),
        "a: the recipe names itself b, and its file is a.yaml"
    );
}

/// Requirement: a recipe's profile fits it -- a departure of its language
/// that sets no key twice and chooses no processor's features, a
/// constraint with its citation -- every recipe has its tuning row (why its
/// project's release stands, or its departures, never neither and never
/// both), and names release flags exactly where its build system's
/// configuration sets them only for an empty environment (M24.55; decision
/// 0300, point 10). Technique: breakers of the line's own recipes, one per
/// refusal. Oracle: the crate's rules.
#[test]
fn a_recipe_s_profile_that_does_not_fit_or_lacks_its_tuning_row_is_refused() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let zlib = include_str!("../data/recipes/zlib-rs.yaml");
    for (text, says) in [
        // A departure that does not fit its language, a constraint
        // without its citation.
        (
            reprofiled(
                openssl,
                "  departures:\n    - add: lto=thin\n      measurement: 1\n",
            ),
            "not a setting this recipe can add",
        ),
        (
            reprofiled(
                openssl,
                "  constraints:\n    - remove: -g\n      verified_in: []\n",
            ),
            "says nowhere",
        ),
        // A Rust key set twice, the second value deciding by its order.
        (
            reprofiled(
                zlib,
                "  departures:\n    - add: lto=thin\n      measurement: 1\n",
            ),
            "not a setting this recipe can add",
        ),
        // A feature of the processor, which only the baseline chooses.
        (
            reprofiled(
                openssl,
                "  departures:\n    - add: -mavx512f\n      measurement: 1\n",
            ),
            "chooses a processor or its features",
        ),
        // Every recipe has its tuning row (M24.55): why its release
        // stands, or its departures -- never neither, never both.
        (
            without_block(openssl, "profile:"),
            "every recipe has its tuning row",
        ),
        (
            reprofiled(
                openssl,
                "  kept: none measured\n  release:\n    flags: [-O3]\n    verified_in: [Configure:1]\n  \
                 departures:\n    - add: -fno-plt\n      measurement: 1\n",
            ),
            "its departures are its tuning row",
        ),
        (
            openssl.replace(
                "        reason: {decision: D-20261210-0000-2}\n",
                "        reason: {measurement: 449}\n",
            ),
            "its departures are its tuning row",
        ),
        // Release flags where the build system's configuration sets them
        // only for an empty environment, and only there.
        (
            without_block(openssl, "  release:"),
            "a make build names the flags its project's configuration sets",
        ),
        (
            reprofiled(
                zlib,
                "  kept: none measured\n  release:\n    flags: [-O3]\n    verified_in: [Cargo.toml:1]\n",
            ),
            "a cargo build names no release flags",
        ),
    ] {
        let refused = read("openssl", &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}

/// Requirement: a recipe departs from its project's release only by a
/// measured way: a meson or `CMake` build's level by its build system's
/// option, said why for each kind; no switch sets the build type the plan
/// passes; a switch of the release's LTO stands only with a measurement;
/// no constraint, which needs a citation alone, removes the release's own
/// flags; and a departure that removes the level puts another in its place
/// (M24.55; review of fix round 1, findings 2 to 4). Technique: breakers of
/// the line's own recipes, one per refusal. Oracle: the rule of the tuning
/// row; meson passes `optimization` before the environment's flags,
/// `CMake` its build type's after them.
#[test]
fn a_recipe_departs_from_its_release_only_by_a_measured_way() {
    let brotli = include_str!("../data/recipes/brotli.yaml");
    let systemd = include_str!("../data/recipes/systemd.yaml");
    let pcre2 = include_str!("../data/recipes/pcre2.yaml");
    let xz = include_str!("../data/recipes/xz.yaml");
    let release = "  release:\n    flags: [-O2]\n    verified_in: [configure:1]\n";
    let switched = |text: &str, first: &str, switch: &str| {
        let added = text.replacen(first, &format!("{switch}{first}"), 1);
        assert_ne!(added, text, "{first}");
        added
    };
    for (text, says) in [
        (
            reprofiled(
                brotli,
                "  departures:\n    - add: -Os\n      measurement: 1\n",
            ),
            "-Os: a cmake build's optimisation is its build system's option -- CMake passes its \
             build type's flags after the environment's",
        ),
        (
            reprofiled(
                systemd,
                "  departures:\n    - add: -O3\n      measurement: 1\n",
            ),
            "-O3: a meson build's optimisation is its build system's option -- its optimization \
             option, the one way",
        ),
        (
            switched(
                pcre2,
                "      - enable: BUILD_SHARED_LIBS\n",
                "      - set: CMAKE_BUILD_TYPE\n        value: MinSizeRel\n        \
                 verified_in: [CMakeLists.txt:1]\n        reason: {row: M24.18}\n",
            ),
            "CMAKE_BUILD_TYPE: every cmake build is configured with -DCMAKE_BUILD_TYPE=Release",
        ),
        (
            switched(
                systemd,
                "      - set: mode\n",
                "      - set: b_lto\n        value: \"true\"\n        verified_in: \
                 [meson.build:1]\n        reason: {decision: D-20261210-0000-2}\n",
            ),
            "b_lto: an option of the build's release configuration",
        ),
        (
            reprofiled(
                xz,
                &format!(
                    "{release}  departures:\n    - add: -fno-plt\n      measurement: 1\n  \
                     constraints:\n    - remove: -O2\n      verified_in: [configure:2]\n"
                ),
            ),
            "-O2 is its project's own release flag or the build's optimisation level, which no \
             constraint removes",
        ),
        (
            reprofiled(
                xz,
                &format!("{release}  departures:\n    - remove: -O2\n      measurement: 1\n"),
            ),
            "-O2 is the build's optimisation level, which a departure removes only to put \
             another in its place",
        ),
    ] {
        let refused = read("xz", &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}

/// Requirement: a file taken from within the release's directory is taken
/// however it is written: with `.` and an empty part, or climbing no higher
/// than the release. Technique: the line's own recipe with each spelling.
/// Oracle: the module's rules -- read, not refused.
#[test]
fn a_file_from_within_the_release_is_taken_however_written() {
    let zlib = include_str!("../data/recipes/zlib-rs.yaml");
    for from in [
        "./target//release/libz.so.1",
        "../libz-rs-sys-cdylib/target/release/libz.so.1",
    ] {
        let text = zlib.replace("from: target/release/libz.so.1", &format!("from: {from}"));
        read("zlib-rs", &text)
            .unwrap_or_else(|error| panic!("{from}: {}", atomos_error::said(&error)));
    }
}

/// Requirement: what each recipe's plan makes is linked as
/// the profile asks -- position-independent, RELRO, bound at once, its stack
/// not executable (brief: readelf-style positive checks; decision 0300).
/// Technique: oracle over real outputs: one binary of each recipe that has
/// one kept, built by its blessed plan on a build VM -- OpenSSL's and
/// util-linux's with the host's GCC 14, zlib-rs's and libbz2-rs's with the
/// host's Clang (2026-12-24), kbd's loadkeys with it too (2026-12-26),
/// each standing in for M24.5's toolchain --
/// kept as a header skeleton -- every byte the loader does
/// not read for these protections zeroed and the section headers dropped;
/// readelf said the same of each skeleton as of its binary (M24.2's
/// evidence build). Oracle: the System V gABI's definitions, read by
/// `atomos_elf::hardening`. CET's two features are not asserted:
/// Debian's `crti.o`, `crtn.o` and `libc_nonshared.a` carry no property
/// note, and the linker gives a library only the features every object of
/// it has -- M24.5's glibc is built with them.
#[test]
fn each_recipe_s_outputs_are_linked_hardened() {
    for (recipe_name, file, program) in [
        ("openssl", "openssl", true),
        ("openssl", "legacy.so", false),
        ("util-linux-libraries", "libuuid.so.1.3.0", false),
        ("zlib-rs", "libz.so.1", false),
        ("libbz2-rs", "libbz2.so.1.0", false),
        ("kbd", "loadkeys", true),
    ] {
        // The fixture is one of the outputs its recipe declares.
        let declared = recipe(recipe_name);
        assert!(
            declared
                .outputs
                .all()
                .any(|output| output.path.to_string().ends_with(&format!("/{file}"))),
            "{recipe_name} declares {file}"
        );
        let bytes = std::fs::read(
            std::path::Path::new(HERE)
                .join("tests/fixtures/outputs")
                .join(file),
        )
        .expect("the fixture");
        let hardening = atomos_elf::hardening(&bytes).expect("an ELF file");
        assert!(hardening.position_independent, "{file}: PIE");
        assert!(hardening.relro, "{file}: RELRO");
        assert!(hardening.bind_now, "{file}: BIND_NOW");
        assert!(
            hardening.stack_not_executable,
            "{file}: no executable stack"
        );
        // The program names its loader; a library none.
        let loaded = atomos_elf::read(&bytes).expect("an ELF file");
        assert_eq!(loaded.interpreter.is_some(), program, "{file}");
    }
}

/// Requirement: what kbd's recipe lays loads no library by `dlopen`, since
/// its build declares none (roadmap M24.19: the four decompression
/// libraries off); a build that saw a library of its host does
/// (configure.ac:295-301@v2.10.0 looks for libbz2 whatever
/// `--without-bzip2` says), which 02-hermeticsandbox's check of an output's
/// dlopen names against its declared inputs refuses. Technique: oracle over
/// real outputs, both loadkeys of the plan's build on atomos-build12
/// (2026-12-26), kept as header skeletons: one in a build root without
/// libbz2, one on the host as it is. Oracle: the UAPI group's ELF dlopen
/// metadata, read by `atomos_elf::dlopen`, as `readelf -n` printed it
/// for each binary.
#[test]
fn kbd_s_programs_load_no_library_by_dlopen() {
    let outputs = std::path::Path::new(HERE).join("tests/fixtures/outputs");
    let read = |file: &str| {
        let bytes = std::fs::read(outputs.join(file)).expect("the fixture");
        atomos_elf::dlopen(&bytes).expect("its notes")
    };
    assert_eq!(read("loadkeys"), []);
    let host = read("loadkeys-host-libbz2");
    let named: Vec<(Option<&str>, &[String])> = host
        .iter()
        .map(|each| (each.feature.as_deref(), each.sonames.as_slice()))
        .collect();
    assert_eq!(named, [(Some("bzip2"), &["libbz2.so.1".to_owned()][..])]);
}

/// Requirement: each departure's measurement resolves to a measurement
/// document (brief M24.55: "each departure's measurement id resolves to a
/// measurement document"). Technique: every departure of the profile and
/// every switch a measurement chose, of the line's recipes and its
/// toolchain's. Oracle:
/// `docs/measurements/`, whose records are named by their four digits.
#[test]
fn every_departure_s_measurement_is_a_record_of_the_measurements() {
    let records: Vec<String> =
        std::fs::read_dir(std::path::Path::new(HERE).join("../../docs/measurements"))
            .expect("the measurements")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| {
                std::path::Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension == "md")
            })
            .collect();
    let mut cited = Vec::new();
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    for recipe in recipes {
        let measured = recipe
            .profile
            .departures
            .iter()
            .map(|departure| departure.measurement)
            .chain(measured_switches(&recipe).map(|(_, measurement)| measurement))
            .collect::<Vec<_>>();
        for measurement in measured {
            assert!(
                records
                    .iter()
                    .any(|name| name.starts_with(&format!("{measurement}-"))),
                "{}: measurement {measurement} is no record of docs/measurements",
                recipe.name
            );
            cited.push(format!("{} {measurement}", recipe.name));
        }
    }
    // The line departs somewhere: glibc, for its tunables' test.
    assert!(cited.contains(&"glibc 0355".to_owned()), "{cited:?}");
}

/// Requirement: the profile's bounds of trailing arrays,
/// `-fstrict-flex-arrays=3`, is left out only for the release whose source
/// cannot take it, and at the strongest level that release builds with
/// (D-20261227-1936, Nick, 2026-12-27 19:36: elfutils from its official
/// release, with an exception for `-fstrict-flex-arrays`; the coordinator's
/// flex-1 (a): each departure stands in its recipe with its evidence and is
/// checked again at every new release); every other setting of the profile
/// is elfutils' too, its link's `--gc-sections` among them (the
/// coordinator's ruling of 2026-12-28: a foreign suite is not run,
/// D-20261225-0414-8, so its own test reading its debug information is no
/// reason to depart). Technique: every departure of the line's and the
/// toolchain's recipes that removes the bounds' setting, and every
/// departure of elfutils', with its recipe's release, against the one
/// release measured. Oracle: measurement 0468 -- elfutils 0.197 does not
/// build under level 3 (its `[0]` trailing arrays of `Elf_Scn`,
/// `Dwarf_Lines` and `Dwarf_Files` indexed past their size, its own
/// `-Werror=array-bounds`) and builds under level 2.
#[test]
fn elfutils_departs_from_the_profile_only_for_the_release_that_needs_it() {
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let departed: Vec<String> = recipes
        .iter()
        .flat_map(|recipe| {
            recipe
                .profile
                .departures
                .iter()
                .filter(|departure| {
                    recipe.name.as_str() == "elfutils"
                        || departure
                            .remove
                            .as_ref()
                            .is_some_and(|setting| setting.as_str() == "-fstrict-flex-arrays=3")
                })
                .map(move |departure| {
                    format!(
                        "{} {} removes {}, adds {} by measurement {}",
                        recipe.name,
                        recipe.version,
                        departure
                            .remove
                            .as_ref()
                            .map_or("nothing", |setting| setting.as_str()),
                        departure
                            .add
                            .as_ref()
                            .map_or("nothing", |setting| setting.as_str()),
                        departure.measurement
                    )
                })
        })
        .collect();
    assert_eq!(
        departed,
        [
            "elfutils 0.197 removes -fstrict-flex-arrays=3, adds -fstrict-flex-arrays=2 by \
             measurement 0468",
        ],
        "a new release is built under the profile first, -fstrict-flex-arrays=3: where it \
         builds, the departure goes; where not, the cause is shown for that release, the \
         strongest level it builds with measured again, and named here"
    );
}

/// Requirement: every program of a recipe's build is given the moment its
/// project signed the release as `SOURCE_DATE_EPOCH`, and the recipe's key
/// moves with it (M24.7; Q-277 as amended by decision 0300: a recipe
/// carries its source release's date). Technique: examples of the line's
/// own recipes, each moment changed alone. Oracle: the reproducible-builds
/// specification's variable, and the moment each recipe cites: its
/// project's own signature where it signs, as `gpg --list-packets` read it
/// on 2026-12-24 (OpenSSL's `.asc`, kernel.org's `.tar.sign`, zlib-rs's
/// signed tag) and on 2026-12-26 (Mesa's `.sig`, elfutils', libdrm's,
/// Wayland's, wayland-protocols'), and its announcement where it signs
/// nothing (`announced`: the commit of a lightweight tag, SPIRV's and the
/// Vulkan loader's; the annotated tag's own date, the Vulkan headers').
#[test]
fn every_program_of_a_recipe_s_build_is_given_its_release_s_moment() {
    let mut moments = Vec::new();
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let planned = plan(&recipe, &BASE);
        let seconds = recipe.released.seconds();
        assert_eq!(
            planned.environment.first(),
            Some(&("SOURCE_DATE_EPOCH".to_owned(), seconds.to_string())),
            "{}",
            recipe.name
        );
        let mut later = recipe.clone();
        later.released = Moment::try_from("2027-01-01T00:00:00Z".to_owned()).expect("a moment");
        assert_ne!(
            key(&recipe, &BASE, &[0; 32], &[0; 32]),
            key(&later, &BASE, &[0; 32], &[0; 32]),
            "{}",
            recipe.name
        );
        moments.push((recipe.name.to_string(), seconds));
    }
    assert_eq!(
        moments,
        [
            ("brotli".to_owned(), 1_792_610_854),
            ("curl".to_owned(), 1_796_798_847),
            ("elfutils".to_owned(), 1_792_454_242),
            ("expat".to_owned(), 1_795_456_668),
            ("gmp".to_owned(), 1_690_719_513),
            ("jemalloc".to_owned(), 1_789_669_890),
            ("k3s".to_owned(), 1_796_935_379),
            ("kbd".to_owned(), 1_779_694_828),
            ("libbz2-rs".to_owned(), 1_797_362_862),
            ("libcap-ng".to_owned(), 1_796_143_491),
            ("libcap".to_owned(), 1_775_412_590),
            ("libdrm".to_owned(), 1_780_044_610),
            ("libffi".to_owned(), 1_796_390_073),
            ("libgcrypt".to_owned(), 1_796_652_645),
            ("libglvnd".to_owned(), 1_797_013_151),
            ("libpsl".to_owned(), 1_786_727_419),
            ("libseccomp".to_owned(), 1_795_206_333),
            ("libtirpc".to_owned(), 1_789_309_279),
            ("libva".to_owned(), 1_783_498_558),
            ("libxcrypt".to_owned(), 1_762_795_951),
            ("linux".to_owned(), 1_797_684_761),
            ("lz4".to_owned(), 1_794_289_748),
            ("mesa-clc".to_owned(), 1_797_891_068),
            ("mesa".to_owned(), 1_797_891_068),
            ("mpfr".to_owned(), 1_742_462_545),
            ("ncurses".to_owned(), 1_767_174_573),
            ("openssl".to_owned(), 1_796_135_136),
            ("pcre2".to_owned(), 1_797_328_417),
            ("spirv-headers".to_owned(), 1_795_209_277),
            ("spirv-llvm-translator".to_owned(), 1_795_700_379),
            ("spirv-tools".to_owned(), 1_795_533_365),
            ("systemd".to_owned(), 1_797_518_573),
            ("util-linux-libraries".to_owned(), 1_789_987_631),
            ("vulkan-headers".to_owned(), 1_797_565_990),
            ("vulkan-loader".to_owned(), 1_797_573_575),
            ("wayland-protocols".to_owned(), 1_793_289_692),
            ("wayland".to_owned(), 1_784_215_525),
            ("xz".to_owned(), 1_796_314_337),
            ("zlib-rs".to_owned(), 1_797_362_165),
            ("zstd".to_owned(), 1_795_475_515),
        ]
    );
}

/// Requirement: every recipe of the line can be signed into its line's
/// release index: its name and its version are the index's words (M24.7;
/// the review of block baseindex, finding 4). Technique: examples, the
/// line's own recipes. Oracle: `atomos_release_index::Word`, the index's
/// one grammar.
#[test]
fn every_recipe_of_the_line_is_named_in_the_index_s_words() {
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        for word in [recipe.name.as_str(), recipe.version.as_str()] {
            assert!(
                atomos_release_index::Word::new(word).is_some(),
                "{}: {word}",
                recipe.name
            );
        }
    }
}

/// Short texts over the bytes either grammar names and some it refuses,
/// and the bound's lengths: where a recipe's version and the index's word
/// could part.
fn versions() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9._+~:@,=/ -]{0,12}",
        (127..=129_usize).prop_map(|length| "1".repeat(length)),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: a recipe's version reads exactly when the release
    /// index can write it, so that a version is refused at its recipe's
    /// line and never first at the release (the review of block baseindex,
    /// finding 4). Technique: property, a differential of the two
    /// grammars. Oracle: `atomos_release_index::Word::new`.
    #[test]
    fn a_recipe_s_version_is_a_word_of_the_index_and_no_other(text in versions()) {
        prop_assert_eq!(
            Version::try_from(text.clone()).is_ok(),
            atomos_release_index::Word::new(&text).is_some(),
            "{:?}",
            text
        );
    }
}
