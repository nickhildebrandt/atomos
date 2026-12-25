// SPDX-License-Identifier: Apache-2.0

//! The base line's recipes across the crate's modules: the line's own data
//! files, the golden of their plans, the key's and the compile line's
//! properties, the plans of each build system's kind, a recipe that
//! contradicts itself, and what the recipes' plans made, read back.

mod common;

use std::fmt::Write as _;

use atomos_recipe::compiler::Compiler;
use atomos_recipe::effective::Format;
use atomos_recipe::line::{self, BASE};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::profile::{BuildProfile, Language, PROFILE};
use atomos_recipe::reason::Reason;
use atomos_recipe::value::{Moment, Version};
use atomos_recipe::{Inputs, Line, Recipe, read};
use proptest::prelude::*;

use common::blessed;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

fn recipe(name: &str) -> Recipe {
    line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == name)
        .expect("the recipe")
}

/// Requirement: the base line is exactly its data files, each a recipe
/// named by its file, whose keys and tag objects the line carries (brief:
/// "Port three recipes"; M24.18's core libraries since). Technique:
/// reading the repository's own data.
/// Oracle: the directory listing.
#[test]
fn the_line_is_its_data_files_each_a_recipe_whose_keys_it_carries() {
    let [recipes, keys, tags] = line::files();
    for (place, compiled) in [("recipes", recipes), ("keys", keys), ("tags", tags)] {
        let mut listed: Vec<String> =
            std::fs::read_dir(std::path::Path::new(HERE).join("data").join(place))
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
        assert_eq!(compiled, listed, "data/{place}");
    }
    let recipes = line::recipes().expect("the line's recipes");
    for recipe in &recipes {
        // A project that signs nothing names no key; every key named is
        // carried.
        if let Some(key) = recipe.source.authentication.key() {
            assert!(line::key(key.file.as_str()).is_some(), "{}", key.file);
        }
        if let atomos_recipe::source::Authentication::Tag(tag) = &recipe.source.authentication {
            assert!(line::tag(tag.file.as_str()).is_some(), "{}", tag.file);
        }
    }
    assert!(line::key("nothing.asc").is_none() && line::tag("nothing.tag").is_none());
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
    for recipe in line::recipes().expect("the line's recipes") {
        let _ = writeln!(
            text,
            "== {} {} ({}, {} build, check: {})",
            recipe.name,
            recipe.version,
            recipe.tag,
            recipe.build.kind(),
            recipe.check
        );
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
    blessed(
        &std::path::Path::new(HERE).join("tests/fixtures/plans/plans.txt"),
        &text,
    );
}

/// Requirement: `read_recipe`'s seeds are the line's own recipes, so that
/// the fuzzer starts from what the reader must take (CONTRIBUTING §7: a
/// fuzz target for every parser). Technique: the corpus held to the data,
/// blessed with `ATOMOS_BLESS=1`. Oracle: the data files.
#[test]
fn the_fuzz_target_s_seeds_are_the_line_s_recipes() {
    let corpus = std::path::Path::new(HERE).join("../../fuzz/corpus/read_recipe");
    let [recipes, ..] = line::files();
    for file in recipes {
        let text =
            std::fs::read_to_string(std::path::Path::new(HERE).join("data/recipes").join(&file))
                .expect("the recipe");
        blessed(&corpus.join(&file), &text);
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

fn inputs<'a>(environment: &'a [u8; 32], epoch: &'a [u8]) -> Inputs<'a> {
    Inputs { environment, epoch }
}

/// A profile other than the line's in one setting.
const OTHER_PROFILE: BuildProfile = BuildProfile {
    compile: &["-O3"],
    ..PROFILE
};

/// Requirement: each recipe of the line has a key of its own, the same each
/// time and another for another epoch (decision 0056: "the engine's code
/// that ran it"). Technique: examples of the line's own recipes, beside the
/// property test, which the coverage stage does not run. Oracle: equality.
#[test]
fn the_line_s_keys_are_each_recipe_s_own_and_stable() {
    let keys: Vec<[u8; 32]> = line::recipes()
        .expect("the line's recipes")
        .iter()
        .map(|recipe| {
            let key = recipe.key(&BASE, inputs(&[0; 32], b"epoch"));
            assert_eq!(key, recipe.key(&BASE, inputs(&[0; 32], b"epoch")));
            assert_ne!(key, recipe.key(&BASE, inputs(&[0; 32], b"another")));
            key
        })
        .collect();
    let distinct: std::collections::BTreeSet<&[u8; 32]> = keys.iter().collect();
    assert_eq!(distinct.len(), keys.len(), "two recipes share a key");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: a recipe's key changes with every input -- source,
    /// switch, environment, baseline, build profile, epoch (brief) -- and
    /// with nothing that makes no other bytes: the watch, a citation, the
    /// licence, a switch's reason (recipeeffective, item 1).
    /// Technique: property, each input changed alone. Oracle: the
    /// invariant that a key names everything its result is made of
    /// (decision 0056).
    #[test]
    fn a_recipe_s_key_changes_with_every_input(
        environment in any::<[u8; 32]>(),
        other_environment in any::<[u8; 32]>(),
        epoch in proptest::collection::vec(any::<u8>(), 0..16),
        other_epoch in proptest::collection::vec(any::<u8>(), 0..16),
        which in 0..64_usize,
        flip in 0..32_usize,
        drop_switch in 0..16_usize,
    ) {
        let line = line::recipes().expect("the line");
        let recipe = line[which % line.len()].clone();
        let key = |recipe: &Recipe, line: &Line, environment: &[u8; 32], epoch: &[u8]| {
            recipe.key(line, inputs(environment, epoch))
        };
        let base = key(&recipe, &BASE, &environment, &epoch);
        prop_assert_eq!(base, key(&recipe, &BASE, &environment, &epoch), "a function");
        if other_environment != environment {
            prop_assert_ne!(base, key(&recipe, &BASE, &other_environment, &epoch));
        }
        if other_epoch != epoch {
            prop_assert_ne!(base, key(&recipe, &BASE, &environment, &other_epoch));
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
        prop_assert_ne!(base, key(&source, &BASE, &environment, &epoch));
        let mut sized = recipe.clone();
        sized.source.pin = atomos_recipe::source::Pin::File {
            sha256: *sha256,
            size: size + 1,
        };
        prop_assert_ne!(base, key(&sized, &BASE, &environment, &epoch));
        let mut renamed = recipe.clone();
        renamed.name = atomos_recipe::value::Name::try_from("renamed".to_owned()).expect("a name");
        prop_assert_ne!(base, key(&renamed, &BASE, &environment, &epoch));
        let written = file_of(&recipe);
        // A crate a cargo build compiles, by its pin, as written.
        if let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build {
            let pinned = hex::encode(cargo.crates()[0].sha256.bytes());
            let mut digest = *cargo.crates()[0].sha256.bytes();
            digest[flip] ^= 1;
            let repinned = written.replacen(&pinned, &hex::encode(digest), 1);
            prop_assert_ne!(&repinned, &written);
            let repinned = read(recipe.name.as_str(), &repinned).expect("a recipe");
            prop_assert_ne!(base, key(&repinned, &BASE, &environment, &epoch));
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
            prop_assert_ne!(base, key(&switched, &BASE, &environment, &epoch));
        }
        // The baseline is framed into every key as its word; with one level
        // decided (decision 0301) there is no second value to vary it by.
        let other = Line { profile: OTHER_PROFILE, ..BASE };
        prop_assert_ne!(base, key(&recipe, &other, &environment, &epoch));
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
        prop_assert_eq!(base, key(&unmade, &BASE, &environment, &epoch));
        // A switch's reason is the review's text, not the build's: a
        // changed reason rebuilds nothing (brief recipeeffective, item 1).
        let reasoned: String = written
            .lines()
            .map(|line| {
                // A switch's reason, eight spaces in and a mapping: the
                // source's own is deeper, and an exception of Go's tests
                // gives its as quoted text. (No unbalanced brace in a
                // string here: the coverage stage counts this block's
                // braces to find its property tests.)
                let switch_s = line
                    .strip_prefix("        reason: ")
                    .is_some_and(|reason| !reason.starts_with('"'));
                if switch_s {
                    "        reason: {open: D-20261223-0640}\n".to_owned()
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        prop_assert_eq!(reasoned != written, !blocks.is_empty());
        let reasoned = read(recipe.name.as_str(), &reasoned).expect("a recipe");
        prop_assert_eq!(base, key(&reasoned, &BASE, &environment, &epoch));
    }

    /// Requirement: every recipe's compile line carries the baseline and
    /// the default profile plus exactly its declared departures (brief).
    /// Technique: property over random departures and constraints.
    /// Oracle: the line's baseline and profile, read apart from the plan.
    #[test]
    fn every_compile_line_is_the_baseline_and_the_profile_with_exactly_its_departures(
        removed in proptest::collection::btree_set(0..PROFILE.compile.len() + PROFILE.link.len(), 0..4),
        constrained in proptest::collection::btree_set(0..PROFILE.compile.len() + PROFILE.link.len(), 0..3),
        added in proptest::collection::btree_set(0..4_usize, 0..4),
    ) {
        let defaults = PROFILE.settings(Language::C);
        let constrained: Vec<usize> = constrained.difference(&removed).copied().collect();
        let extra = ["-O3", "-flto=auto", "-Wl,-z,nodlopen", "-fno-strict-overflow"];
        let mut text = include_str!("../data/recipes/util-linux-libraries.yaml").to_owned();
        text.push_str("profile:\n  departures:\n");
        for at in &removed {
            let _ = writeln!(text, "    - remove: \"{}\"\n      measurement: 1", defaults[*at]);
        }
        for at in &added {
            let _ = writeln!(text, "    - add: \"{}\"\n      measurement: 2", extra[*at]);
        }
        if removed.is_empty() && added.is_empty() {
            text = text.replace("  departures:\n", "  departures: []\n");
        }
        text.push_str("  constraints:\n");
        for at in &constrained {
            let _ = writeln!(text, "    - remove: \"{}\"\n      verified_in: [configure.ac:1]",
                defaults[*at]
            );
        }
        if constrained.is_empty() {
            text = text.replace("  constraints:\n", "  constraints: []\n");
        }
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
        let gone = |setting: &str| {
            let at = defaults.iter().position(|default| *default == setting).expect("a default");
            !removed.contains(&at) && !constrained.contains(&at)
        };
        let adds: Vec<&str> = added.iter().map(|at| extra[*at]).collect();
        let link_flag = |setting: &&str| setting.starts_with("-Wl,") || *setting == "-pie";
        let mut compile = vec![format!("-march={}", BASE.baseline.word())];
        compile.extend(PROFILE.compile.iter().filter(|flag| gone(flag)).map(|flag| (*flag).to_owned()));
        compile.extend(adds.iter().filter(|flag| !link_flag(flag)).map(|flag| (*flag).to_owned()));
        prop_assert_eq!(variable("CFLAGS"), compile.clone());
        prop_assert_eq!(variable("CXXFLAGS"), compile);
        let mut link: Vec<String> = PROFILE.link.iter().filter(|flag| gone(flag)).map(|flag| (*flag).to_owned()).collect();
        link.extend(adds.iter().filter(|flag| link_flag(flag)).map(|flag| (*flag).to_owned()));
        if link.is_empty() {
            prop_assert_eq!(variable("LDFLAGS"), vec![String::new()]);
        } else {
            prop_assert_eq!(variable("LDFLAGS"), link);
        }
    }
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
    // scripts' C by its compiler, before cargo's own profile.
    let mut compiled = vec![
        format!("SOURCE_DATE_EPOCH={}", recipe("zlib-rs").released.seconds()),
        "CC=clang".to_owned(),
        "CXX=clang++".to_owned(),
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

/// Requirement: a Go recipe builds each program with the profile's flags
/// (`-buildmode=pie`), its tags and the strings its link sets, with the Go
/// of its environment alone (`GOTOOLCHAIN=local`), no person's settings
/// (`GOENV=off`), its modules from where they are laid and held by the
/// release's `go.sum` alone (`GOPROXY=file:///modules`, `GOSUMDB=off`),
/// for the line's level as Go names it (`GOAMD64`); its cgo's C with the
/// C half and the release's definitions after it; what the release lays
/// for its programs to embed laid first; Go's record of every program
/// captured and held; and the files it ships taken from where the build
/// left them (brief k3srecipe, item 2; D-20261224-0014). Technique:
/// example of the line's Go recipe, and it varied. Oracle: the go
/// command's documentation (`go help environment`, `go help build`) and
/// k3s's own `scripts/build`.
#[test]
fn a_go_recipe_builds_each_program_offline_with_its_go_alone() {
    let k3s = recipe("k3s");
    let planned = plan(&k3s, &BASE);
    let variable = |name: &str| {
        planned
            .environment
            .iter()
            .find(|(of, _)| of == name)
            .map_or_else(|| panic!("{name}"), |(_, value)| value.clone())
    };
    for (name, value) in [
        ("CC", "clang"),
        ("CGO_ENABLED", "1"),
        ("GOOS", "linux"),
        ("GOARCH", "amd64"),
        ("GOAMD64", "v3"),
        ("GOTOOLCHAIN", "local"),
        ("GOENV", "off"),
        ("GOPROXY", "file:///modules"),
        ("GOSUMDB", "off"),
        ("GOPATH", "/build/go"),
        ("GOCACHE", "/build/go-cache"),
        ("GOFLAGS", "-modcacherw"),
    ] {
        assert_eq!(variable(name), value, "{name}");
    }
    let compile: Vec<String> = std::iter::once(format!("-march={}", BASE.baseline.word()))
        .chain(PROFILE.compile.iter().map(|flag| (*flag).to_owned()))
        .collect();
    assert_eq!(variable("CGO_CXXFLAGS"), compile.join(" "));
    let c = variable("CGO_CFLAGS");
    assert!(c.starts_with(&compile.join(" ")), "{c}");
    assert!(c.ends_with(" -DSQLITE_WITHOUT_ZONEMALLOC"), "{c}");
    assert_eq!(c.matches("-DSQLITE_").count(), 18, "{c}");
    assert_eq!(variable("CGO_LDFLAGS"), PROFILE.link.join(" "));
    let runs: Vec<&Vec<String>> = planned
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Run { directory, command } => {
                assert_eq!(directory, "/source");
                Some(command)
            }
            _ => None,
        })
        .collect();
    assert_eq!(runs[0], &["cp", "-R", "manifests/.", "pkg/deploy/embed"]);
    let built = runs[1];
    assert_eq!(
        built[..4],
        ["go", "build", "-buildmode=pie", "-buildvcs=false"]
    );
    let tags = built
        .iter()
        .find_map(|word| word.strip_prefix("-tags="))
        .expect("the tags");
    assert!(tags.split(',').any(|tag| tag == "no_cri_dockerd"), "{tags}");
    assert!(!tags.split(',').any(|tag| tag == "cgo"), "{tags}");
    let linked = built
        .iter()
        .find_map(|word| word.strip_prefix("-ldflags="))
        .expect("the strings the link sets");
    assert!(
        linked.starts_with("-X github.com/k3s-io/k3s/pkg/version.Version=v1.37.4+k3s1 "),
        "{linked}"
    );
    assert_eq!(linked.matches("-X ").count(), 17, "{linked}");
    assert_eq!(built[built.len() - 3..], ["-o", "bin/k3s", "./cmd/server"]);
    let shipped: Vec<String> = planned
        .steps
        .iter()
        .filter(|step| matches!(step, Step::Install { .. } | Step::Link { .. }))
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        shipped,
        [
            "install /source/bin/k3s as /destination/usr/bin/k3s 0755",
            "link /destination/usr/bin/containerd -> k3s"
        ]
    );
}

/// Requirement: k3s's check runs its unit tests of every package below
/// `pkg` but the seven measured not to pass where a build runs, each named
/// with its reason, so that a package k3s adds later is tested by itself;
/// built with the build's own tags, after the build is held and before
/// anything is installed (the coordinator's ruling on M24.74, item 5).
/// Technique: example of the line's Go recipe, and it varied (a Go recipe
/// with no tags). Oracle: the ruling, and `go help test`, `go help list`.
#[test]
fn k3s_s_check_tests_every_package_below_pkg_but_seven() {
    let k3s = recipe("k3s");
    let atomos_recipe::system::Check::Go(tests) = &k3s.check else {
        panic!("{}", k3s.check);
    };
    assert_eq!(tests.packages.as_str(), "./pkg/...");
    let excepted: Vec<&str> = tests
        .except
        .iter()
        .map(|exception| exception.package.as_str())
        .collect();
    assert_eq!(
        excepted,
        [
            "agent/loadbalancer",
            "clientaccess",
            "daemons/control",
            "etcd",
            "etcd/s3",
            "etcd/store",
            "flock"
        ]
        .map(|package| format!("github.com/k3s-io/k3s/pkg/{package}"))
    );
    let planned = plan(&k3s, &BASE);
    let at = |wanted: fn(&Step) -> bool| planned.steps.iter().position(wanted).expect("the step");
    let tested = at(|step| matches!(step, Step::GoTests { .. }));
    assert!(at(|step| matches!(step, Step::Hold { .. })) < tested);
    assert!(tested < at(|step| matches!(step, Step::Install { .. })));
    let Step::GoTests {
        directory,
        list,
        test,
        except,
    } = &planned.steps[tested]
    else {
        panic!("{}", planned.steps[tested]);
    };
    assert_eq!(directory, "/source");
    // Built as the program is: the profile's flags (those before
    // -buildvcs=false) and the build's tags; listed with the tags.
    let built = planned
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[..2] == ["go", "build"] => Some(command),
            _ => None,
        })
        .expect("the build");
    let flags = built
        .iter()
        .skip(2)
        .take_while(|word| *word != "-buildvcs=false");
    let tags = built
        .iter()
        .find(|word| word.starts_with("-tags="))
        .expect("the build's tags");
    assert_eq!(flags.clone().collect::<Vec<_>>(), ["-buildmode=pie"]);
    assert_eq!(list, &["go", "list", tags, "./pkg/..."]);
    let expected: Vec<&String> = flags.chain([tags]).collect();
    assert_eq!(test[..2], ["go", "test"]);
    assert_eq!(test.iter().skip(2).collect::<Vec<_>>(), expected);
    assert_eq!(except, &excepted);
    // A Go recipe that enables no tag tests with none: each tag's switch,
    // its line and the two after it, taken away.
    let mut left = 0;
    let mut untagged = String::new();
    for line in include_str!("../data/recipes/k3s.yaml").lines() {
        if left > 0 {
            left -= 1;
        } else if line.starts_with("      - enable: ") && line != "      - enable: cgo" {
            left = 2;
        } else {
            writeln!(untagged, "{line}").expect("written");
        }
    }
    let planned = plan(&read("k3s", &untagged).expect("a recipe"), &BASE);
    let tested = planned
        .steps
        .iter()
        .find_map(|step| match step {
            Step::GoTests { list, test, .. } => Some((list.clone(), test.clone())),
            _ => None,
        })
        .expect("the tests");
    assert_eq!(tested.0, ["go", "list", "./pkg/..."]);
    assert_eq!(tested.1, ["go", "test", "-buildmode=pie"]);
    // Tests that leave nothing out are said without a list.
    let every = Step::GoTests {
        directory: "/source".to_owned(),
        list: ["go", "list", "./..."].map(str::to_owned).to_vec(),
        test: ["go", "test"].map(str::to_owned).to_vec(),
        except: Vec::new(),
    };
    assert_eq!(
        every.to_string(),
        "test in /source: go test with each package go list ./... prints"
    );
}

/// Requirement: the reason a package is left out of Go's tests is the
/// review's text, not the build's: it changes no recipe's key; an
/// exception taken away, which tests one more package, does (the key's
/// rule: its every command, and not its reasons). Technique: the line's Go
/// recipe varied. Oracle: `Recipe::key`'s documentation.
#[test]
fn an_exception_s_reason_changes_no_key_and_an_exception_taken_away_does() {
    let inputs = Inputs {
        environment: &[0; 32],
        epoch: b"epoch",
    };
    let text = include_str!("../data/recipes/k3s.yaml");
    let key = |text: &str| read("k3s", text).expect("a recipe").key(&BASE, inputs);
    let reasoned = text.replace("network is unreachable", "no network");
    assert_ne!(reasoned, text);
    assert_eq!(key(&reasoned), key(text));
    let flock = "      - package: github.com/k3s-io/k3s/pkg/flock\n";
    let fewer = text.replace(flock, "").replace(
        "        reason: \"Test_UnitFlock reads",
        "#        reason: \"Test_UnitFlock reads",
    );
    assert_ne!(key(&fewer), key(text));
}

/// Requirement: what k3s's own build reads from its git checkout -- the
/// tag, the commit and the date its link sets -- is the recipe's own tag
/// and its source's commit and date, said once: a bump of the pin that
/// changes them changes every string of them, and a part the source does
/// not name is refused (k3srecipe review, finding 2). Technique: the line's
/// recipe bumped as M24.12 would bump it, and its source's commit taken
/// away. Oracle: k3s's `scripts/build:23-35` and `scripts/version.sh:94`.
#[test]
fn a_go_recipe_takes_its_tag_commit_and_date_from_the_release() {
    // The strings of the release's tag, commit and date, as the plan's
    // build sets them.
    let names = [
        "github.com/k3s-io/k3s/pkg/version.Version",
        "github.com/k3s-io/k3s/pkg/version.GitCommit",
        "k8s.io/client-go/pkg/version.gitVersion",
        "k8s.io/client-go/pkg/version.gitCommit",
        "k8s.io/client-go/pkg/version.buildDate",
        "k8s.io/component-base/version.gitVersion",
        "k8s.io/component-base/version.gitCommit",
        "k8s.io/component-base/version.buildDate",
        "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate",
    ];
    let linked = |recipe: &Recipe| -> Vec<String> {
        let planned = plan(recipe, &BASE);
        let flags = planned
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Run { command, .. } => command
                    .iter()
                    .find_map(|word| word.strip_prefix("-ldflags=")),
                _ => None,
            })
            .expect("the strings the link sets");
        let sets: Vec<&str> = flags.split("-X ").map(str::trim_end).collect();
        names
            .iter()
            .map(|name| {
                sets.iter()
                    .find(|set| {
                        set.strip_prefix(name)
                            .is_some_and(|rest| rest.starts_with('='))
                    })
                    .map_or_else(|| panic!("{name}"), |set| (*set).to_owned())
            })
            .collect()
    };
    let text = include_str!("../data/recipes/k3s.yaml");
    assert_eq!(
        linked(&recipe("k3s")),
        [
            "github.com/k3s-io/k3s/pkg/version.Version=v1.37.4+k3s1",
            "github.com/k3s-io/k3s/pkg/version.GitCommit=75430119",
            "k8s.io/client-go/pkg/version.gitVersion=v1.37.4+k3s1",
            "k8s.io/client-go/pkg/version.gitCommit=7543011913203918f19d4049d8cc58ab42d67605",
            "k8s.io/client-go/pkg/version.buildDate=2026-12-10T20:42:59Z",
            "k8s.io/component-base/version.gitVersion=v1.37.4+k3s1",
            "k8s.io/component-base/version.gitCommit=7543011913203918f19d4049d8cc58ab42d67605",
            "k8s.io/component-base/version.buildDate=2026-12-10T20:42:59Z",
            "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate=2026-12-10T20:42:59Z",
        ]
    );
    let bumped = text
        .replace("tag: v1.37.4+k3s1\n", "tag: v1.37.5+k3s1\n")
        .replace(
            "revision: 7543011913203918f19d4049d8cc58ab42d67605\n",
            "revision: 0123456789abcdef0123456789abcdef01234567\n",
        )
        .replace(
            "date: 2026-12-10T20:42:59Z\n",
            "date: 2027-01-14T09:00:00Z\n",
        );
    let bumped = atomos_recipe::read("k3s", &bumped).expect("the bumped recipe");
    assert_eq!(
        linked(&bumped),
        [
            "github.com/k3s-io/k3s/pkg/version.Version=v1.37.5+k3s1",
            "github.com/k3s-io/k3s/pkg/version.GitCommit=01234567",
            "k8s.io/client-go/pkg/version.gitVersion=v1.37.5+k3s1",
            "k8s.io/client-go/pkg/version.gitCommit=0123456789abcdef0123456789abcdef01234567",
            "k8s.io/client-go/pkg/version.buildDate=2027-01-14T09:00:00Z",
            "k8s.io/component-base/version.gitVersion=v1.37.5+k3s1",
            "k8s.io/component-base/version.gitCommit=0123456789abcdef0123456789abcdef01234567",
            "k8s.io/component-base/version.buildDate=2027-01-14T09:00:00Z",
            "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate=2027-01-14T09:00:00Z",
        ]
    );
    for (taken, says) in [
        (
            "  revision: 7543011913203918f19d4049d8cc58ab42d67605\n",
            "set: github.com/k3s-io/k3s/pkg/version.GitCommit takes the release's commit, which \
             its recipe's source does not name",
        ),
        (
            "  date: 2026-12-10T20:42:59Z\n",
            "set: k8s.io/client-go/pkg/version.buildDate takes the release's date, which its \
             recipe's source does not name",
        ),
    ] {
        let refused =
            atomos_recipe::read("k3s", &text.replace(taken, "")).expect_err("a part unsaid");
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{said}");
    }
}

/// Requirement: a Go recipe's plan captures Go's record of its build and
/// what `go tool nm` prints of each program, and holds the record to its
/// switches and every string the link sets to a variable of a program --
/// Go's linker ignores a string that names none, and Go's record shows
/// `-ldflags` as given (brief k3srecipe, item 2; the self-review's first
/// finding). Technique: example of the line's Go recipe. Oracle: `go help
/// version` (`-m`) and `go doc cmd/nm`.
#[test]
fn a_go_recipe_holds_its_record_and_each_program_s_symbols() {
    let planned = plan(&recipe("k3s"), &BASE);
    let captured: Vec<(Vec<String>, String)> = planned
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Capture { command, into, .. } => Some((command.clone(), into.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        captured,
        [
            (
                ["go", "version", "-m", "bin/k3s"]
                    .map(str::to_owned)
                    .to_vec(),
                "/effective/go-build-information".to_owned()
            ),
            (
                ["go", "tool", "nm", "bin/k3s"].map(str::to_owned).to_vec(),
                "/effective/go-symbols-k3s".to_owned()
            ),
        ]
    );
    let effective = planned.effective.as_ref().expect("Go's record is read");
    assert_eq!(effective.format, Format::Go);
    assert_eq!(effective.symbols, ["/effective/go-symbols-k3s"]);
    let hold = planned
        .steps
        .iter()
        .find(|step| matches!(step, Step::Hold { .. }))
        .expect("a hold")
        .to_string();
    assert!(
        hold.contains(", and /effective/go-symbols-k3s, the symbols, to every string the link sets naming a variable"),
        "{hold}"
    );
}

/// Requirement: a Go recipe that turns cgo off compiles no C -- no C
/// flags, and Go's default, which the host's C compiler decides, never
/// taken -- and one that names its main module's directory builds and
/// installs there (brief k3srecipe, item 2). Technique: example, the
/// line's k3s recipe varied. Oracle: `go help environment` (`CGO_ENABLED`).
#[test]
fn a_go_recipe_without_cgo_compiles_no_c_and_builds_in_its_directory() {
    let k3s = recipe("k3s");
    let text = file_of(&k3s);
    let without = text
        .replace("      - enable: cgo\n", "      - disable: cgo\n")
        .replace(
            &text[text.find("    definitions:\n").expect("definitions")
                ..text.find("    switches:\n").expect("switches")],
            "",
        )
        .replace("    programs:\n", "    directory: cmd\n    programs:\n");
    let without = plan(&read("k3s", &without).expect("a recipe"), &BASE);
    assert!(
        without
            .environment
            .contains(&("CGO_ENABLED".to_owned(), "0".to_owned()))
    );
    assert!(
        !without
            .environment
            .iter()
            .any(|(name, _)| name.starts_with("CGO_") && name != "CGO_ENABLED")
    );
    assert!(without.steps.iter().any(|step| matches!(
        step,
        Step::Run { directory, .. } if directory == "/source/cmd"
    )));
    assert!(without.steps.iter().any(|step| matches!(
        step,
        Step::Install { from, .. } if from == "/source/cmd/bin/k3s"
    )));
    // With cgo and nothing else -- no definitions, no tag, no string --
    // its C takes the profile's flags alone, and its build no -tags and no
    // -ldflags.
    let lines: Vec<&str> = text.lines().collect();
    let mut bare = String::new();
    let blocks = switch_blocks(&text);
    for (at, line) in lines.iter().enumerate() {
        let dropped = blocks
            .iter()
            .any(|&(from, to)| (from..to).contains(&at) && lines[from] != "      - enable: cgo");
        if !dropped {
            bare.push_str(line);
            bare.push('\n');
        }
    }
    let bare = bare.replace(
        &text[text.find("    definitions:\n").expect("definitions")
            ..text.find("    switches:\n").expect("switches")],
        "",
    );
    let bare = plan(&read("k3s", &bare).expect("a recipe"), &BASE);
    let variable = |name: &str| {
        bare.environment
            .iter()
            .find(|(of, _)| of == name)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(variable("CGO_CFLAGS"), variable("CGO_CXXFLAGS"));
    let built = bare
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[..2] == ["go", "build"] => Some(command.clone()),
            _ => None,
        })
        .expect("the build");
    assert!(
        !built
            .iter()
            .any(|word| word.starts_with("-tags=") || word.starts_with("-ldflags=")),
        "{built:?}"
    );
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
    let base = recipe.key(&BASE, inputs(&environment, b"1"));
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
    assert_ne!(base, renamed.key(&BASE, inputs(&environment, b"1")));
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
    let key = [7; 32];
    let base = util_linux.key(&BASE, inputs(&key, b"1"));
    assert_ne!(decided.key(&BASE, inputs(&key, b"1")), base);
    assert_eq!(
        decided.key(&BASE, inputs(&key, b"1")),
        cited.key(&BASE, inputs(&key, b"1"))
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
        plan(&kernel, &BASE).steps[1].to_string(),
        "run in /source: make CC=gcc olddefconfig"
    );
}

/// The line's util-linux recipe as a recipe of `kind`: its `without`
/// switches, which only autotools spells, and the symbols of `config.log`,
/// which only an autotools switch names, taken out.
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
            text.push_str(line);
            text.push('\n');
        }
    }
    text.replace("  autotools:\n", &format!("  {kind}:\n"))
}

/// Requirement: the kernel is built by its own configuration: no compile
/// line of the profile, its switches written into `.config` (brief: "the
/// kernel's own config" is an upstream constraint). Technique: example.
/// Oracle: Kconfig's `.config` syntax.
#[test]
fn a_kernel_recipe_is_its_configuration_and_no_compile_line() {
    let text = util_linux_as("kernel").replace(
        "      - disable: all-programs\n        verified_in: [configure.ac:896-897]\n",
        "      - set: LSM\n        value: landlock,lockdown,yama,apparmor,bpf\n        \
         verified_in: [security/Kconfig:1]\n",
    );
    let kernel = read("linux", &text).expect("a kernel recipe");
    let planned = plan(&kernel, &BASE);
    // No compile line: its release's moment alone, as every recipe's.
    assert_eq!(
        planned.environment,
        [(
            "SOURCE_DATE_EPOCH".to_owned(),
            kernel.released.seconds().to_string()
        )]
    );
    let Step::Write { path, lines } = &planned.steps[0] else {
        panic!("the configuration first: {:?}", planned.steps[0]);
    };
    assert_eq!(path, "/source/.config");
    assert!(
        planned.steps[0]
            .to_string()
            .starts_with("write /source/.config:\n    CONFIG_LSM=landlock"),
        "{}",
        planned.steps[0]
    );
    assert_eq!(lines[0], "CONFIG_LSM=landlock,lockdown,yama,apparmor,bpf");
    assert_eq!(lines[1], "CONFIG_libuuid=y");
    assert!(lines.contains(&"# CONFIG_nls is not set".to_owned()));
    assert!(!planned.steps.contains(&Step::SeparateDebug));
    // Its configuration after its own defaults is held to its switches
    // before it builds: the record merge_config.sh's strict mode reads.
    // Its make lines name Clang's whole toolchain, LLVM=1, which its
    // Makefile takes where the environment's CC would not reach.
    assert_eq!(
        planned.steps[1].to_string(),
        "run in /source: make LLVM=1 olddefconfig"
    );
    assert_eq!(planned.steps[3].to_string(), "run in /source: make LLVM=1");
    assert!(
        planned.steps[2].to_string().starts_with(
            "hold /source/.config, the kernel's .config, to the switches asked, and keep what \
             it took as /effective/switches:\n    CONFIG_LSM=landlock,lockdown,yama,apparmor,bpf\n    \
             CONFIG_libuuid=y\n"
        ),
        "{}",
        planned.steps[2]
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
        planned.to_string().ends_with(
            "\neffective /effective/switches read from /source/.config, the kernel's .config\n"
        ),
        "{planned}"
    );
    // Its profile is its configuration: a departure would reach nothing.
    let departed =
        format!("{text}profile:\n  departures:\n    - remove: -g\n      measurement: 1\n");
    let refused = read("linux", &departed).expect_err("a kernel's departure");
    assert!(atomos_error::said(&refused).contains("its own configuration"));
}

/// Requirement: meson and `CMake` build apart from their source, in
/// [`atomos_recipe::plan::BUILD`], into the line's layout, their switches after the
/// configuration and the check run where they built (brief: the build
/// system's kind). Technique: one example of each kind. Oracle: meson's
/// and `CMake`'s own manuals (`meson setup`, `cmake -S -B`, `DESTDIR`).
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
             --localstatedir=/var --buildtype=plain --wrap-mode=nodownload \
             -Dauto_features=disabled -Dall-programs=disabled"
        ),
        "{}",
        said[0]
    );
    assert_eq!(said[2], "run in /build: make check");
    assert_eq!(
        said[3],
        "run in /source: meson install -C /build --no-rebuild --destdir /destination"
    );
    let cmake = planned("cmake");
    let said = runs(&cmake);
    assert!(
        said[0].starts_with(
            "run in /source: cmake -S /source -B /build --warn-uninitialized \
             -DCMAKE_INSTALL_PREFIX=/usr \
             -DCMAKE_INSTALL_LIBDIR=/usr/lib -DCMAKE_INSTALL_SYSCONFDIR=/etc \
             -DCMAKE_INSTALL_LOCALSTATEDIR=/var -DCMAKE_BUILD_TYPE=None -Dall-programs=OFF"
        ),
        "{}",
        said[0]
    );
    assert_eq!(said[3], "run in /source: cmake --install /build");
    assert!(
        cmake
            .environment
            .contains(&("DESTDIR".to_owned(), "/destination".to_owned()))
    );
    for each in [&meson, &cmake] {
        assert_eq!(each.steps.last(), Some(&Step::SeparateDebug));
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

/// Requirement: a Go recipe is refused where it contradicts itself: a
/// file it installs with no `from` saying where its build left it, a
/// directory of its build installed whole, and Go's tests as the check of
/// another kind's build. Technique: breakers of the line's own recipes.
/// Oracle: the module's rules.
#[test]
fn a_go_recipe_that_contradicts_itself_is_refused_at_its_line() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let k3s = include_str!("../data/recipes/k3s.yaml");
    for (name, text, says) in [
        // Go installs nothing itself either: each file says where its build
        // left it, and no directory of its build is installed whole.
        (
            "k3s",
            k3s.replace("      from: bin/k3s\n", ""),
            "only there",
        ),
        (
            "k3s",
            format!("{k3s}    - directory: /usr/share/k3s\n"),
            "install nothing themselves",
        ),
        // Go's tests are a Go build's check alone.
        (
            "openssl",
            openssl.replace("  command: [make, test]\n", "  go:\n    packages: ./...\n"),
            "go's tests are the check of a go build alone, and this build is make's",
        ),
    ] {
        let refused = read(name, &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}

/// Requirement: a recipe is refused where it contradicts itself: a claim
/// about its release with no citation, a departure that does not fit its
/// language or sets a key twice or chooses the processor's features, a
/// `from` outside cargo or missing in it or leaving the release's
/// directory, a directory of cargo's, a mode that is not four octal
/// digits, nothing made (Go's own cases:
/// `a_go_recipe_that_contradicts_itself_is_refused_at_its_line`).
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
            "line 45, column 9: missing field `reason`",
        ),
        (
            format!(
                "{openssl}profile:\n  departures:\n    - add: lto=thin\n      measurement: 1\n"
            ),
            "not a setting this recipe can add",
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
        (
            format!("{openssl}profile:\n  constraints:\n    - remove: -g\n      verified_in: []\n"),
            "says nowhere",
        ),
        // A Rust key set twice, the second value deciding by its order.
        (
            format!("{zlib}profile:\n  departures:\n    - add: lto=thin\n      measurement: 1\n"),
            "not a setting this recipe can add",
        ),
        // A feature of the processor, which only the baseline chooses.
        (
            format!(
                "{openssl}profile:\n  departures:\n    - add: -mavx512f\n      measurement: 1\n"
            ),
            "chooses a processor or its features",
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
/// host's Clang (2026-12-24), each standing in for M24.5's toolchain --
/// kept as a header skeleton -- every byte the loader does
/// not read for these protections zeroed and the section headers dropped;
/// readelf said the same of each skeleton as of its binary (M24.2's
/// evidence build). Oracle: the System V gABI's definitions, read by
/// `atomos_image::elf::hardening`. CET's two features are not asserted:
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
        let hardening = atomos_image::elf::hardening(&bytes).expect("an ELF file");
        assert!(hardening.position_independent, "{file}: PIE");
        assert!(hardening.relro, "{file}: RELRO");
        assert!(hardening.bind_now, "{file}: BIND_NOW");
        assert!(
            hardening.stack_not_executable,
            "{file}: no executable stack"
        );
        // The program names its loader; a library none.
        let loaded = atomos_image::elf::read(&bytes).expect("an ELF file");
        assert_eq!(loaded.interpreter.is_some(), program, "{file}");
    }
}

/// Requirement: every program of a recipe's build is given the moment its
/// project signed the release as `SOURCE_DATE_EPOCH`, and the recipe's key
/// moves with it (M24.7; Q-277 as amended by decision 0300: a recipe
/// carries its source release's date). Technique: examples of the line's
/// own recipes, each moment changed alone. Oracle: the reproducible-builds
/// specification's variable, and the moment each recipe cites: its
/// project's own signature where it signs, as `gpg --list-packets` read it
/// on 2026-12-24 (OpenSSL's `.asc`, kernel.org's `.tar.sign`, zlib-rs's
/// signed tag), and its announcement where it signs nothing (`announced`).
#[test]
fn every_program_of_a_recipe_s_build_is_given_its_release_s_moment() {
    let mut moments = Vec::new();
    for recipe in line::recipes().expect("the line's recipes") {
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
            recipe.key(&BASE, inputs(&[0; 32], b"epoch")),
            later.key(&BASE, inputs(&[0; 32], b"epoch")),
            "{}",
            recipe.name
        );
        moments.push((recipe.name.to_string(), seconds));
    }
    assert_eq!(
        moments,
        [
            ("brotli".to_owned(), 1_792_610_854),
            ("expat".to_owned(), 1_795_456_668),
            ("k3s".to_owned(), 1_796_935_379),
            ("libbz2-rs".to_owned(), 1_797_362_862),
            ("libgcrypt".to_owned(), 1_796_652_645),
            ("libpsl".to_owned(), 1_786_727_419),
            ("libseccomp".to_owned(), 1_795_206_333),
            ("libtirpc".to_owned(), 1_789_309_279),
            ("mpfr".to_owned(), 1_742_462_545),
            ("openssl".to_owned(), 1_796_135_136),
            ("pcre2".to_owned(), 1_797_328_417),
            ("systemd".to_owned(), 1_797_518_573),
            ("util-linux-libraries".to_owned(), 1_789_987_631),
            ("xz".to_owned(), 1_796_314_337),
            ("zlib-rs".to_owned(), 1_797_362_165),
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
    for recipe in line::recipes().expect("the line's recipes") {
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
