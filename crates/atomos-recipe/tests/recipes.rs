// SPDX-License-Identifier: Apache-2.0

//! The base line's recipes across the crate's modules: the line's own data
//! files, the golden of their plans, the key's and the compile line's
//! properties, the plans of each build system's kind, a recipe that
//! contradicts itself, and what the three recipes' plans made, read back.

use std::fmt::Write as _;

use atomos_recipe::line::{self, BASE};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::profile::{BuildProfile, Language, PROFILE};
use atomos_recipe::{Inputs, Line, Recipe, read};
use proptest::prelude::*;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The recipe `name`, of the images' or of the toolchain's.
fn recipe(name: &str) -> Recipe {
    line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .chain(line::toolchain_recipes().expect("the toolchain's recipes"))
        .find(|recipe| recipe.name.as_str() == name)
        .expect("the recipe")
}

/// Whether the file at `path` is `text`, writing it under `ATOMOS_BLESS=1`.
fn blessed(path: &std::path::Path, text: &str) {
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
        std::fs::write(path, text).expect("written");
    }
    let kept = std::fs::read_to_string(path).unwrap_or_else(|error| {
        panic!(
            "{} could not be read; ATOMOS_BLESS=1 writes it: {}",
            path.display(),
            atomos_error::said(&error)
        )
    });
    assert!(
        kept == text,
        "{} is other than what is made now; ATOMOS_BLESS=1 writes it again",
        path.display()
    );
}

/// Requirement: the base line is exactly its data files, each a recipe
/// named by its file, whose keys and tag objects the line carries (brief:
/// "Port three recipes"). Technique: reading the repository's own data.
/// Oracle: the directory listing.
#[test]
fn the_line_is_its_data_files_each_a_recipe_whose_keys_it_carries() {
    let [mut recipes, keys, tags] = line::files();
    // The images' recipes and the toolchain's, each list in its names' order.
    recipes.sort();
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
    let mut recipes = line::recipes().expect("the line's recipes");
    assert_eq!(recipes.len(), 3);
    let passes = line::toolchain_recipes().expect("the toolchain's recipes");
    assert_eq!(passes.len(), 4);
    recipes.extend(passes);
    for recipe in &recipes {
        let key = recipe.source.authentication.key().expect("each is signed");
        assert!(line::key(key.file.as_str()).is_some(), "{}", key.file);
        for beside in recipe.build.beside() {
            let key = beside.source.authentication.key().expect("each is signed");
            assert!(line::key(key.file.as_str()).is_some(), "{}", key.file);
        }
        if let atomos_recipe::source::Authentication::Tag(tag) = &recipe.source.authentication {
            assert!(line::tag(tag.file.as_str()).is_some(), "{}", tag.file);
        }
    }
    assert!(line::key("nothing.asc").is_none() && line::tag("nothing.tag").is_none());
}

/// Requirement: a reviewer reads every command and variable a recipe's
/// build runs with before it runs (brief: "a golden of the three recipes'
/// plans"). Technique: golden file, blessed with `ATOMOS_BLESS=1`.
/// Oracle: the reviewed file -- each switch held to its citation by eye.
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
        for switch in recipe.build.switches() {
            let cited: Vec<String> = switch
                .verified_in
                .iter()
                .map(|citation| citation.at(recipe.tag.as_str()))
                .collect();
            let _ = writeln!(
                text,
                "switch {} -- {}",
                recipe.build.spelled(&switch.toggle).expect("spelled"),
                cited.join(" ")
            );
        }
        text.push_str(&plan(&recipe, &BASE).to_string());
    }
    blessed(
        &std::path::Path::new(HERE).join("tests/fixtures/plans/plans.txt"),
        &text,
    );
}

/// Requirement: a reviewer reads every command and variable of the
/// toolchain's bootstrap before it runs, pass by pass (brief M24.5: "the
/// toolchain recipe"). Technique: golden file, blessed with
/// `ATOMOS_BLESS=1`. Oracle: the reviewed file -- each pass's switches held
/// to their citations by eye, and the file is what the evidence build of
/// measurement 0229 ran.
#[test]
fn the_toolchain_s_plans_are_the_reviewed_ones() {
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let mut text = String::new();
    for (title, planned) in toolchain.plan(&recipes, &BASE).expect("planned") {
        let _ = writeln!(text, "== {title}");
        text.push_str(&planned.to_string());
    }
    blessed(
        &std::path::Path::new(HERE).join("tests/fixtures/plans/toolchain.txt"),
        &text,
    );
}

/// Requirement: `read_recipe`'s seeds are the line's own recipes, and
/// `read_toolchain`'s its toolchain, so that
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
    let toolchain = std::fs::read_to_string(std::path::Path::new(HERE).join("data/toolchain.yaml"))
        .expect("the toolchain");
    blessed(
        &std::path::Path::new(HERE).join("../../fuzz/corpus/read_toolchain/toolchain.yaml"),
        &toolchain,
    );
}

/// The inputs of a key that the tests change one at a time.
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
    let mut distinct = keys.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), keys.len());
}

proptest! {
    /// Requirement: a recipe's key changes with every input -- source,
    /// switch, environment, baseline, build profile, epoch (brief).
    /// Technique: property, each input changed alone. Oracle: the
    /// invariant that a key names everything its result is made of
    /// (decision 0056).
    #[test]
    fn a_recipe_s_key_changes_with_every_input(
        environment in any::<[u8; 32]>(),
        other_environment in any::<[u8; 32]>(),
        epoch in proptest::collection::vec(any::<u8>(), 0..16),
        other_epoch in proptest::collection::vec(any::<u8>(), 0..16),
        which in 0..3_usize,
        flip in 0..32_usize,
        drop_switch in 0..16_usize,
    ) {
        let recipe = line::recipes().expect("the line")[which].clone();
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
        let mut source = recipe.clone();
        let mut digest = *source.source.sha256.bytes();
        digest[flip] ^= 1;
        source.source.sha256 =
            atomos_recipe::value::Sha256::try_from(hex::encode(digest)).expect("a digest");
        prop_assert_ne!(base, key(&source, &BASE, &environment, &epoch));
        let mut sized = recipe.clone();
        sized.source.size += 1;
        prop_assert_ne!(base, key(&sized, &BASE, &environment, &epoch));
        let mut renamed = recipe.clone();
        renamed.name = atomos_recipe::value::Name::try_from("renamed".to_owned()).expect("a name");
        prop_assert_ne!(base, key(&renamed, &BASE, &environment, &epoch));
        // A crate a cargo build compiles, by its pin.
        let mut repinned = recipe.clone();
        if let atomos_recipe::system::Build::Cargo(cargo) = &mut repinned.build {
            let pinned = &mut cargo.crates[0];
            let mut digest = *pinned.sha256.bytes();
            digest[flip] ^= 1;
            pinned.sha256 = atomos_recipe::value::Sha256::try_from(hex::encode(digest)).expect("a digest");
            prop_assert_ne!(base, key(&repinned, &BASE, &environment, &epoch));
        }
        let mut switched = recipe.clone();
        let switches = match &mut switched.build {
            atomos_recipe::system::Build::Make(make) => Some(&mut make.switches),
            atomos_recipe::system::Build::Autotools(autotools) => Some(&mut autotools.switches),
            atomos_recipe::system::Build::Cargo(cargo) => Some(&mut cargo.switches),
            // The kernel's headers take no switch.
            _ => None,
        };
        if let Some(switches) = switches {
            let dropped = drop_switch % switches.len();
            switches.remove(dropped);
            prop_assert_ne!(base, key(&switched, &BASE, &environment, &epoch));
        }
        // A release beside its own, by its pin.
        let mut beside = recipe.clone();
        if let atomos_recipe::system::Build::Autotools(autotools) = &mut beside.build
            && let Some(first) = autotools.beside.first_mut()
        {
            first.source.size += 1;
            prop_assert_ne!(base, key(&beside, &BASE, &environment, &epoch));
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
    assert_eq!(variables, wanted);
    let linked = planned
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[0] == "cc" => Some(command.clone()),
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
        cargo.crates[0].url(),
        "https://static.crates.io/crates/libc/libc-0.2.172.crate"
    );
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

/// Requirement: the kernel is built by its own configuration: no compile
/// line of the profile, its switches written into `.config` (brief: "the
/// kernel's own config" is an upstream constraint). Technique: example.
/// Oracle: Kconfig's `.config` syntax.
#[test]
fn a_kernel_recipe_is_its_configuration_and_no_compile_line() {
    let text = include_str!("../data/recipes/util-linux-libraries.yaml")
        .replace(
            "  autotools:\n",
            "  kernel:\n",
        )
        .replace("      - disable: all-programs\n        verified_in: [configure.ac:896-897]\n", "      - set: LSM\n        value: landlock,lockdown,yama,apparmor,bpf\n        verified_in: [security/Kconfig:1]\n")
        .replace("      - without: python\n        verified_in: [configure.ac:2877-2878]\n      - without: systemd\n        verified_in: [configure.ac:2709-2712]\n      - without: selinux\n        verified_in: [configure.ac:1063-1064]\n      - without: audit\n        verified_in: [configure.ac:1090-1091]\n", "");
    let kernel = read("linux", &text).expect("a kernel recipe");
    let planned = plan(&kernel, &BASE);
    assert!(planned.environment.is_empty(), "{:?}", planned.environment);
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
    // The kernel's headers, too, are its own Makefile's: no departure.
    let headers = format!(
        "{}profile:\n  departures:\n    - remove: -g\n      measurement: 1\n",
        include_str!("../data/recipes/linux-headers.yaml")
    );
    let refused = read("linux-headers", &headers).expect_err("a departure of the headers");
    assert!(atomos_error::said(&refused).contains("its own configuration and Makefile"));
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
    let unwrapped = include_str!("../data/recipes/util-linux-libraries.yaml").replace(
        "      - without: python\n        verified_in: [configure.ac:2877-2878]\n      - without: systemd\n        verified_in: [configure.ac:2709-2712]\n      - without: selinux\n        verified_in: [configure.ac:1063-1064]\n      - without: audit\n        verified_in: [configure.ac:1090-1091]\n",
        "",
    );
    let planned = |kind: &str| {
        let text = unwrapped.replace("  autotools:\n", &format!("  {kind}:\n"));
        let recipe = read(kind, &text).expect("a recipe of the kind");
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
             --localstatedir=/var --buildtype=plain --wrap-mode=nodownload -Dall-programs=disabled"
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
            "run in /source: cmake -S /source -B /build -DCMAKE_INSTALL_PREFIX=/usr \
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
}

/// Requirement: a recipe is refused where it contradicts itself: a claim
/// about its release with no citation, a departure that does not fit its
/// language or sets a key twice or chooses the processor's features, a
/// `from` outside cargo or missing in it, a directory of cargo's, a mode
/// that is not four octal digits, nothing shipped. Technique: breakers of
/// the line's own recipe. Oracle: the module's rules.
#[test]
fn a_recipe_that_contradicts_itself_is_refused_at_its_line() {
    let openssl = include_str!("../data/recipes/openssl.yaml");
    let zlib = include_str!("../data/recipes/zlib-rs.yaml");
    for (text, says) in [
        (openssl.replace("[LICENSE.txt:2-3]", "[]"), "says nowhere"),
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
            "no directory of its build",
        ),
        (
            openssl.replace("mode: \"0755\"", "mode: \"+755\""),
            "no mode",
        ),
        (
            include_str!("../data/recipes/linux-headers.yaml")
                .split("  development:\n")
                .next()
                .expect("its outputs")
                .to_owned()
                + "  development: []\n",
            "makes something",
        ),
    ] {
        let refused = read("openssl", &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
    let misnamed = atomos_recipe::Refused::Misnamed {
        name: "a".to_owned(),
        said: "b".to_owned(),
    };
    assert_eq!(
        misnamed.to_string(),
        "a: the recipe names itself b, and its file is a.yaml"
    );
}

/// Requirement: what each of the three recipes' plans makes is linked as
/// the profile asks -- position-independent, RELRO, bound at once, its stack
/// not executable (brief: readelf-style positive checks; decision 0300).
/// Technique: oracle over real outputs: one binary of each recipe, built by
/// its blessed plan on a build VM with the host's GCC 14 standing in for
/// M24.5's toolchain, kept as a header skeleton -- every byte the loader does
/// not read for these protections zeroed and the section headers dropped;
/// readelf said the same of each skeleton as of its binary (M24.2's
/// evidence build). Oracle: the System V gABI's definitions, read by
/// `atomos_image::elf::hardening`. CET's two features are not asserted:
/// Debian's `crti.o`, `crtn.o` and `libc_nonshared.a` carry no property
/// note, and the linker gives a library only the features every object of
/// it has -- M24.5's glibc is built with them
/// (`what_the_toolchain_links_keeps_cet`).
#[test]
fn each_recipe_s_outputs_are_linked_hardened() {
    for (recipe_name, file, program) in [
        ("openssl", "openssl", true),
        ("openssl", "legacy.so", false),
        ("util-linux-libraries", "libuuid.so.1.3.0", false),
        ("zlib-rs", "libz.so.1", false),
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

/// Requirement: the toolchain's key is one value for the line -- the same
/// each time it is worked out, another for another engine -- and it is the
/// environment every other recipe's key is made with (brief M24.5;
/// `Inputs::environment`). Technique: example, the line's own toolchain.
/// Oracle: the key's definition (decision 0056: a key names everything its
/// result is made of).
#[test]
fn the_toolchain_s_key_is_every_recipe_s_environment() {
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let key = toolchain.key(&recipes, &BASE, b"epoch").expect("keyed");
    assert_eq!(toolchain.key(&recipes, &BASE, b"epoch"), Ok(key));
    assert_ne!(toolchain.key(&recipes, &BASE, b"another"), Ok(key));
    // Every image recipe of the line is keyed with it as its environment,
    // and a toolchain built otherwise keys each of them otherwise.
    let otherwise = toolchain
        .key(
            &recipes,
            &Line {
                profile: OTHER_PROFILE,
                ..BASE
            },
            b"epoch",
        )
        .expect("keyed");
    for recipe in &line::recipes().expect("the line's recipes") {
        let keyed = |environment: &[u8; 32]| {
            recipe.key(
                &BASE,
                Inputs {
                    environment,
                    epoch: b"epoch",
                },
            )
        };
        assert_ne!(keyed(&key), keyed(&otherwise), "{}", recipe.name);
    }
}

/// Requirement: what the line's toolchain links keeps CET -- a program and
/// a shared library linked against its glibc's start files carry IBT and
/// SHSTK, with the profile's other protections (brief M24.5, from
/// reciperesource: "test the CET property note on a linked program and a
/// linked library"). Technique: oracle over real outputs: `hello` and
/// `libhello.so`, compiled and linked in a root of the toolchain's
/// destination alone by its GCC with the line's compile and link line, on a
/// build VM (measurement 0229, from the stage 0 of `StageX`). Oracle: the x86-64
/// psABI's property note, read by `atomos_image::elf::hardening`; readelf
/// said the same of both.
#[test]
fn what_the_toolchain_links_keeps_cet() {
    for (file, program) in [("hello", true), ("libhello.so", false)] {
        let bytes = std::fs::read(
            std::path::Path::new(HERE)
                .join("tests/fixtures/outputs")
                .join(file),
        )
        .expect("the fixture");
        let hardening = atomos_image::elf::hardening(&bytes).expect("an ELF file");
        assert!(hardening.indirect_branch_tracking, "{file}: IBT");
        assert!(hardening.shadow_stack, "{file}: SHSTK");
        assert!(hardening.position_independent, "{file}: PIE");
        assert!(
            hardening.relro && hardening.bind_now,
            "{file}: RELRO, BIND_NOW"
        );
        assert!(
            hardening.stack_not_executable,
            "{file}: no executable stack"
        );
        let loaded = atomos_image::elf::read(&bytes).expect("an ELF file");
        assert_eq!(
            loaded.interpreter.as_deref(),
            program.then_some("/lib64/ld-linux-x86-64.so.2"),
            "{file}"
        );
    }
}

proptest! {
    /// Requirement: the toolchain's key covers every input -- the stage 0's
    /// name, release, compilers and every image, every pass's place and
    /// switches, every recipe's source, the line's build profile and the
    /// engine's epoch -- and nothing that makes no other bytes: a citation
    /// (brief M24.5: "the toolchain recipe's key covers every input"). The
    /// line's processor level is in it too, in every pass's plan, but has
    /// no second value to change to (`Level` is x86-64-v3 alone, decision
    /// 0301). Technique: property, each input changed alone. Oracle: the
    /// invariant that a key names everything its result is made of
    /// (decision 0056).
    #[test]
    fn the_toolchain_s_key_changes_with_every_input(
        image in 0..38_usize,
        pass in 0..10_usize,
        flip in 0..32_usize,
        epoch in proptest::collection::vec(any::<u8>(), 0..16),
        other_epoch in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
        let toolchain = line::toolchain().expect("the line's toolchain");
        let key = |toolchain: &atomos_recipe::toolchain::Toolchain, recipes: &[Recipe], line: &Line, epoch: &[u8]| {
            toolchain.key(recipes, line, epoch).expect("keyed")
        };
        let base = key(&toolchain, &recipes, &BASE, &epoch);
        prop_assert_eq!(base, key(&toolchain, &recipes, &BASE, &epoch), "a function");
        if other_epoch != epoch {
            prop_assert_ne!(base, key(&toolchain, &recipes, &BASE, &other_epoch));
        }
        // A stage 0 image's pin.
        let mut repinned = toolchain.clone();
        let pinned = &mut repinned.stage0.images[image % toolchain.stage0.images.len()];
        let mut digest = *pinned.digest.bytes();
        digest[flip] ^= 1;
        pinned.digest = atomos_recipe::value::Sha256::try_from(hex::encode(digest)).expect("a digest");
        prop_assert_ne!(base, key(&repinned, &recipes, &BASE, &epoch));
        // The stage 0's name, release and each of its compilers.
        let word = |text: &str| atomos_recipe::value::Word::try_from(text.to_owned()).expect("a word");
        let mut renamed = toolchain.clone();
        renamed.stage0.name = atomos_recipe::value::Name::try_from("other".to_owned()).expect("a name");
        prop_assert_ne!(base, key(&renamed, &recipes, &BASE, &epoch));
        let mut released = toolchain.clone();
        released.stage0.release = word("sx0000.00.0");
        prop_assert_ne!(base, key(&released, &recipes, &BASE, &epoch));
        for compiler in 0..3 {
            let mut recompiled = toolchain.clone();
            let compilers = &mut recompiled.stage0.compilers;
            *[&mut compilers.c, &mut compilers.cxx, &mut compilers.rust][compiler] = word("other-cc");
            prop_assert_ne!(base, key(&recompiled, &recipes, &BASE, &epoch), "compiler {}", compiler);
        }
        // A pass's place, and a switch of one.
        let mut moved = toolchain.clone();
        let at = pass % moved.passes.len();
        moved.passes[at].place = match moved.passes[at].place {
            atomos_recipe::toolchain::Place::Destination => atomos_recipe::toolchain::Place::Sysroot,
            _ => atomos_recipe::toolchain::Place::Destination,
        };
        prop_assert_ne!(base, key(&moved, &recipes, &BASE, &epoch));
        let mut switched = toolchain.clone();
        if let Some(first) = switched.passes.iter_mut().find(|pass| !pass.switches.is_empty()) {
            first.switches.pop();
            prop_assert_ne!(base, key(&switched, &recipes, &BASE, &epoch));
        }
        // A recipe's source, which some pass builds.
        let mut resourced = recipes.clone();
        let named = &toolchain.passes[at].recipe;
        let recipe = resourced.iter_mut().find(|recipe| &recipe.name == named).expect("its recipe");
        recipe.source.size += 1;
        prop_assert_ne!(base, key(&toolchain, &resourced, &BASE, &epoch));
        // The line's profile.
        let other = Line { profile: OTHER_PROFILE, ..BASE };
        prop_assert_ne!(base, key(&toolchain, &recipes, &other, &epoch));
        // What makes no other bytes keeps the key: a citation.
        let mut recited = recipes.clone();
        for recipe in &mut recited {
            recipe.licence.verified_in = atomos_recipe::value::Citations::try_from(vec![
                atomos_recipe::value::Citation::try_from("COPYING:1".to_owned()).expect("a citation"),
            ])
            .expect("citations");
        }
        prop_assert_eq!(base, key(&toolchain, &recited, &BASE, &epoch));
    }
}

/// Requirement: the toolchain's passes build for the machines their places
/// say, never natively -- the tools for the target, the rest for it as
/// their host -- and only the destination's are compiled with the line's
/// profile and have their debug information separated (brief M24.5:
/// "a host package removed changes nothing"). Technique: specification
/// table over the line's own toolchain. Oracle: autoconf's `--build`,
/// `--host` and `--target`, and the GNU name of the build machine.
#[test]
fn every_pass_is_a_cross_build_and_only_the_destination_ships() {
    use atomos_recipe::toolchain::{BUILD, TARGET};
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let plans = toolchain.plan(&recipes, &BASE).expect("planned");
    assert_eq!(plans.len(), 11);
    let (links, passes) = plans.split_first().expect("the sysroot's links");
    assert_eq!(links.0, "sysroot");
    assert!(
        links
            .1
            .steps
            .iter()
            .all(|step| matches!(step, Step::Link { path, .. } if path.starts_with("/sysroot/")))
    );
    for (title, planned) in passes {
        let place = title.rsplit(", ").next().expect("a place");
        let configure = planned.steps.iter().find_map(|step| match step {
            Step::Run { command, .. } if command[0] == "/source/configure" => Some(command),
            _ => None,
        });
        if let Some(configure) = configure {
            assert!(configure.contains(&format!("--build={BUILD}")), "{title}");
            let machine = if place == "tools" {
                format!("--target={TARGET}")
            } else {
                format!("--host={TARGET}")
            };
            assert!(configure.contains(&machine), "{title}");
        }
        let profiled = planned.environment.iter().any(|(name, _)| name == "CFLAGS");
        let headers = title.starts_with("linux-headers");
        assert_eq!(profiled, place != "tools" && !headers, "{title}");
        assert_eq!(
            planned.steps.last() == Some(&Step::SeparateDebug),
            place == "destination" && !headers,
            "{title}"
        );
    }
}

/// Requirement: GCC takes the line's processor level as its default from
/// the line, never from its recipe (brief M24.5: "the toolchain sets no
/// processor baseline of its own"). Technique: example. Oracle: GCC's
/// `--with-arch` (`gcc/doc/install.texi:1723`).
#[test]
fn gcc_s_default_level_is_the_line_s() {
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let plans = toolchain.plan(&recipes, &BASE).expect("planned");
    let (_, planned) = plans
        .iter()
        .find(|(title, _)| title == "gcc, tools")
        .expect("the first GCC");
    let configure = planned
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[0] == "/source/configure" => Some(command),
            _ => None,
        })
        .expect("configured");
    assert_eq!(
        configure.last().map(String::as_str),
        Some(format!("--with-arch={}", BASE.baseline.word()).as_str())
    );
    // Its releases beside its own are unpacked first, into its tree.
    assert_eq!(
        planned.steps[0].to_string(),
        "unpack gmp-6.3.0.tar.xz into /source/gmp"
    );
}

/// Requirement: glibc 2.44's release, which lacks its maintained branch's
/// security fixes, is built only as a stage of the bootstrap and delivered
/// by nothing until the owner answers debianexit's Q1 (the coordinator's
/// ruling on toolchainboot's review, 2026-12-23). Technique: example over
/// the line's toolchain. Oracle: the plans' declared outputs -- what a
/// build delivers.
#[test]
fn a_held_recipe_is_built_but_delivers_nothing() {
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let held: Vec<&str> = recipes
        .iter()
        .filter(|recipe| recipe.held.is_some())
        .map(|recipe| recipe.name.as_str())
        .collect();
    assert_eq!(held, ["glibc"]);
    let plans = toolchain.plan(&recipes, &BASE).expect("planned");
    let mut glibc_passes = 0;
    for (title, planned) in &plans {
        if title.starts_with("glibc, ") {
            glibc_passes += 1;
            assert!(planned.outputs.is_empty(), "{title}");
        } else if title.ends_with(", destination") {
            assert!(!planned.outputs.is_empty(), "{title}");
        }
    }
    // Built three times -- twice for the sysroot, once for the destination.
    assert_eq!(glibc_passes, 3);
}

/// Requirement: a bill of materials names every licence of what a recipe
/// builds from -- GCC's GMP, MPFR and MPC, linked into cc1 and lto1, each
/// under its own (review of toolchainboot, finding 9). Technique: example.
/// Oracle: each release's README, cited in the recipe.
#[test]
fn gcc_s_licences_are_its_own_and_its_beside_releases() {
    let gcc = recipe("gcc");
    let licences: Vec<&str> = gcc
        .licences()
        .map(|licensed| licensed.expression.as_str())
        .collect();
    assert_eq!(
        licences,
        [
            "GPL-3.0-or-later",
            "LGPL-3.0-or-later OR GPL-2.0-or-later",
            "LGPL-3.0-or-later",
            "LGPL-3.0-or-later",
        ]
    );
    // A recipe with nothing beside it names its release's alone.
    assert_eq!(recipe("openssl").licences().count(), 1);
}

/// Requirement: the first GCC, built before any C library exists, is told
/// the version of the C library the line builds, so that it assumes what
/// that library has (`gcc/doc/install.texi`, `--with-glibc-version`).
/// Technique: example, against the recipe. Oracle: glibc's recipe's
/// version.
#[test]
fn the_first_gcc_knows_the_line_s_glibc() {
    let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
    let toolchain = line::toolchain().expect("the line's toolchain");
    let plans = toolchain.plan(&recipes, &BASE).expect("planned");
    let (_, first) = plans
        .iter()
        .find(|(title, _)| title == "gcc, tools")
        .expect("the first GCC");
    let told = first
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } => command
                .iter()
                .find_map(|argument| argument.strip_prefix("--with-glibc-version=")),
            _ => None,
        })
        .expect("--with-glibc-version");
    assert_eq!(told, recipe("glibc").version.as_str());
}
