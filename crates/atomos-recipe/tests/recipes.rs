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

fn recipe(name: &str) -> Recipe {
    line::recipes()
        .expect("the line's recipes")
        .into_iter()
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
    assert_eq!(recipes.len(), 3);
    for recipe in &recipes {
        let key = recipe.source.authentication.key().expect("each is signed");
        assert!(line::key(key.file.as_str()).is_some(), "{}", key.file);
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
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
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
            atomos_recipe::system::Build::Make(make) => &mut make.switches,
            atomos_recipe::system::Build::Autotools(switches) => &mut switches.switches,
            atomos_recipe::system::Build::Cargo(cargo) => &mut cargo.switches,
            _ => unreachable!("the line's three kinds"),
        };
        let dropped = drop_switch % switches.len();
        switches.remove(dropped);
        prop_assert_ne!(base, key(&switched, &BASE, &environment, &epoch));
        // The baseline is framed into every key as its word; with one level
        // decided (D-20261223-0439) there is no second value to vary it by.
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
            format!("{openssl}profile:\n  departures:\n    - add: lto=thin\n      measurement: 1\n"),
            "not a setting this recipe can add",
        ),
        (
            openssl.replace("    - file: /usr/bin/openssl\n      mode: \"0755\"\n", "    - file: /usr/bin/openssl\n      mode: \"0755\"\n      from: apps/openssl\n"),
            "only there",
        ),
        (zlib.replace("      from: target/release/libz.so.1\n", ""), "only there"),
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
            format!("{openssl}profile:\n  departures:\n    - add: -mavx512f\n      measurement: 1\n"),
            "chooses a processor or its features",
        ),
        // A directory of a build that installs nothing itself.
        (
            zlib.replace("  development:\n", "  development:\n    - directory: /usr/include/z\n"),
            "no directory of its build",
        ),
        (openssl.replace("mode: \"0755\"", "mode: \"+755\""), "no mode"),
        (
            zlib.replace("  runtime:\n    - file: /usr/lib/libz.so.1\n      mode: \"0644\"\n      from: target/release/libz.so.1\n", "  runtime: []\n"),
            "ships something",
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
/// it has -- M24.5's glibc is built with them.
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
