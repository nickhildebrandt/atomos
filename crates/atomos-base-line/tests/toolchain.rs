// SPDX-License-Identifier: Apache-2.0

//! The base's GNU part (brief gnupart; roadmap M24.5): the line's
//! toolchain read from its data, the golden of its passes, its key's
//! properties, and the root it makes -- for the target alone, proven by a
//! program of each language.

use std::fmt::Write as _;

use atomos_base_line::BASE;
use atomos_recipe::key::Environment;
use atomos_recipe::plan::{Plan, Step};
use atomos_recipe::toolchain::{self, BUILD, Place, TARGET, Toolchain, Unplanned};
use atomos_recipe::{Recipe, read};
use atomos_testkit::golden;
use proptest::prelude::*;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The line's toolchain file.
const LINE: &str = include_str!("../data/toolchain.yaml");

fn recipes() -> Vec<Recipe> {
    atomos_base_line::toolchain_recipes().expect("the toolchain's recipes")
}

fn plans() -> Vec<(String, Plan)> {
    atomos_base_line::toolchain()
        .expect("the line's toolchain")
        .plan(&recipes(), &BASE)
        .expect("planned")
}

/// The configure line of a plan, if it has one.
fn configured(plan: &Plan) -> Option<&Vec<String>> {
    plan.steps.iter().find_map(|step| match step {
        Step::Run { command, .. } if command[0].ends_with("configure") => Some(command),
        _ => None,
    })
}

/// Requirement: the toolchain is what a reviewer reads -- each of its
/// recipes with every switch, where its release says it and why, and every
/// pass's plan, each with why the pass is needed (brief gnupart, item 2:
/// "say each pass's reason in the plan's golden"). Technique: golden file.
/// Oracle: the reviewed file, blessed with `ATOMOS_BLESS=1`.
#[test]
fn the_toolchain_s_passes_are_the_reviewed_ones() {
    let mut text = String::new();
    for recipe in recipes() {
        let _ = writeln!(
            text,
            "== {} {} ({}, {} build by {}, check: {})",
            recipe.name,
            recipe.version,
            recipe.tag,
            recipe.build.kind(),
            recipe.compiler.c(),
            recipe.check
        );
        for switch in recipe.build.switches() {
            let cited: Vec<String> = switch
                .verified_in()
                .iter()
                .map(|citation| citation.at(recipe.tag.as_str()))
                .collect();
            let _ = writeln!(
                text,
                "switch {} -- {} -- {} -- {}",
                switch.spelled(),
                cited.join(" "),
                switch.reason().at(recipe.tag.as_str()),
                switch
                    .held()
                    .map_or_else(|unheld| atomos_error::said(unheld), |_| "held".to_owned()),
            );
        }
    }
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let all = recipes();
    let passes = toolchain.passes(&all).expect("the passes");
    let mut switched = passes.iter();
    for (title, planned) in plans() {
        let _ = writeln!(text, "== {title}");
        // A pass's own switches, after its recipe's, each with its reason.
        if title != "sysroot"
            && title != "probe"
            && let Some(pass) = switched.next()
        {
            for switch in &pass.switches {
                let _ = writeln!(
                    text,
                    "pass switch {} -- {}",
                    switch.spelled(),
                    switch.reason().at(pass.recipe.tag.as_str()),
                );
            }
        }
        let _ = write!(text, "{planned}");
    }
    golden::held(
        std::path::Path::new(HERE).join("tests/fixtures/plans/toolchain.txt"),
        &text,
    );
}

/// Requirement: the fuzz target that reads the toolchain starts from the
/// line's own (CONTRIBUTING.md 7). Technique: golden file. Oracle: the
/// line's toolchain file, blessed with `ATOMOS_BLESS=1`.
#[test]
fn the_fuzz_target_s_seed_is_the_line_s_toolchain() {
    golden::held(
        std::path::Path::new(HERE).join("../../fuzz/corpus/read_toolchain/toolchain.yaml"),
        LINE,
    );
}

/// Requirement: the toolchain's libraries a meson build may take from
/// wherever its build root lays them (`atomos_recipe::found::TOOLCHAIN`)
/// are exactly the libraries the toolchain's destination passes declare,
/// each by its name up to `.so` -- none a hand list adds, none it forgets
/// (the glib block's fix round, 2026-12-28). Technique: the line's own
/// data. Oracle: the toolchain's recipes' outputs, as written.
#[test]
fn the_toolchain_s_libraries_a_build_may_find_are_those_its_root_declares() {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let recipes = recipes();
    let declared: std::collections::BTreeSet<String> = (toolchain.passes.iter())
        .filter(|pass| pass.place == Place::Destination)
        .filter_map(|pass| recipes.iter().find(|recipe| recipe.name == pass.recipe))
        .flat_map(|recipe| recipe.outputs.all())
        .filter_map(|output| {
            let path = output.path.to_string();
            let file = path.rsplit('/').next()?.to_owned();
            let end = file.find(".so")? + ".so".len();
            file.starts_with("lib").then(|| file[..end].to_owned())
        })
        .collect();
    let listed: std::collections::BTreeSet<String> = (atomos_recipe::found::TOOLCHAIN.iter())
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(listed, declared);
    assert!(listed.contains("libm.so") && listed.contains("libatomic.so"));
}

/// Requirement: the passes are the fewest that give a C library and
/// runtime libraries built only from the line's sources, in this order:
/// the kernel's headers, binutils and a GCC without a C library for the
/// first glibc, the whole GCC against it, and then the line's root --
/// headers, glibc again by the whole GCC, GCC's runtime libraries (brief
/// gnupart, item 2). Technique: the line's own passes. Oracle: GCC's
/// installation manual's cross build and glibc's build-many-glibcs.py.
#[test]
fn the_passes_build_the_line_s_root_in_the_gnu_order() {
    let titles: Vec<String> = plans()
        .into_iter()
        .map(|(title, _)| title.split(':').next().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(
        titles,
        [
            "sysroot",
            "linux-headers, sysroot",
            "binutils, tools",
            "gcc, tools",
            "glibc, sysroot",
            "gcc, tools",
            "linux-headers, destination",
            "glibc, destination",
            "gcc, destination",
            "probe",
        ]
    );
}

/// Requirement: nothing of the environment reaches what the line ships: the
/// tools are built by the official Clang for the build machine, named by no
/// distribution, as a cross toolchain for the target; every pass for the
/// sysroot and the destination is configured for the target as its host,
/// takes the tools' compiler by that name and no `CC` of the environment,
/// and only the destination's glibc runs its suite (brief gnupart, item 3;
/// D-20261224-0014, -0016). Technique: decision table over the places.
/// Oracle: autoconf's `--build`/`--host`/`--target` and the decisions.
#[test]
fn every_pass_for_the_target_is_built_by_the_tools_for_the_target() {
    for (title, planned) in plans().into_iter().skip(1) {
        let variables: Vec<&str> = planned
            .environment
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        let tools = title.contains(", tools");
        if let Some(configure) = configured(&planned) {
            let host = if tools { BUILD } else { TARGET };
            for wanted in [
                format!("--build={BUILD}"),
                format!("--host={host}"),
                format!("--target={TARGET}"),
            ] {
                assert!(configure.contains(&wanted), "{title}: {wanted}");
            }
            assert_eq!(
                planned.environment.iter().find(|(name, _)| name == "CC"),
                tools
                    .then(|| ("CC".to_owned(), "clang".to_owned()))
                    .as_ref(),
                "{title}"
            );
            assert_eq!(variables.contains(&"CFLAGS"), !tools, "{title}");
        }
        assert_eq!(
            planned.environment[0],
            ("PATH".to_owned(), toolchain::PATH.to_owned()),
            "{title}"
        );
        // The check runs apart from the build, after its install.
        let checked = planned
            .check
            .iter()
            .any(|step| step.to_string().contains("make check run-built-tests=yes"));
        assert_eq!(checked, title.starts_with("glibc, destination"), "{title}");
        // Only the line's root declares what it holds.
        assert_eq!(
            planned.outputs.lines().is_empty(),
            !title.contains(", destination"),
            "{title}"
        );
    }
}

/// Requirement: the line's root is a root a program is built against and
/// runs in: a C and a C++ program, each built by the official Clang with
/// the root as its sysroot and run under the root's own loader with the
/// root's libraries alone (brief gnupart, tests). Technique: the plan's
/// last steps. Oracle: Clang's `--sysroot` and glibc's loader's
/// `--library-path`.
#[test]
fn the_line_s_root_is_proven_by_a_program_of_each_language() {
    let all = plans();
    let (title, probe) = all.last().expect("the probe");
    assert_eq!(title, "probe");
    let said: Vec<String> = probe.steps.iter().map(ToString::to_string).collect();
    for (file, compiler) in [("probe.c", "clang"), ("probe.cpp", "clang++")] {
        let program = format!("/build/{}", file.replace('.', "-"));
        assert!(
            said.iter()
                .any(|step| step.starts_with(&format!("write /build/{file}:")))
        );
        assert!(said.contains(&format!(
            "run in /build: {compiler} --sysroot=/destination -fuse-ld=lld -O2 -o {program} /build/{file}"
        )));
        assert!(said.contains(&format!(
            "run in /build: /destination/usr/lib/ld-linux-x86-64.so.2 --library-path /destination/usr/lib {program}"
        )));
    }
}

/// The toolchain's key with the environment's output digest `environment`,
/// a fixed description's, and `protocol`.
fn toolchain_key(
    toolchain: &Toolchain,
    recipes: &[Recipe],
    environment: [u8; 32],
    protocol: [u8; 32],
) -> [u8; 32] {
    let environment = Environment {
        output: environment,
        description: [2; 32],
    };
    toolchain
        .key(recipes, &BASE, (&environment, &protocol))
        .expect("keyed")
}

proptest! {
    // 32 cases, fewer than the tier's: each case reads the line's recipes
    // and keys the whole toolchain four times, every pass's plan with it.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Requirement: the toolchain's key is a function of what makes its
    /// bytes -- the Debian environment's key and the protocol, the epoch of
    /// the code that carries a plan out, among
    /// them -- and changes with each (brief gnupart, tests: "the key
    /// changes with each input"). Technique: property over random
    /// environments and protocols. Oracle: equality of inputs.
    #[test]
    fn the_toolchain_s_key_follows_its_environment_and_protocol(
        one in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
        protocol in any::<[u8; 32]>(),
        later in any::<[u8; 32]>(),
    ) {
        let recipes = recipes();
        let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
        let first = toolchain_key(&toolchain, &recipes, one, protocol);
        prop_assert_eq!(first, toolchain_key(&toolchain, &recipes, one, protocol));
        prop_assert_eq!(first == toolchain_key(&toolchain, &recipes, other, protocol), one == other);
        prop_assert_eq!(first == toolchain_key(&toolchain, &recipes, one, later), protocol == later);
    }
}

/// Requirement: a changed pass, switch, recipe source, compiler or
/// environment's description rebuilds the whole line, and a changed
/// reason, citation or output's licence rebuilds nothing (brief gnupart;
/// the recipes' rule that a reason is text for the review; roadmap M24.81:
/// no build reads an output's licence). Technique: one breaker per input.
/// Oracle: the key's equality.
#[test]
fn the_toolchain_s_key_changes_with_each_input_and_no_reason() {
    let recipes = recipes();
    let line = atomos_base_line::toolchain().expect("the line's toolchain");
    let base = toolchain_key(&line, &recipes, [0; 32], [1; 32]);
    let read = |text: &str| toolchain::read(text, &recipes).expect("a toolchain");
    let with = |old: &str, new: &str| {
        assert!(LINE.contains(old), "{old}");
        toolchain_key(
            &read(&LINE.replacen(old, new, 1)),
            &recipes,
            [0; 32],
            [1; 32],
        )
    };
    // What makes its bytes.
    assert_ne!(
        with("        value: /sysroot\n", "        value: /sysroot2\n"),
        base
    );
    assert_ne!(
        with("    sha256: d14d3b1a", "    sha256: e14d3b1a"),
        base,
        "the compiler's pin"
    );
    assert_ne!(
        with(
            "    make:\n      targets: [all-gcc, all-target-libgcc]\n",
            "    make:\n      targets: [all-gcc]\n"
        ),
        base
    );
    // What does not.
    assert_eq!(
        with(
            "because: \"the first C library is compiled against the kernel's interface\"",
            "because: \"another word for it\""
        ),
        base
    );
    assert_eq!(
        with(
            "        verified_in: [ld/configure.ac:79]\n",
            "        verified_in: [ld/configure.ac:80]\n"
        ),
        base
    );
    // A recipe's source.
    let mut moved = recipes.clone();
    let text = include_str!("../data/recipes/linux-headers.yaml")
        .replace("size: 162733828", "size: 162733829");
    moved[3] = read_recipe("linux-headers", &text);
    assert_ne!(toolchain_key(&line, &moved, [0; 32], [1; 32]), base);
    // What the sandbox shows the build.
    let described = Environment {
        output: [0; 32],
        description: [3; 32],
    };
    assert_ne!(
        line.key(&recipes, &BASE, (&described, &[1; 32]))
            .expect("keyed"),
        base
    );
    // An output's own licence, which no build reads.
    let gcc = include_str!("../data/recipes/gcc.yaml");
    let relicensed = gcc.replacen(
        "      licence: GPL-3.0-or-later WITH GCC-exception-3.1\n",
        "      licence: GPL-3.0-or-later\n",
        1,
    );
    assert_ne!(relicensed, gcc);
    let mut licensed = recipes.clone();
    let at = licensed
        .iter()
        .position(|recipe| recipe.name.as_str() == "gcc")
        .expect("gcc");
    licensed[at] = read_recipe("gcc", &relicensed);
    assert_eq!(toolchain_key(&line, &licensed, [0; 32], [1; 32]), base);
}

/// A variable of a plan's environment.
fn variable<'a>(plan: &'a Plan, name: &str) -> Option<&'a str> {
    (plan.environment.iter())
        .find(|(each, _)| each == name)
        .map(|(_, value)| value.as_str())
}

/// The plan of the pass whose title begins with `title`.
fn pass<'a>(plans: &'a [(String, Plan)], title: &str) -> &'a Plan {
    &plans
        .iter()
        .find(|(each, _)| each.starts_with(title))
        .unwrap_or_else(|| panic!("a pass {title}"))
        .1
}

/// Requirement: GCC's runtime libraries, which its configure links by
/// `LDFLAGS_FOR_TARGET` and nothing of `LDFLAGS`, are linked with the
/// line's flags, as every library the line ships is -- full RELRO among
/// them (the review of gnupart, finding 6). Technique: breaker -- the
/// variable's value in the shipped pass, and its absence where no profile
/// is taken or no library is built for a target. Oracle: GCC's
/// `configure.ac:3040` and `Makefile.tpl:332` at releases/gcc-16.2.0, and
/// measurement 0355 (the shipped libraries without `BIND_NOW` before).
#[test]
fn the_runtime_libraries_are_linked_with_the_line_s_flags() {
    let plans = plans();
    let shipped = pass(&plans, "gcc, destination");
    let link = variable(shipped, "LDFLAGS").expect("the line's link flags");
    assert!(link.contains("-z,now"), "{link}");
    assert_eq!(variable(shipped, "LDFLAGS_FOR_TARGET"), Some(link));
    // The tools take no profile; glibc builds no library for a target.
    assert_eq!(
        variable(pass(&plans, "gcc, tools"), "LDFLAGS_FOR_TARGET"),
        None
    );
    assert_eq!(
        variable(pass(&plans, "glibc, destination"), "LDFLAGS_FOR_TARGET"),
        None
    );
}

/// Requirement: a pass that leaves its recipe's own switches out holds its
/// record to its own switches alone, and one that keeps them to both --
/// so that no switch not passed is held and none passed goes unheld (the
/// review of gnupart, finding 5). Technique: breaker -- the first glibc
/// planned without its recipe's switches. Oracle: the pass's switches, as
/// config.log records them.
#[test]
fn a_pass_holds_its_record_to_the_switches_it_passes() {
    let held = |text: &str| -> Vec<String> {
        let toolchain = toolchain::read(text, &recipes()).expect("a toolchain");
        let plans = toolchain.plan(&recipes(), &BASE).expect("planned");
        pass(&plans, "glibc, sysroot")
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Hold { asked, format, .. } => {
                    Some(asked.iter().map(|entry| entry.said(*format)).collect())
                }
                _ => None,
            })
            .expect("glibc's record held")
    };
    let both = held(LINE);
    assert_eq!(
        both.first().map(String::as_str),
        Some("define __LINUX_KERNEL_VERSION (6 * 65536 + 12 * 256 + 0)")
    );
    assert_eq!(both.len(), 14);
    let first = "    because: \"the C library the whole GCC's runtime libraries are compiled and \
                 linked against\"\n";
    assert!(LINE.contains(first));
    let alone = held(&LINE.replacen(first, &format!("{first}    own: false\n"), 1));
    assert_eq!(
        alone,
        [
            "output sysheaders /sysroot/usr/include",
            "output BUILD_CC clang"
        ]
    );
}

fn read_recipe(name: &str, text: &str) -> Recipe {
    read(name, text).expect("a recipe")
}

/// Requirement: a text that is no toolchain is refused with the file it
/// was read as and where (CONTRIBUTING.md 7). Technique: breaker. Oracle:
/// the reader's own refusal.
#[test]
fn a_text_that_is_no_toolchain_is_refused_where_it_is_wrong() {
    let refused = toolchain::read("passes: [\n", &recipes()).expect_err("no toolchain");
    assert!(
        matches!(&refused, atomos_recipe::Refused::Read { name, .. } if name == "toolchain"),
        "{refused:?}"
    );
    assert!(toolchain::read(LINE, &recipes()).is_ok());
}

/// Requirement: the toolchain's environment is named by its packages and
/// what the releases ask of them, each requirement cited in its release's
/// installation notes and laid by the environment (brief gnupart, item 4).
/// Technique: the line's own file. Oracle: glibc's `INSTALL` and GCC's
/// `gcc/doc/install.texi`, as cited.
#[test]
fn the_environment_names_what_the_releases_ask_of_it() {
    let toolchain: Toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let asked: Vec<(String, String)> = toolchain
        .environment
        .requires
        .iter()
        .map(|requirement| (requirement.recipe.to_string(), requirement.tool.to_string()))
        .collect();
    // Of Debian's required set too: GNU sed, which glibc's INSTALL asks
    // for, and tar, which GCC's does (review of gnupart, finding 10).
    for wanted in [
        ("glibc", "make"),
        ("glibc", "python"),
        ("gcc", "make"),
        ("glibc", "sed"),
        ("gcc", "tar"),
    ] {
        assert!(
            asked.contains(&(wanted.0.to_owned(), wanted.1.to_owned())),
            "{wanted:?}"
        );
    }
    for requirement in &toolchain.environment.requires {
        let environment = &toolchain.environment;
        assert!(
            environment.packages.contains(&requirement.package)
                || environment.required.contains(&requirement.package),
            "{}",
            requirement.package
        );
    }
}

/// The toolchain `text` says, read as its file is and held to no recipe.
fn read_toolchain(text: &str) -> Toolchain {
    atomos_yaml::read(text).expect("a toolchain")
}

/// The line's toolchain with `old`, which it holds, replaced by `new`.
fn changed(old: &str, new: &str) -> String {
    assert!(LINE.contains(old), "{old}");
    LINE.replacen(old, new, 1)
}

/// Requirement: a pass is a recipe of the line, of a kind the passes
/// build, with switches its build spells and a reason it is needed; and
/// some pass builds what the line ships (brief gnupart, items 1 and 2). Technique: decision table, one
/// breaker per refusal. Oracle: the refusal named, with the pass's
/// place in the order.
#[test]
fn a_pass_is_a_recipe_of_the_line_with_its_reason() {
    // The image recipes too, so that one of another kind can be named.
    let mut recipes = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    recipes.extend(atomos_base_line::recipes().expect("the line's recipes"));
    let refused = |text: String| read_toolchain(&text).passes(&recipes).expect_err(&text);
    let first = "  - recipe: linux-headers\n    place: sysroot\n";
    let unknown = refused(changed(first, "  - recipe: bash\n    place: sysroot\n"));
    assert_eq!(
        atomos_error::said(&unknown),
        "pass 1 builds bash, which is no recipe of the line"
    );
    let kind = refused(changed(first, "  - recipe: openssl\n    place: sysroot\n"));
    assert_eq!(
        kind,
        Unplanned::Kind {
            pass: 1,
            recipe: "openssl".to_owned(),
            build: "make",
        }
    );
    assert_eq!(
        atomos_error::said(&kind),
        "pass 1 builds openssl, a make build: a pass is an autotools or headers build"
    );
    for written in [
        "    make:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
        "    install:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
        "    own: false\n",
        "    switches:\n      - enable: x\n        verified_in: [Makefile:1]\n        reason: {row: M24.5}\n",
    ] {
        let wrong = refused(changed(first, &format!("{first}{written}")));
        assert_eq!(wrong, Unplanned::Headers { pass: 1 }, "{written}");
    }
    let in_the_tools = refused(changed(
        first,
        "  - recipe: linux-headers\n    place: tools\n",
    ));
    assert!(
        atomos_error::said(&in_the_tools).contains("pass 1 installs the kernel's headers"),
        "{}",
        atomos_error::said(&in_the_tools)
    );
    let unreasoned = refused(changed(
        "    because: \"the first C library is compiled against the kernel's interface\"\n",
        "    because: \" \"\n",
    ));
    assert_eq!(unreasoned, Unplanned::Unreasoned { pass: 1 });
    // A switch no build spells is refused as the file is read.
    let switched = atomos_yaml::read::<Toolchain>(&changed(
        "      - with: build-sysroot\n",
        "      - variable: build-sysroot\n",
    ))
    .expect_err("a variable's name is a letter or _");
    assert!(
        atomos_error::said(&switched).contains("a variable's name is a letter or _"),
        "{}",
        atomos_error::said(&switched)
    );
    // One its recipe's build cannot hold is refused with its pass.
    let symbol = refused(changed(
        "      - with: build-sysroot\n        value: /sysroot\n",
        "      - enable: build-sysroot\n        define: X\n",
    ));
    assert!(
        matches!(&symbol, Unplanned::Switch { pass: 8, .. }),
        "{symbol:?}"
    );
    assert!(
        atomos_error::said(&symbol).contains("the build's record is unread"),
        "{}",
        atomos_error::said(&symbol)
    );
    // A pass's recipe with an input, which the toolchain's key would
    // not hold.
    let mut inputs = recipes.clone();
    let binutils = inputs
        .iter()
        .position(|recipe| recipe.name.as_str() == "binutils")
        .expect("binutils");
    let text = format!(
        "{}inputs:\n  - link: zlib-rs\n    verified_in: [configure.ac:1]\n",
        include_str!("../data/recipes/binutils.yaml")
    );
    inputs[binutils] = read("binutils", &text).expect("binutils with an input");
    let fed = read_toolchain(LINE)
        .passes(&inputs)
        .expect_err("a pass with an input");
    assert!(
        matches!(&fed, Unplanned::Inputs { recipe, .. } if recipe == "binutils"),
        "{fed:?}"
    );
    assert!(
        atomos_error::said(&fed).contains("which declares inputs"),
        "{}",
        atomos_error::said(&fed)
    );
    let unshipped = refused(LINE.replace("place: destination", "place: sysroot"));
    assert_eq!(unshipped, Unplanned::NothingShipped);
    assert!(atomos_error::said(&unshipped).contains("destination"));
    assert_eq!(
        [Place::Tools, Place::Sysroot, Place::Destination].map(Place::word),
        ["tools", "sysroot", "destination"]
    );
}

/// Requirement: what the environment is asked is of a recipe a pass
/// builds and a package it is laid with or of Debian's required set it
/// names (brief gnupart, item 4; review of gnupart, finding 10).
/// Technique: decision table, one breaker per refusal. Oracle: the
/// refusal named.
#[test]
fn a_requirement_is_of_a_pass_and_of_a_package_laid() {
    let recipes = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    let refused = |text: String| read_toolchain(&text).passes(&recipes).expect_err(&text);
    let unrequired = refused(changed(
        "      recipe: glibc\n      verified_in",
        "      recipe: zlib-rs\n      verified_in",
    ));
    assert_eq!(
        atomos_error::said(&unrequired),
        "make is required by zlib-rs, which no pass builds"
    );
    let unlaid = refused(changed("    - make\n", ""));
    assert_eq!(
        atomos_error::said(&unlaid),
        "make is required in the package make, which is neither of the environment's \
         packages nor of Debian's required set it names"
    );
    // A package of the required set may be required (GNU sed, which
    // glibc's INSTALL asks for), but only one the file names.
    assert!(
        read_toolchain(LINE)
            .environment
            .requires
            .iter()
            .any(|requirement| requirement.package.as_str() == "sed")
    );
    let unnamed = refused(changed("  required:\n    - sed\n", "  required:\n"));
    assert_eq!(
        unnamed,
        Unplanned::Unlaid {
            tool: "sed".to_owned(),
            package: "sed".to_owned(),
        }
    );
}
