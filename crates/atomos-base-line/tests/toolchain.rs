// SPDX-License-Identifier: Apache-2.0

//! The base's toolchain (brief gnupart; brief llvmruntimes; brief
//! toolchaindebian; roadmap M24.5): the line's toolchain read from its
//! data, the golden of its passes, its key's properties, and the root it
//! makes -- glibc by the environment's GCC, natively, its runtime LLVM's,
//! proven by a program of each language.

use std::fmt::Write as _;

use atomos_recipe::BASE;
use atomos_recipe::key::Environment;
use atomos_recipe::plan::{Plan, Step};
use atomos_recipe::toolchain::{self, Toolchain, Unplanned};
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
            "== {} {} ({}, {} build by {})",
            recipe.name,
            recipe.version,
            recipe.tag,
            recipe.build.kind(),
            recipe.compiler.c(),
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
        if title != "probe"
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
            // The locale it lays, where it is cited and why.
            if let Some(locale) = &pass.pass.locale {
                let tag = pass.recipe.tag.as_str();
                let cited: Vec<String> = (locale.verified_in.iter())
                    .map(|citation| citation.at(tag))
                    .collect();
                let _ = writeln!(
                    text,
                    "pass locale {} as {} -- {} -- {}",
                    locale.name.supported(),
                    locale.name.laid(),
                    cited.join(" "),
                    locale.reason.at(tag),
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
/// are exactly the libraries the toolchain's passes declare,
/// each by its name up to `.so` -- none a hand list adds, none it forgets
/// (the glib block's fix round, 2026-12-28). Technique: the line's own
/// data. Oracle: the toolchain's recipes' outputs, as written.
#[test]
fn the_toolchain_s_libraries_a_build_may_find_are_those_its_root_declares() {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let recipes = recipes();
    let declared: std::collections::BTreeSet<String> = (toolchain.passes.iter())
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
    assert!(listed.contains("libm.so") && listed.contains("libc++.so"));
}

/// Requirement: the passes are the fewest that give the line's root with
/// no compiler built, in this order: the kernel's headers, glibc by the
/// environment's GCC, and LLVM's runtime in its passes (brief
/// toolchaindebian, item 1; brief llvmruntimes, items 1 and 3). Technique:
/// the line's own passes. Oracle: D-20261227-0946.
#[test]
fn the_passes_build_the_line_s_root_with_no_compiler_built() {
    let titles: Vec<String> = plans()
        .into_iter()
        .map(|(title, _)| title.split(':').next().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(
        titles,
        [
            "linux-headers",
            "glibc",
            "llvm-runtimes",
            "llvm-runtimes",
            "llvm-runtimes",
            "llvm-runtimes",
            "probe",
        ]
    );
    // The root's links are laid before the first pass, and only there.
    let plans = plans();
    let links: Vec<usize> = (plans.iter())
        .map(|(_, plan)| {
            (plan.steps.iter())
                .filter(|step| matches!(step, Step::Link { .. }))
                .count()
        })
        .collect();
    assert_eq!(links[0], toolchain::destination_links().count());
    assert!(links[1..].iter().all(|count| *count == 0), "{links:?}");
}

/// Requirement: glibc is built natively by the environment's GCC -- its
/// recipe's compiler, `CC=gcc`, and `BUILD_CC=gcc` -- against the root's
/// headers, configured for no other machine, with the line's compile line,
/// into the root; every pass sees the toolchain's programs first, and only
/// the root declares what it holds, a recipe of several passes with its
/// last (brief toolchaindebian, item 1; D-20261224-0016, D-20261227-0946).
/// Technique: decision table over the passes. Oracle: glibc's `INSTALL`
/// (a native build), autoconf's `--build`/`--host`/`--target`, and the
/// decisions.
#[test]
fn glibc_is_built_natively_by_the_environment_s_gcc() {
    let plans = plans();
    let glibc = pass(&plans, "glibc: ");
    let configure = configured(glibc).expect("glibc's configure");
    assert!(
        !configure
            .iter()
            .any(|word| ["--build=", "--host=", "--target="]
                .iter()
                .any(|machine| word.starts_with(machine))),
        "{configure:?}"
    );
    for wanted in [
        "--with-headers=/destination/usr/include",
        "BUILD_CC=gcc",
        "--prefix=/usr",
        "--libdir=/usr/lib",
    ] {
        assert!(configure.iter().any(|word| word == wanted), "{wanted}");
    }
    assert_eq!(variable(glibc, "CC"), Some("gcc"));
    assert_eq!(variable(glibc, "CXX"), Some("g++"));
    let compile = variable(glibc, "CFLAGS").expect("the compile line");
    assert!(compile.starts_with("-march=x86-64-v3 -O2"), "{compile}");
    assert!(
        runs(glibc).contains(&"make install DESTDIR=/destination".to_owned()),
        "{:?}",
        runs(glibc)
    );
    let headers = pass(&plans, "linux-headers: ");
    assert_eq!(
        runs(headers),
        ["make ARCH=x86_64 LLVM=1 headers_install INSTALL_HDR_PATH=/destination/usr"]
    );
    assert_eq!(toolchain::PATH, "/opt/llvm/bin:/usr/bin");
    for (title, planned) in &plans {
        assert_eq!(
            planned.environment[0],
            ("PATH".to_owned(), toolchain::PATH.to_owned()),
            "{title}"
        );
        let earlier = title.starts_with("llvm-runtimes: ")
            && !title.contains("the compiler's own headers in the root's resource directory");
        assert_eq!(
            planned.outputs.lines().is_empty(),
            *title == "probe" || earlier,
            "{title}"
        );
    }
}

/// The plans of the runtime's passes, in order.
fn runtime_passes(plans: &[(String, Plan)]) -> Vec<&Plan> {
    plans
        .iter()
        .filter(|(title, _)| title.starts_with("llvm-runtimes: "))
        .map(|(_, plan)| plan)
        .collect()
}

/// The `CMake` line of a plan, if it has one.
fn cmake_line(plan: &Plan) -> Option<&Vec<String>> {
    plan.steps.iter().find_map(|step| match step {
        Step::Run { command, .. } if command[0] == "cmake" && command[1] == "-S" => Some(command),
        _ => None,
    })
}

/// Requirement: the runtime is built by the official Clang against the
/// line's root alone, into it, with the line's profile and the root's link
/// line -- LLD, compiler-rt from the resource directory the root holds,
/// never the official archive's -- its first pass compiling before
/// anything links, and the pass that lays the resource directory laying it
/// where the link line names it (brief llvmruntimes, item 1). Technique:
/// decision table over the three passes of the runtime's libraries.
/// Oracle: Clang's driver (`-resource-dir`, `--rtlib`), `CMake`'s
/// `CMAKE_SYSROOT`, `CMAKE_<LANG>_COMPILER_TARGET`,
/// `CMAKE_TRY_COMPILE_TARGET_TYPE`, and llvm/runtimes/CMakeLists.txt:152-154
/// at llvmorg-23.1.8.
#[test]
fn the_runtime_is_built_by_the_official_clang_against_the_root_alone() {
    let plans = plans();
    let line = atomos_base_line::toolchain().expect("the line's toolchain");
    let resources = line.resources();
    assert_eq!(resources, "/usr/lib/clang/23");
    let rooted = line.link(atomos_recipe::plan::DESTINATION);
    assert_eq!(
        rooted,
        [
            "-fuse-ld=lld",
            "--rtlib=compiler-rt",
            "-resource-dir=/destination/usr/lib/clang/23"
        ]
    );
    let passes = runtime_passes(&plans);
    assert_eq!(passes.len(), 4);
    for (at, planned) in passes.iter().enumerate() {
        let cmake = cmake_line(planned).expect("a CMake line");
        for wanted in [
            "-DCMAKE_SYSROOT=/destination",
            "-DCMAKE_C_COMPILER_TARGET=x86_64-pc-linux-gnu",
            "-DCMAKE_CXX_COMPILER_TARGET=x86_64-pc-linux-gnu",
            "-DCMAKE_ASM_COMPILER_TARGET=x86_64-pc-linux-gnu",
            "-DCMAKE_C_COMPILER_WORKS=ON",
            "-DCMAKE_CXX_COMPILER_WORKS=ON",
            "-DCMAKE_ASM_COMPILER_WORKS=ON",
            "-DLLVM_INCLUDE_TESTS=OFF",
        ] {
            assert!(cmake.iter().any(|word| word == wanted), "{at}: {wanted}");
        }
        // The first and the headers' compile their checks and link nothing.
        assert_eq!(
            cmake
                .iter()
                .any(|word| word == "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY"),
            at == 0 || at == 3,
            "{at}"
        );
        assert_eq!(variable(planned, "CC"), Some("clang"), "{at}");
        assert_eq!(variable(planned, "CXX"), Some("clang++"), "{at}");
        let compile = variable(planned, "CFLAGS").expect("the compile line");
        assert!(compile.contains("-fcf-protection=full"), "{compile}");
        // The resource directory holds no headers until the last pass
        // lays them: the runtime's own compiles take Clang's.
        assert!(!compile.contains("-resource-dir"), "{compile}");
        assert_eq!(variable(planned, "ASMFLAGS"), Some(compile), "{at}");
        let linked = variable(planned, "LDFLAGS").expect("the link line");
        assert!(linked.starts_with("-Wl,-z,relro,-z,now"), "{linked}");
        assert!(linked.ends_with(&rooted.join(" ")), "{linked}");
    }
    for planned in &passes[..3] {
        let cmake = cmake_line(planned).expect("a CMake line");
        assert_eq!(cmake[2], "/source/runtimes");
        assert_eq!(
            variable(planned, "CXXFLAGS"),
            variable(planned, "CFLAGS"),
            "{cmake:?}"
        );
    }
    // The first pass lays compiler-rt where the link line looks for it.
    let first = cmake_line(passes[0]).expect("a CMake line");
    assert!(
        first
            .iter()
            .any(|word| *word == format!("-DCOMPILER_RT_INSTALL_PATH={resources}")),
        "{first:?}"
    );
}

/// The words of every step a plan runs, each as one line.
fn runs(plan: &Plan) -> Vec<String> {
    plan.steps
        .iter()
        .filter_map(|step| match step {
            Step::Run { command, .. } => Some(command.join(" ")),
            _ => None,
        })
        .collect()
}

/// Requirement: the root's resource directory holds the compiler's own
/// headers beside its runtime, from the same release, so that a compile
/// and a link against the root alone go in one command, as a configuring
/// script's checks do (the coordinator's ruling of 2026-12-28 on
/// llvmruntimes' review, finding 2, option A): the LLVM project configured
/// with clang from the release's top, its C++ checked against the root's
/// libc++, nothing built, and the target's three install components laid.
/// Technique: the last pass's plan, step by step. Oracle:
/// clang/lib/Headers/CMakeLists.txt:672-676, 798-802 and 856-860, and
/// llvm/cmake/modules/CheckCompilerVersion.cmake:73-88, at llvmorg-23.1.8.
#[test]
fn the_compiler_s_own_headers_are_laid_from_the_release() {
    let plans = plans();
    let line = atomos_base_line::toolchain().expect("the line's toolchain");
    let headers = *runtime_passes(&plans).last().expect("the headers' pass");
    let cmake = cmake_line(headers).expect("a CMake line");
    assert_eq!(cmake[2], "/source/llvm");
    for wanted in [
        "-DLLVM_ENABLE_PROJECTS=clang",
        "-DLLVM_TARGETS_TO_BUILD=X86",
    ] {
        assert!(cmake.iter().any(|word| word == wanted), "{wanted}");
    }
    let cxx = line.cxx(atomos_recipe::plan::DESTINATION);
    assert_eq!(
        cxx,
        [
            "-stdlib=libc++",
            "-stdlib++-isystem",
            "/destination/usr/include/c++/v1"
        ]
    );
    let compile = variable(headers, "CFLAGS").expect("the compile line");
    assert_eq!(
        variable(headers, "CXXFLAGS"),
        Some(format!("{compile} {}", cxx.join(" ")).as_str())
    );
    let ran = runs(headers);
    assert_eq!(
        ran[1..],
        [
            "cmake --install /build --component core-resource-headers",
            "cmake --install /build --component x86-resource-headers",
            "cmake --install /build --component utility-resource-headers",
        ]
    );
    assert!(
        !ran.iter().any(|run| run.starts_with("cmake --build")),
        "{ran:?}"
    );
}

/// Requirement: the line's root is a root a program is built against and
/// runs in: a C and a C++ program, each compiled and linked in one command
/// by the official Clang for the target with the root as its sysroot --
/// the C++ one against the root's libc++ -- with the line's compile line,
/// the profile's link line and the root's after it, with its unwinder,
/// and run under the root's own loader with the root's libraries alone,
/// not its cache; then their breakers, run as the probes are and handed
/// the root's libraries, its loader and both probes (brief gnupart, tests;
/// brief llvmruntimes, items 3 and tests; review of llvmruntimes, findings
/// 2 to 4). Technique: the plan's last steps. Oracle: Clang's `--target`,
/// `--sysroot`, `-stdlib`, `--unwindlib`, and glibc's loader's
/// `--library-path` and `--inhibit-cache`.
#[test]
fn the_line_s_root_is_proven_by_a_program_of_each_language() {
    let all = plans();
    let (title, probe) = all.last().expect("the probe");
    assert_eq!(title, "probe");
    let said: Vec<String> = probe.steps.iter().map(ToString::to_string).collect();
    let line = format!(
        "--target=x86_64-pc-linux-gnu --sysroot=/destination -march={} -O2 {} {} -fuse-ld=lld \
         --rtlib=compiler-rt -resource-dir=/destination/usr/lib/clang/23 --unwindlib=libgcc \
         -pthread",
        BASE.baseline.word(),
        BASE.profile.compile.join(" "),
        BASE.profile.link.join(" ")
    );
    let loader = "/destination/usr/lib/ld-linux-x86-64.so.2 --inhibit-cache --library-path \
                  /destination/usr/lib";
    let mut expected = Vec::new();
    for (file, compiler, headers) in [
        ("probe.c", "clang", ""),
        (
            "probe.cpp",
            "clang++",
            " -stdlib=libc++ -stdlib++-isystem /destination/usr/include/c++/v1",
        ),
        ("breaker.c", "clang", ""),
    ] {
        let program = format!("/build/{}", file.replace('.', "-"));
        assert!(
            said.iter()
                .any(|step| step.starts_with(&format!("write /build/{file}:")))
        );
        let line = line.replacen(" -Wl,", &format!("{headers} -Wl,"), 1);
        expected.push(format!("{compiler} {line} -o {program} /build/{file}"));
        expected.push(format!("{loader} {program}"));
    }
    let last = expected.last_mut().expect("the breakers' run");
    last.push_str(
        " /destination/usr/lib /destination/usr/lib/ld-linux-x86-64.so.2 /build/probe-c \
         /build/probe-cpp",
    );
    assert_eq!(runs(probe), expected);
}

/// Requirement: the line's root carries C.UTF-8, the locale every build's
/// sandbox and every image's services name, and no other: the C library's
/// pass into the destination compiles it after its install by the
/// library's own make target, held to that one locale, in its build
/// directory and into the destination, before the debug information is
/// separated; the C library's recipe ships its directory, and no other pass
/// lays a locale (brief rootutf8; roadmap M24.94; REQ-BUILD-752).
/// Technique: the plans' steps, in order. Oracle: glibc 2.44's `INSTALL`
/// ("make localedata/install-locale-files ... DESTDIR"), its
/// `localedata/SUPPORTED` (`C.UTF-8/UTF-8`) and `NEWS` of 2.35 ("The
/// locale is not built into glibc, and must be installed").
#[test]
fn the_root_carries_c_utf8_compiled_by_its_own_c_library() {
    let plans = plans();
    let glibc = pass(&plans, "glibc: ");
    let compiled = Step::Run {
        directory: "/build".to_owned(),
        command: [
            "make",
            "localedata/install-locale-files",
            "SUPPORTED-LOCALES=C.UTF-8/UTF-8",
            "DESTDIR=/destination",
        ]
        .map(str::to_owned)
        .to_vec(),
    };
    let at = |wanted: &Step| glibc.steps.iter().position(|step| step == wanted);
    let installed = Step::Run {
        directory: "/build".to_owned(),
        command: ["make", "install", "DESTDIR=/destination"]
            .map(str::to_owned)
            .to_vec(),
    };
    let order = [&installed, &compiled, &Step::SeparateDebug].map(at);
    assert!(order.iter().all(Option::is_some), "{order:?}");
    assert!(order.is_sorted(), "{order:?}");
    // In what the toolchain's key frames of the pass, its build text
    // (`Toolchain::key`): the key holds the step by it.
    assert!(glibc.build_text().contains(&format!("{compiled}\n")));
    assert!(
        glibc.outputs.runtime.iter().any(|output| {
            output.path.as_str() == "/usr/lib/locale/C.utf8"
                && matches!(output.kind, atomos_recipe::outputs::Kind::Directory)
        }),
        "C.utf8 shipped"
    );
    // That pass alone lays a locale, the one.
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let laying: Vec<(String, toolchain::LocaleName)> = toolchain
        .passes
        .iter()
        .filter_map(|each| {
            (each.locale.as_ref()).map(|locale| (each.recipe.to_string(), locale.name))
        })
        .collect();
    assert_eq!(laying, [("glibc".to_owned(), toolchain::LocaleName::CUtf8)]);
    assert_eq!(
        toolchain::LocaleName::ALL.map(|name| (name.supported(), name.laid())),
        [("C.UTF-8/UTF-8", "/usr/lib/locale/C.utf8")]
    );
    let times = |plan: &Plan| plan.steps.iter().filter(|step| **step == compiled).count();
    assert_eq!(plans.iter().map(|(_, plan)| times(plan)).sum::<usize>(), 1);
}

/// The line's toolchain's locale, as its file writes it.
const LOCALE: &str = "    locale:\n      name: C.UTF-8\n";

/// The line's toolchain's locale field whole, as its file writes it: to the
/// pass after its own.
fn written_locale() -> &'static str {
    let locale = &LINE[LINE.find(LOCALE).expect("the locale")..];
    &locale[..locale
        .find("  - recipe:")
        .expect("the pass after the locale's")]
}

/// The line's glibc recipe with `old`, which it holds, written `new`.
fn glibc_changed(old: &str, new: &str) -> Recipe {
    let text = include_str!("../data/recipes/glibc.yaml");
    assert!(text.contains(old), "{old}");
    read_recipe("glibc", &text.replacen(old, new, 1))
}

/// Requirement: a locale is laid by the C library's own pass, its
/// recipe's last, an autotools build apart from its source, of a recipe
/// that ships it; a
/// recipe that ships one is laid it by its pass; and a locale other than
/// C.UTF-8 cannot be written (brief rootutf8: "no other locale (the
/// languages are the image's matter)"). Technique: decision table, one
/// breaker per condition. Oracle: the refusal named, with the pass's place
/// in the order or the recipe.
#[test]
fn a_locale_is_laid_by_the_c_library_s_pass_that_ships_it() {
    let recipes = every_recipe();
    let refused =
        |text: String, recipes: &[Recipe]| read_toolchain(&text).passes(recipes).expect_err(&text);
    let laid = "/usr/lib/locale/C.utf8";
    let misplaced = |pass: usize| Unplanned::LocaleMisplaced { pass, laid };
    let locale = written_locale();
    // Of the kernel's headers, and of a cmake pass.
    for (first, pass) in [
        (
            "    because: \"the kernel's interface in the line's root, which the C library and \
             every later recipe are compiled against\"\n",
            1,
        ),
        (
            "    because: \"compiler-rt's builtins and start files, which every later link \
             against the root takes (--rtlib=compiler-rt): built alone, before any program can \
             be linked against the root\"\n",
            3,
        ),
    ] {
        let wrong = refused(changed(first, &format!("{first}{locale}")), &recipes);
        assert_eq!(wrong, misplaced(pass), "{first}");
        assert_eq!(
            atomos_error::said(&wrong),
            format!(
                "pass {pass} lays the locale {laid}, which only its recipe's last pass lays, an \
                 autotools build apart from its source, of a recipe that ships it"
            )
        );
    }
    // Not its recipe's last pass.
    let next = "  - recipe: llvm-runtimes\n";
    let again = "  - recipe: glibc\n    because: \"again\"\n";
    assert_eq!(
        refused(changed(next, &format!("{again}{next}")), &recipes),
        misplaced(2)
    );
    // Of a recipe built in its source, and of one that ships it not.
    for glibc in [
        glibc_changed("    apart:\n      verified_in: [INSTALL:15-16]\n", ""),
        glibc_changed("    - directory: /usr/lib/locale/C.utf8\n", ""),
    ] {
        let mut changed_recipes = recipes.clone();
        let at = (changed_recipes.iter())
            .position(|recipe| recipe.name.as_str() == "glibc")
            .expect("glibc");
        changed_recipes[at] = glibc;
        assert_eq!(refused(LINE.to_owned(), &changed_recipes), misplaced(2));
    }
    // Shipped, and laid by no pass.
    let unlaid = refused(changed(locale, ""), &recipes);
    assert_eq!(
        unlaid,
        Unplanned::LocaleUnlaid {
            recipe: "glibc".to_owned(),
            laid,
        }
    );
    assert_eq!(
        atomos_error::said(&unlaid),
        "glibc ships the locale /usr/lib/locale/C.utf8, which no pass of it lays"
    );
    // A language is no locale the root carries: it is not read.
    let other = changed(LOCALE, "    locale:\n      name: de_DE.UTF-8\n");
    let unread = toolchain::read(&other, &recipes).expect_err("de_DE.UTF-8");
    assert!(
        matches!(&unread, atomos_recipe::Refused::Read { name, .. } if name == "toolchain"),
        "{unread:?}"
    );
    // At the name, the one it takes said.
    let line = LINE[..LINE.find(LOCALE).expect("the locale")]
        .matches('\n')
        .count()
        + 2;
    assert!(
        atomos_error::said(&unread).contains(&format!(
            "line {line}, column 13: expected one of C.UTF-8 here"
        )),
        "{}",
        atomos_error::said(&unread)
    );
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

/// Requirement: a changed pass, switch, recipe source, compiler,
/// environment's description or GCC package rebuilds the whole line, and a changed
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
        with(
            "        value: /destination/usr/include\n",
            "        value: /destination/include\n"
        ),
        base
    );
    assert_ne!(
        with("    sha256: d14d3b1a", "    sha256: e14d3b1a"),
        base,
        "the compiler's pin"
    );
    assert_ne!(
        with("        value: gcc\n", "        value: cc\n"),
        base,
        "the C library's build compiler"
    );
    // Which package is the GCC makes no byte, but the leak check of what
    // is kept under the key holds files to that GCC's comment.
    assert_ne!(
        with("  gcc: gcc-14\n", "  gcc: gcc\n"),
        base,
        "the GCC the leak check allows"
    );
    // What does not: a reason or a citation.
    assert_eq!(
        with(
            "because: \"the kernel's interface in the line's root",
            "because: \"another word for it"
        ),
        base
    );
    assert_eq!(
        with(
            "        verified_in: [configure.ac:54-56]\n",
            "        verified_in: [configure.ac:54-57]\n"
        ),
        base
    );
    // The locale the root carries, and not its reason or citations. Its
    // step reaches the key through its pass's build text, which holds it
    // (`the_root_carries_c_utf8_compiled_by_its_own_c_library`) and which
    // the key frames whole, of the plan `Toolchain::plan` gives; the
    // toolchain without the locale, below, also lacks the directory its
    // recipe ships, which no pass lays then (`Unplanned::LocaleUnlaid`), so
    // that the two keys differ by both.
    let locale = written_locale();
    let mut unshipped = recipes.clone();
    let glibc = (unshipped.iter())
        .position(|recipe| recipe.name.as_str() == "glibc")
        .expect("glibc");
    unshipped[glibc] = glibc_changed("    - directory: /usr/lib/locale/C.utf8\n", "");
    let without = toolchain::read(&LINE.replacen(locale, "", 1), &unshipped).expect("a toolchain");
    assert_ne!(toolchain_key(&without, &unshipped, [0; 32], [1; 32]), base);
    assert_eq!(
        with(
            "      reason: {row: M24.94}\n",
            "      reason: {row: M24.5}\n"
        ),
        base
    );
    assert_eq!(
        with(
            "      verified_in: [NEWS:1932-1940,",
            "      verified_in: [NEWS:1932-1941,"
        ),
        base
    );
    // A recipe's source.
    let mut moved = recipes.clone();
    let at = moved
        .iter()
        .position(|recipe| recipe.name.as_str() == "linux-headers")
        .expect("linux-headers");
    moved[at] = headers_one_byte_larger();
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
    let runtime = include_str!("../data/recipes/llvm-runtimes.yaml");
    let shipped = "    - file: /usr/lib/libc++.so.1.0\n      mode: \"0644\"\n";
    assert!(runtime.contains(shipped));
    let relicensed = runtime.replacen(shipped, &format!("{shipped}      licence: MIT\n"), 1);
    let mut licensed = recipes.clone();
    let at = licensed
        .iter()
        .position(|recipe| recipe.name.as_str() == "llvm-runtimes")
        .expect("llvm-runtimes");
    licensed[at] = read_recipe("llvm-runtimes", &relicensed);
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

/// Requirement: a pass holds its record to its recipe's own switches and
/// its own after them, and to no other -- so that no switch not passed is
/// held and none passed goes unheld (the review of gnupart, finding 5).
/// Technique: breaker -- glibc planned without the pass's switches.
/// Oracle: the pass's switches, as config.log records them.
#[test]
fn a_pass_holds_its_record_to_the_switches_it_passes() {
    let held = |text: &str| -> Vec<String> {
        let toolchain = toolchain::read(text, &recipes()).expect("a toolchain");
        let plans = toolchain.plan(&recipes(), &BASE).expect("planned");
        pass(&plans, "glibc: ")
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
    assert_eq!(
        both[12..],
        [
            "output sysheaders /destination/usr/include",
            "output BUILD_CC gcc"
        ]
    );
    // Its switches alone: the locale after them stays, as its recipe
    // ships it.
    let switches = &LINE[LINE
        .find("    switches:\n      - with: headers")
        .expect("the pass's")
        ..LINE
            .find("    # C.UTF-8, which")
            .expect("the pass's locale")];
    let alone = held(&LINE.replacen(switches, "", 1));
    assert_eq!(alone, both[..12]);
}

/// The line's kernel headers with their release's pinned size one byte
/// more, whatever release the recipe takes.
fn headers_one_byte_larger() -> Recipe {
    let headers = include_str!("../data/recipes/linux-headers.yaml");
    let size = headers
        .lines()
        .find_map(|line| line.strip_prefix("  size: "))
        .expect("the release's size");
    let larger = size.parse::<u64>().expect("a size") + 1;
    let text = headers.replacen(
        &format!("  size: {size}\n"),
        &format!("  size: {larger}\n"),
        1,
    );
    assert_ne!(text, headers, "the size changed");
    read_recipe("linux-headers", &text)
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

/// Requirement: the toolchain's environment is named by its packages --
/// Debian's GCC, binutils and C library's development files among them,
/// the compiler and the linker of glibc -- and what the releases ask of
/// them, each requirement cited in its release's installation notes and
/// laid by the environment; and its GCC is one of its packages (brief
/// toolchaindebian, item 1; brief gnupart, item 4). Technique: the line's
/// own file. Oracle: glibc's `INSTALL` at the commit (INSTALL:478, GCC
/// 12.1 or newer; INSTALL:501, binutils 2.39 or later), as cited.
#[test]
fn the_environment_names_what_the_releases_ask_of_it() {
    let toolchain: Toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    let environment = &toolchain.environment;
    for package in ["gcc", "gcc-14", "binutils", "libc6-dev"] {
        assert!(
            environment
                .packages
                .iter()
                .any(|each| each.as_str() == package),
            "{package}"
        );
    }
    assert_eq!(environment.gcc.as_str(), "gcc-14");
    let asked: Vec<(String, String, String, String)> = environment
        .requires
        .iter()
        .map(|requirement| {
            (
                requirement.recipe.to_string(),
                requirement.tool.to_string(),
                requirement.package.to_string(),
                requirement.at_least.to_string(),
            )
        })
        .collect();
    for wanted in [
        ("glibc", "gcc", "gcc-14", "12.1"),
        ("glibc", "binutils", "binutils", "2.39"),
    ] {
        let wanted = (
            wanted.0.to_owned(),
            wanted.1.to_owned(),
            wanted.2.to_owned(),
            wanted.3.to_owned(),
        );
        assert!(asked.contains(&wanted), "{wanted:?}");
    }
    let asked: Vec<(String, String)> = asked
        .into_iter()
        .map(|(recipe, tool, _, _)| (recipe, tool))
        .collect();
    // Of Debian's required set too: GNU sed, which glibc's INSTALL asks
    // for (review of gnupart, finding 10). Every requirement is glibc's:
    // no other pass's release asks the environment anything.
    for wanted in [("glibc", "make"), ("glibc", "python"), ("glibc", "sed")] {
        assert!(
            asked.contains(&(wanted.0.to_owned(), wanted.1.to_owned())),
            "{wanted:?}"
        );
    }
    assert!(
        asked.iter().all(|(recipe, _)| recipe == "glibc"),
        "{asked:?}"
    );
    for requirement in &toolchain.environment.requires {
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

/// The toolchain's recipes and the image's, so that a pass can name one of
/// another kind.
fn every_recipe() -> Vec<Recipe> {
    let mut recipes = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    recipes.extend(atomos_base_line::recipes().expect("the line's recipes"));
    recipes
}

/// Requirement: only a cmake pass -- the runtime's -- says that its root
/// links nothing yet, that it is configured from a directory of its own,
/// lays install components alone or compiles C++ against the root's
/// libc++ (brief llvmruntimes, item 1; review of llvmruntimes, finding 2).
/// Technique: decision table, one breaker per refusal. Oracle: the refusal
/// named, with the pass's place in the order.
#[test]
fn only_a_cmake_pass_says_what_a_cmake_pass_takes() {
    let recipes = every_recipe();
    let refused = |text: String| read_toolchain(&text).passes(&recipes).expect_err(&text);
    let first = "  - recipe: linux-headers\n";
    for (written, what) in [
        ("    links: false\n", "a root that links nothing yet"),
        ("    directory: llvm\n", "a directory of its own"),
        (
            "    components: [core-resource-headers]\n",
            "install components",
        ),
        ("    cxx: true\n", "the root's C++ library"),
    ] {
        let named = refused(changed(first, &format!("{first}{written}")));
        assert_eq!(named, Unplanned::NotCmake { pass: 1, what }, "{written}");
        assert_eq!(
            atomos_error::said(&named),
            format!("pass 1 names {what}, which only a cmake pass takes")
        );
    }
}

/// Requirement: a pass builds into the line's root and nowhere else, with
/// its recipe's own switches and the Makefile's own targets: a place, a
/// pass that leaves its recipe's switches out or names make's targets
/// cannot be written (brief toolchaindebian, item 3: "a `tools` or
/// `sysroot` place refused by construction"). Technique: one breaker per
/// field that went. Oracle: the reader's refusal of a field the toolchain
/// has not.
#[test]
fn a_pass_names_no_place_and_no_targets() {
    let first = "  - recipe: linux-headers\n";
    for written in [
        "    place: sysroot\n",
        "    place: tools\n",
        "    place: destination\n",
        "    own: false\n",
        "    make:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
        "    install:\n      targets: [install]\n      verified_in: [Makefile:1]\n",
    ] {
        let unread = atomos_yaml::read::<Toolchain>(&changed(first, &format!("{first}{written}")))
            .expect_err(written);
        assert!(
            atomos_error::said(&unread).ends_with("found an unknown field"),
            "{}",
            atomos_error::said(&unread)
        );
    }
}

/// Requirement: a pass is a recipe of the line, of a kind the passes
/// build, with switches its build spells and a reason it is needed; the
/// environment's GCC is a package it is laid with; and some pass builds
/// what the line ships (brief gnupart, items 1 and 2; brief
/// toolchaindebian, item 1). Technique: decision table, one breaker per
/// refusal. Oracle: the refusal named, with the pass's place in the order.
#[test]
fn a_pass_is_a_recipe_of_the_line_with_its_reason() {
    let recipes = every_recipe();
    let refused = |text: String| read_toolchain(&text).passes(&recipes).expect_err(&text);
    let first = "  - recipe: linux-headers\n";
    let unknown = refused(changed(first, "  - recipe: bash\n"));
    assert_eq!(
        atomos_error::said(&unknown),
        "pass 1 builds bash, which is no recipe of the line"
    );
    let kind = refused(changed(first, "  - recipe: openssl\n"));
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
        "pass 1 builds openssl, a make build: a pass is an autotools, headers or cmake build"
    );
    let switched = refused(changed(
        first,
        &format!(
            "{first}    switches:\n      - enable: x\n        verified_in: [Makefile:1]\n        \
             reason: {{row: M24.5}}\n"
        ),
    ));
    assert_eq!(switched, Unplanned::Headers { pass: 1 });
    assert_eq!(
        atomos_error::said(&switched),
        "pass 1 installs the kernel's headers, which take no switches of a pass"
    );
    let unreasoned = refused(changed(
        "    because: \"the kernel's interface in the line's root, which the C library and every \
         later recipe are compiled against\"\n",
        "    because: \" \"\n",
    ));
    assert_eq!(unreasoned, Unplanned::Unreasoned { pass: 1 });
    // A variable its pass's build cannot take -- a `-` in a name
    // configure reads, which only CMake's names hold -- is refused
    // with its pass.
    let switched = refused(changed(
        "      - with: headers\n",
        "      - variable: with-headers\n",
    ));
    assert!(
        matches!(&switched, Unplanned::Switch { pass: 2, .. }),
        "{switched:?}"
    );
    assert!(
        atomos_error::said(&switched).contains("a configure variable's name is a letter or _"),
        "{}",
        atomos_error::said(&switched)
    );
    a_pass_with_an_input_is_refused(&recipes);
    // Nor may one be held to a Go module's entry, which a go build's
    // set alone is.
    let module = refused(changed(
        "      - with: headers\n        value: /destination/usr/include\n        output: \
         sysheaders\n",
        "      - set: headers\n        value: /destination/usr/include\n        module: {version: \
         example.org/m}\n",
    ));
    assert!(
        matches!(&module, Unplanned::Switch { pass: 2, .. }),
        "{module:?}"
    );
    assert!(
        atomos_error::said(&module).contains("headers: a module's version or replacement"),
        "{}",
        atomos_error::said(&module)
    );
    // No pass, and so no requirement of a pass's release.
    let none = &LINE[..LINE.find("passes:\n").expect("the passes")];
    let unrequired = format!(
        "{}  requires: []\n{}",
        &none[..none.find("  requires:\n").expect("the requirements")],
        &none[none.find("compiler:\n").expect("the compiler")..]
    );
    let unshipped = refused(format!("{unrequired}passes: []\n"));
    assert_eq!(unshipped, Unplanned::NothingShipped);
    assert!(atomos_error::said(&unshipped).contains("no pass builds the line's root"));
    let gcc = refused(changed("  gcc: gcc-14\n", "  gcc: gcc-13\n"));
    assert_eq!(
        gcc,
        Unplanned::UnlaidGcc {
            package: "gcc-13".to_owned()
        }
    );
    assert_eq!(
        atomos_error::said(&gcc),
        "the environment's GCC is the package gcc-13, which is not among the environment's \
         packages"
    );
}

/// A pass's recipe with an input, which the toolchain's key would not
/// hold, refused with the recipe named: glibc of `recipes` given one.
fn a_pass_with_an_input_is_refused(recipes: &[Recipe]) {
    let mut inputs = recipes.to_vec();
    let glibc = inputs
        .iter()
        .position(|recipe| recipe.name.as_str() == "glibc")
        .expect("glibc");
    let text = format!(
        "{}inputs:\n  - link: zlib-rs\n    verified_in: [configure.ac:1]\n",
        include_str!("../data/recipes/glibc.yaml")
    );
    inputs[glibc] = read("glibc", &text).expect("glibc with an input");
    let fed = read_toolchain(LINE)
        .passes(&inputs)
        .expect_err("a pass with an input");
    assert!(
        matches!(&fed, Unplanned::Inputs { recipe, .. } if recipe == "glibc"),
        "{fed:?}"
    );
    assert!(
        atomos_error::said(&fed).contains("which declares inputs"),
        "{}",
        atomos_error::said(&fed)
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
        "gcc is required by zlib-rs, which no pass builds"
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
    let unnamed = refused(changed("  required:\n    - sed\n", "  required: []\n"));
    assert_eq!(
        unnamed,
        Unplanned::Unlaid {
            tool: "sed".to_owned(),
            package: "sed".to_owned(),
        }
    );
}

/// Verifies: REQ-BUILD-771. Technique: decision-table, its row of a build
/// that is no cargo build, over every pass of the line's toolchain, each a
/// recipe's build of autotools, `CMake` or the kernel's headers: each is
/// given glibc's heap step once; the sysroot laid and the probe, which
/// build no recipe, are no row. Oracle: specification -- the GNU C Library
/// manual, "Memory Allocation Tunables": the tunable's name, and its value
/// in bytes, 64 MiB (measurement 0528).
#[test]
fn every_pass_of_the_toolchain_is_given_glibc_s_heap_step_of_64_mib() {
    let step = format!("glibc.malloc.top_pad={}", 64 * 1024 * 1024);
    let mut passes = 0;
    for (title, planned) in plans() {
        if !title.contains(", ") {
            continue;
        }
        let given: Vec<&str> = (planned.environment.iter())
            .filter(|(name, _)| name == "GLIBC_TUNABLES")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(given, [step.as_str()], "{title}");
        passes += 1;
    }
    assert_eq!(passes, 6);
}

/// Verifies: buildpath's hand-over 2 item 4 (an image's recipe is
/// compiled against the toolchain's root, its compile line the profile's
/// and the root's). Technique: the requirement's own scenario, the line
/// against its toolchain. Oracle: the root's own resource directory, as
/// the toolchain names it from its compiler's release: the one an image's
/// link line takes compiler-rt from is the one the root holds.
#[test]
fn the_line_links_against_the_resource_directory_its_toolchain_lays() {
    let toolchain = atomos_base_line::toolchain().expect("the line's toolchain");
    assert_eq!(BASE.resources, toolchain.resources());
}

/// Requirement (the interdiff review 2 of oneinputroot, finding 1): no
/// pass of the toolchain is given the line's libraries as where GNU ld
/// looks for what a linked library needs (`-rpath-link`): a pass links
/// against a root of its own -- glibc's `/sysroot`, the runtime's -- or for
/// other machines, and GNU ld does not prefix that path with a sysroot, so
/// it would name the build environment's `/usr/lib` ahead of the root's.
/// Technique: decision table, every pass that has a link line. Oracle:
/// GNU ld's manual, `-rpath-link` (the sysroot prefix only for a path
/// beginning with `=`).
#[test]
fn no_pass_of_the_toolchain_looks_in_the_line_s_libraries_first() {
    let mut linked = 0;
    for (title, planned) in plans() {
        let Some(line) = variable(&planned, "LDFLAGS") else {
            continue;
        };
        assert!(
            !line.contains(atomos_recipe::plan::RPATH_LINK),
            "{title}: {line}"
        );
        linked += 1;
    }
    assert!(linked > 0, "no pass has a link line");
}
