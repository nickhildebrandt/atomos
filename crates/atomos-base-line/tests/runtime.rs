// SPDX-License-Identifier: Apache-2.0

//! The line's runtime (brief llvmruntimes; D-20261227-0946): what the
//! recipe `llvm-runtimes` ships, held to its outputs, and the files its
//! passes made, read as the loader reads them -- hardened, one unwinder,
//! and every import of it defined by it, no library of GCC's needed. The
//! files are kept as header skeletons (`tests/fixtures/runtime/README.md`
//! says how each was made); what they do when they run is the toolchain's
//! probe's and the runtime's measurement's.

use std::path::Path;

use atomos_elf::Symbols;
use atomos_recipe::Recipe;
use atomos_recipe::outputs::{Kind, Output};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::profile::PROFILE;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The runtime's recipe.
fn runtime() -> Recipe {
    atomos_base_line::toolchain_recipes()
        .expect("the toolchain's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "llvm-runtimes")
        .expect("llvm-runtimes")
}

/// A header skeleton's bytes, by its file's name.
fn skeleton(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(HERE)
            .join("tests/fixtures/runtime")
            .join(name),
    )
    .expect("the fixture")
}

/// A fixture's symbols.
fn symbols(name: &str) -> Symbols {
    atomos_elf::symbols(&skeleton(name)).expect("an ELF file's symbols")
}

/// The files the runtime ships, as the fixtures keep them: the unwinder
/// that is `libgcc_s.so.1`, and the C++ library.
const SHIPPED: [&str; 2] = ["libunwind.so.1.0", "libc++.so.1.0"];

/// Programs linked against the root by its link line: a C++ program that
/// throws, and a Rust program that panics, with the official rustc's
/// standard library as shipped.
const PROGRAMS: [&str; 2] = ["cxxthrow", "rusty"];

/// The breaker of the checks below: the C++ program that throws, built by
/// Debian's GCC against Debian's libstdc++ -- what a file of the line is
/// not.
const LIBSTDCXX: &str = "cxxthrow-libstdcxx";

/// What a fixture says made it (its `.comment`) beyond what the line's
/// compiler and linker say of themselves.
fn foreign_comments(name: &str) -> Vec<String> {
    let own = atomos_base_line::toolchain()
        .expect("the line's toolchain")
        .compiler
        .comments;
    atomos_elf::comments(&skeleton(name))
        .expect("an ELF file's comments")
        .into_iter()
        .filter(|comment| !own.contains(comment))
        .collect()
}

/// A fixture's imports at a version of libstdc++'s (`GLIBCXX_*`,
/// `CXXABI_*`), each as `name@version`.
fn libstdcxx_imports(name: &str) -> Vec<String> {
    symbols(name)
        .undefined
        .iter()
        .filter_map(|symbol| {
            let version = &symbol.version.as_ref()?.name;
            (version.starts_with("GLIBCXX_") || version.starts_with("CXXABI_"))
                .then(|| format!("{}@{version}", symbol.name))
        })
        .collect()
}

/// The file names of a part's outputs, in their order.
fn names(outputs: &[Output]) -> Vec<&str> {
    outputs
        .iter()
        .filter_map(|output| output.path.as_str().rsplit('/').next())
        .collect()
}

/// Requirement: the runtime is the release the toolchain's compiler is --
/// its source's version the official archive's, and the `.comment` its
/// Clang and its LLD write that release's -- so that a bump of the one
/// alone does not plan (D-20261227-0946: the runtime of the LLVM release
/// the line already pins). Technique: the line's two files held to each
/// other. Oracle: the version each says.
#[test]
fn the_runtime_is_the_release_the_compiler_is() {
    let compiler = atomos_base_line::toolchain()
        .expect("the line's toolchain")
        .compiler;
    let runtime = runtime();
    assert_eq!(runtime.version.as_str(), compiler.version.as_str());
    assert_eq!(
        runtime.tag.as_str(),
        format!("llvmorg-{}", compiler.version)
    );
    assert_eq!(compiler.comments.len(), 2);
    for comment in &compiler.comments {
        assert!(
            comment.contains(&format!(" {} (", compiler.version)),
            "{comment}"
        );
    }
}

/// Requirement: the runtime ships `libgcc_s.so.1` reaching
/// `libunwind.so.1`, and `libc++.so.1` -- never `libc++abi.so.1` nor any
/// static library -- and develops against `libgcc_s.so`, `libgcc.a`,
/// `libgcc_eh.a`, `libc++.so`, compiler-rt's start files and builtins, and
/// the headers (brief llvmruntimes, item 2). Technique: decision table
/// over the recipe's two parts. Oracle: the brief's list.
#[test]
fn the_runtime_ships_the_unwinder_and_the_cxx_library_alone() {
    let outputs = runtime().outputs;
    assert_eq!(
        names(&outputs.runtime),
        [
            "libunwind.so.1.0",
            "libunwind.so.1",
            "libunwind.so",
            "libgcc_s.so.1.0",
            "libgcc_s.so.1",
            "libc++.so.1.0",
            "libc++.so.1",
        ]
    );
    for name in names(&outputs.runtime) {
        let archive = Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("a"));
        assert!(!archive, "{name}");
        assert!(!name.starts_with("libc++abi"), "{name}");
    }
    let development = names(&outputs.development);
    for wanted in [
        "clang",
        "libgcc_s.so",
        "libgcc.a",
        "libgcc_eh.a",
        "libc++.so",
        "c++",
        "unwind.h",
    ] {
        assert!(development.contains(&wanted), "{wanted}");
    }
}

/// Requirement: every link the runtime ships reaches a file it ships, so
/// that an image laid with the runtime part alone loads `libgcc_s.so.1`
/// as the unwinder's one file, `libunwind.so.1.0` (brief llvmruntimes,
/// item 2: one unwinder per process). Technique: every shipped link
/// followed to its end. Oracle: a symbolic link's relative target, read
/// in its own directory.
#[test]
fn every_shipped_link_reaches_a_shipped_file() {
    let runtime = runtime().outputs.runtime;
    let reached = |start: &str| -> String {
        let mut path = start.to_owned();
        for _ in 0..runtime.len() {
            let output = runtime
                .iter()
                .find(|output| output.path.as_str() == path)
                .unwrap_or_else(|| panic!("{path} is shipped"));
            match &output.kind {
                Kind::Link { target } => {
                    let (directory, _) = path.rsplit_once('/').expect("a directory");
                    path = format!("{directory}/{target}");
                }
                Kind::File { .. } => return path,
                Kind::Directory { .. } => panic!("{path} is a directory"),
            }
        }
        panic!("{start} loops")
    };
    for output in &runtime {
        let end = reached(output.path.as_str());
        let name = output.path.as_str();
        let expected = if name.contains("libc++") {
            "/usr/lib/libc++.so.1.0"
        } else {
            "/usr/lib/libunwind.so.1.0"
        };
        assert_eq!(end, expected, "{name}");
    }
}

/// Requirement: what the runtime ships is linked hardened -- bound at
/// once, RELRO, its stack not executable -- and marked for indirect branch
/// tracking and the shadow stack, which a process takes only where every
/// file it loads has them; a program linked against the root is
/// position-independent and hardened the same, the C++ one marked too
/// (brief llvmruntimes, tests). Technique: oracle over real outputs, one
/// of each shipped file and two programs, as the passes made them.
/// Oracle: the System V gABI and the x86-64 psABI's property note, read
/// by `atomos_elf::hardening`. The Rust program carries no marks: the
/// official rustc's standard library is built without them.
#[test]
fn the_runtime_and_what_links_it_are_hardened() {
    let declared = runtime().outputs;
    for file in SHIPPED {
        assert!(
            declared
                .runtime
                .iter()
                .any(|output| output.path.as_str() == format!("/usr/lib/{file}")),
            "{file} is shipped"
        );
    }
    for file in SHIPPED.iter().chain(&PROGRAMS) {
        let hardening = atomos_elf::hardening(&skeleton(file)).expect("an ELF file");
        assert!(hardening.position_independent, "{file}: PIE");
        assert!(hardening.relro, "{file}: RELRO");
        assert!(hardening.bind_now, "{file}: BIND_NOW");
        assert!(hardening.stack_not_executable, "{file}: NX stack");
        let marked = *file != "rusty";
        assert_eq!(hardening.indirect_branch_tracking, marked, "{file}: IBT");
        assert_eq!(hardening.shadow_stack, marked, "{file}: SHSTK");
    }
}

/// Requirement: nothing the runtime ships, and no program linked against
/// it, needs a runtime library of GCC's or libc++abi's own -- the C++
/// library and every program name `libunwind.so.1`, the file
/// `libgcc_s.so.1` reaches (brief llvmruntimes, tests: no shipped file
/// names `libstdc++.so.6`, `libatomic.so.1` or `libc++abi.so.1`).
/// Technique: every file's `DT_NEEDED`. Oracle: the brief's list and the
/// recipe's outputs.
#[test]
fn nothing_needs_a_runtime_library_of_gcc() {
    for file in SHIPPED.iter().chain(&PROGRAMS) {
        let object = atomos_elf::read(&skeleton(file)).expect("an ELF file");
        for gone in ["libstdc++.so.6", "libatomic.so.1", "libc++abi.so.1"] {
            assert!(
                !object.needed.iter().any(|each| each == gone),
                "{file}: {gone}"
            );
        }
        let unwinder = object.needed.iter().any(|each| each == "libunwind.so.1");
        assert_eq!(unwinder, *file != "libunwind.so.1.0", "{file}");
    }
    let unwinder = atomos_elf::read(&skeleton("libunwind.so.1.0")).expect("an ELF file");
    assert_eq!(unwinder.soname.as_deref(), Some("libunwind.so.1"));
    assert_eq!(unwinder.needed, ["libm.so.6", "libc.so.6"]);
}

/// Requirement: one unwinder per process: of the files a C++ or Rust
/// program loads from the root, only `libunwind.so.1` defines
/// `_Unwind_RaiseException` (brief llvmruntimes, tests). Technique: every
/// fixture's definitions. Oracle: the Itanium C++ ABI's base unwinding
/// interface, which `_Unwind_RaiseException` starts.
#[test]
fn only_the_unwinder_defines_the_unwind_interface() {
    for file in SHIPPED.iter().chain(&PROGRAMS) {
        let defines = symbols(file)
            .defined
            .iter()
            .any(|symbol| symbol.name == "_Unwind_RaiseException");
        assert_eq!(defines, *file == "libunwind.so.1.0", "{file}");
    }
}

/// Requirement: every symbol a shipped file or a program linked against
/// the root takes at a version of GCC's runtime (`GCC_*`) the unwinder
/// defines at that version -- so that each binds where it loads, as the
/// import check of the brief asks (brief llvmruntimes, tests). Technique:
/// every import of every fixture.
/// Oracle: the GNU symbol versioning the loader binds by (`DT_VERSYM`,
/// `DT_VERDEF`, `DT_VERNEED`).
#[test]
fn every_import_of_the_unwinder_is_defined_by_it() {
    let unwinder = symbols("libunwind.so.1.0");
    let mut taken = 0;
    for file in SHIPPED.iter().chain(&PROGRAMS) {
        for symbol in &symbols(file).undefined {
            let Some(version) = &symbol.version else {
                continue;
            };
            if version.name.starts_with("GCC_") {
                taken += 1;
                assert!(
                    unwinder
                        .defined
                        .iter()
                        .any(|defined| defined.name == symbol.name
                            && defined.version.as_ref().map(|at| at.name.as_str())
                                == Some(version.name.as_str())),
                    "{file}: {}@{}",
                    symbol.name,
                    version.name
                );
            }
        }
    }
    // The C++ library's unwinding and the Rust program's panics.
    assert!(taken >= 10, "{taken}");
}

/// Requirement: no compile line of the line names libstdc++'s macros --
/// the profile's `-D_GLIBCXX_ASSERTIONS` is gone, the line's C++ library
/// being libc++, whose checks are its hardening mode (brief llvmruntimes,
/// item 4). Technique: every recipe's plan and every pass's, every
/// variable and every command. Oracle: libstdc++'s macros' prefix.
#[test]
fn no_compile_line_names_libstdcxx() {
    assert!(!PROFILE.compile.iter().any(|flag| flag.contains("_GLIBCXX")));
    let mut plans: Vec<_> = atomos_base_line::recipes()
        .expect("the line's recipes")
        .iter()
        .map(|recipe| plan(recipe, &atomos_base_line::BASE))
        .collect();
    plans.extend(
        atomos_base_line::toolchain()
            .expect("the line's toolchain")
            .plan(
                &atomos_base_line::toolchain_recipes().expect("its recipes"),
                &atomos_base_line::BASE,
            )
            .expect("planned")
            .into_iter()
            .map(|(_, planned)| planned),
    );
    for planned in &plans {
        for (name, value) in &planned.environment {
            assert!(!value.contains("_GLIBCXX"), "{name}={value}");
        }
        for step in &planned.steps {
            if let Step::Run { command, .. } = step {
                assert!(
                    !command.iter().any(|word| word.contains("_GLIBCXX")),
                    "{command:?}"
                );
            }
        }
    }
}

/// Requirement: no file the runtime ships and no program linked against
/// the root takes a symbol at a version of libstdc++'s (`GLIBCXX_*`,
/// `CXXABI_*`), which no file of the line defines -- and the check finds
/// the program Debian's GCC links against libstdc++ (brief llvmruntimes,
/// tests; review of llvmruntimes, finding 3). Technique: every import of
/// every fixture, and the breaker's. Oracle: the GNU symbol versioning the
/// loader binds by, and libstdc++'s version names.
#[test]
fn nothing_takes_a_symbol_of_libstdcxx() {
    for file in SHIPPED.iter().chain(&PROGRAMS) {
        assert_eq!(libstdcxx_imports(file), Vec::<String>::new(), "{file}");
    }
    let taken = libstdcxx_imports(LIBSTDCXX);
    assert!(
        taken.iter().any(|import| import.contains("@GLIBCXX_")),
        "{taken:?}"
    );
    assert!(
        taken.iter().any(|import| import.contains("@CXXABI_")),
        "{taken:?}"
    );
}

/// Requirement: what the runtime ships was made by the official Clang and
/// its LLD alone -- its `.comment` says nothing else, no GCC's and no
/// other compiler's -- and the check finds the program Debian's GCC made
/// (brief llvmruntimes: no file of any GCC compiled or linked into the
/// runtime; review of llvmruntimes, finding 3). The programs are not held
/// to it: their glibc start files are the root's, which the line's GCC
/// builds. Technique: every string of each fixture's `.comment`, which the
/// skeletons keep. Oracle: the toolchain's `compiler.comments`, the
/// strings the release's Clang and LLD write.
#[test]
fn the_runtime_is_made_by_the_official_clang_and_lld_alone() {
    let own = atomos_base_line::toolchain()
        .expect("the line's toolchain")
        .compiler
        .comments;
    for file in SHIPPED {
        let said = atomos_elf::comments(&skeleton(file)).expect("an ELF file's comments");
        for comment in &own {
            assert!(said.contains(comment), "{file}: {said:?}");
        }
        assert_eq!(foreign_comments(file), Vec::<String>::new(), "{file}");
    }
    let made = foreign_comments(LIBSTDCXX);
    assert!(
        made.iter().any(|comment| comment.starts_with("GCC: ")),
        "{made:?}"
    );
}
