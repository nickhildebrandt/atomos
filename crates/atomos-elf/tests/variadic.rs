// SPDX-License-Identifier: Apache-2.0

//! The variadic functions the reader says LLVM's code loses the
//! floating-point arguments of, held to what the functions do: a program of
//! the test's own, compiled by Debian's Clang 19 -- whose x86-64 backend
//! has the fault the line's Clang 23.1.8 has (measurement 0584) -- and by
//! GCC, each with the line's build profile at two levels of optimisation,
//! with and without a frame pointer, run, and each of its functions saying
//! whether the `-1.25` it was handed came through. The functions the
//! reader names exposed are exactly those that said it did not, read from
//! the program and alike from its object file, as a static library holds
//! one; and a function of a large frame defined without a prototype
//! (`int f()`) is named no variadic one.

use std::collections::BTreeMap;

/// The program: seven variadic functions, each handing the first double
/// it is given back, from frames of a page, of the most Clang probes one by
/// one (8 probes of 4 KiB, less what the function keeps beside its
/// buffer), past it, of 64 KiB and of 1 MiB, of a buffer aligned to a page,
/// and of a buffer of a size known only when it runs; a function of a
/// large frame declared without a prototype; and `main`, which says of
/// each variadic one whether the double came back.
const PROGRAM: &str = r#"
#include <stdarg.h>
#include <stdio.h>

#define HANDING(name, declaration)                            \
    __attribute__((noinline)) double name(int n, ...)         \
    {                                                         \
        declaration;                                          \
        snprintf(frame, sizeof frame, "%d", n);               \
        va_list arguments;                                    \
        va_start(arguments, n);                               \
        double handed = va_arg(arguments, double);            \
        va_end(arguments);                                    \
        return handed + (frame[0] - '1');                     \
    }

HANDING(from_a_page, char frame[4096])
HANDING(from_eight_probes, char frame[32000])
HANDING(from_past_eight_probes, char frame[40960])
HANDING(from_64_kib, char frame[65536])
HANDING(from_1_mib, char frame[1048576])
HANDING(from_an_aligned_page, _Alignas(4096) char frame[64])

__attribute__((noinline)) double from_a_size_it_is_given(int n, ...)
{
    char frame[n];
    snprintf(frame, (size_t)n, "%d", 1);
    va_list arguments;
    va_start(arguments, n);
    double handed = va_arg(arguments, double);
    va_end(arguments);
    return handed + (frame[0] - '1');
}

__attribute__((noinline)) int without_a_prototype()
{
    char frame[40960];
    snprintf(frame, sizeof frame, "%d", 1);
    return frame[0] - '1';
}

int main(void)
{
    struct { const char *name; double (*handing)(int, ...); int n; } each[] = {
        {"from_a_page", from_a_page, 1},
        {"from_eight_probes", from_eight_probes, 1},
        {"from_past_eight_probes", from_past_eight_probes, 1},
        {"from_64_kib", from_64_kib, 1},
        {"from_1_mib", from_1_mib, 1},
        {"from_an_aligned_page", from_an_aligned_page, 1},
        {"from_a_size_it_is_given", from_a_size_it_is_given, 65536},
    };
    for (unsigned at = 0; at < sizeof each / sizeof each[0]; ++at) {
        double handed = each[at].handing(each[at].n, -1.25);
        printf("%s %s\n", each[at].name, handed == -1.25 ? "right" : "wrong");
    }
    return without_a_prototype();
}
"#;

/// The line's build profile for C, as `atomos_recipe::profile::PROFILE`
/// and the line's processor level give it, less the level of optimisation,
/// which each compile names.
const PROFILE: [&str; 11] = [
    "-march=x86-64-v3",
    "-g",
    "-D_FORTIFY_SOURCE=3",
    "-fstack-protector-strong",
    "-fstack-clash-protection",
    "-fcf-protection=full",
    "-ftrivial-auto-var-init=zero",
    "-fstrict-flex-arrays=3",
    "-ffunction-sections",
    "-fdata-sections",
    "-Wl,-z,relro,-z,now,-z,noexecstack",
];

/// Each function of the program the run said, and whether the double came
/// through.
fn said(program: &std::path::Path) -> BTreeMap<String, bool> {
    let out = atomos_testkit::run::cleared(program)
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "the program ended {}", out.status);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(name, outcome)| (name.to_owned(), outcome == "right"))
        .collect()
}

/// What the reader says of the functions `named` in `binary`: of each,
/// whether it is not exposed -- whether its double comes through.
fn come_through(
    binary: &std::path::Path,
    named: &BTreeMap<String, bool>,
) -> BTreeMap<String, bool> {
    let read = atomos_elf::variadic(&std::fs::read(binary).expect("the file"))
        .expect("the reader reads it");
    assert!(
        read.iter()
            .all(|function| function.name != "without_a_prototype"),
        "{}: {read:?}",
        binary.display()
    );
    read.iter()
        .filter(|function| named.contains_key(&function.name))
        .map(|function| (function.name.clone(), !function.exposed()))
        .collect()
}

/// Verifies: REQ-BUILD-795. Technique: metamorphic -- the reader's
/// reading of a program's code, and of its object's, against what the
/// same program does when it runs. Oracle: the program's own behaviour,
/// compiled by Debian's Clang 19 and GCC 14 (`ci/oracles.tsv`).
#[test]
#[ignore = "an oracle: needs clang-19 and gcc, and the mechanism stage runs it"]
fn the_variadic_functions_llvm_loses_the_arguments_of_are_those_the_reader_names() {
    // The test build's own scratch directory, as cargo gives an
    // integration test one, a directory of this test's below it.
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("variadic");
    std::fs::create_dir_all(&directory).expect("a directory");
    let source = directory.join("handing.c");
    std::fs::write(&source, PROGRAM).expect("the source");
    let mut lost_by_clang = 0;
    for compiler in ["/usr/bin/clang-19", "/usr/bin/gcc"] {
        for level in ["-O0", "-O2"] {
            for frame_pointer in [None, Some("-fno-omit-frame-pointer")] {
                let case = format!("{compiler} {level} {frame_pointer:?}");
                let (program, object) = (directory.join("handing"), directory.join("handing.o"));
                for (output, only_compiled) in [(&program, None), (&object, Some("-c"))] {
                    let out = atomos_testkit::run::cleared(compiler)
                        // Where the compiler finds the linker it runs.
                        .env("PATH", "/usr/bin")
                        .args(PROFILE)
                        .arg(level)
                        .args(frame_pointer)
                        .args(only_compiled)
                        .arg("-o")
                        .arg(output)
                        .arg(&source)
                        .output()
                        .expect("the compiler runs");
                    assert!(
                        out.status.success(),
                        "{case}: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
                let came_through = said(&program);
                assert_eq!(came_through.len(), 7, "{case}: {came_through:?}");
                assert_eq!(
                    come_through(&program, &came_through),
                    came_through,
                    "{case}"
                );
                assert_eq!(
                    come_through(&object, &came_through),
                    came_through,
                    "{case}, its object"
                );
                if compiler.contains("clang") {
                    lost_by_clang += came_through.values().filter(|right| !**right).count();
                }
            }
        }
    }
    // The oracle holds both outcomes: Clang 19 loses the arguments of the
    // frames it probes in a loop, at every level.
    assert!(lost_by_clang >= 4 * 4, "{lost_by_clang}");
}

/// Compiles the program by `compiler` with the profile and `more`, into a
/// program and into an object file, and says what the reader says of each.
fn read_as_compiled(
    compiler: &str,
    more: &[&str],
) -> [Result<Vec<atomos_elf::Variadic>, atomos_elf::Error>; 2] {
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("variadic-unread");
    std::fs::create_dir_all(&directory).expect("a directory");
    let source = directory.join("handing.c");
    std::fs::write(&source, PROGRAM).expect("the source");
    let (program, object) = (directory.join("handing"), directory.join("handing.o"));
    for (output, only_compiled) in [(&program, None), (&object, Some("-c"))] {
        let out = atomos_testkit::run::cleared(compiler)
            .env("PATH", "/usr/bin")
            .args(PROFILE)
            .arg("-O2")
            .args(more)
            .args(only_compiled)
            .arg("-o")
            .arg(output)
            .arg(&source)
            .output()
            .expect("the compiler runs");
        assert!(
            out.status.success(),
            "{compiler} {more:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    [&program, &object].map(|file| atomos_elf::variadic(&std::fs::read(file).expect("the file")))
}

/// Verifies: REQ-BUILD-795. Technique: partition -- what a compiler writes
/// that the reader cannot tell the variadic functions of. Oracle: the
/// compilers' own output (`ci/oracles.tsv`): the program compiled without
/// debugging information (`-g0`) by Clang 19 and GCC 14 has code none
/// describes, and Clang 19's with every block in a section of its own
/// (`-fbasic-block-sections=all`) describes its variadic functions by
/// ranges of code alone; each refused, from the program and its object
/// alike (the review of clangvariadic, decision 2 and finding 4).
#[test]
#[ignore = "an oracle: needs clang-19 and gcc, and the mechanism stage runs it"]
fn the_variadic_functions_llvm_loses_are_refused_where_the_reader_cannot_tell_them() {
    for compiler in ["/usr/bin/clang-19", "/usr/bin/gcc"] {
        assert_eq!(
            read_as_compiled(compiler, &["-g0"]),
            [
                Err(atomos_elf::Error::Undescribed),
                Err(atomos_elf::Error::Undescribed)
            ],
            "{compiler}"
        );
    }
    assert_eq!(
        read_as_compiled("/usr/bin/clang-19", &["-fbasic-block-sections=all"]),
        [
            Err(atomos_elf::Error::Debug(atomos_elf::Unread::Ranged)),
            Err(atomos_elf::Error::Debug(atomos_elf::Unread::Ranged))
        ]
    );
}
