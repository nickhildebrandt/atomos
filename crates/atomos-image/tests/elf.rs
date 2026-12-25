// SPDX-License-Identifier: Apache-2.0

//! The ELF reader, held to what `readelf` says of real programs and
//! libraries: Debian's own, as an image holds them.

/// The interpreter, the needed libraries and the library's own name, as
/// `readelf` prints them.
fn readelf(path: &str) -> (Option<String>, Vec<String>, Option<String>) {
    let out = atomos_testkit::run::command("readelf")
        .args(["--program-headers", "--dynamic", "--wide", path])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    let said = String::from_utf8_lossy(&out.stdout);
    let interpreter = said.lines().find_map(|line| {
        line.trim()
            .strip_prefix("[Requesting program interpreter: ")
            .and_then(|rest| rest.strip_suffix(']'))
            .map(str::to_owned)
    });
    let needed = said
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| {
            line.split_once("Shared library: [")
                .and_then(|(_, rest)| rest.strip_suffix(']'))
                .map(str::to_owned)
        })
        .collect();
    let soname = said
        .lines()
        .filter(|line| line.contains("(SONAME)"))
        .find_map(|line| {
            line.split_once("Library soname: [")
                .and_then(|(_, rest)| rest.strip_suffix(']'))
                .map(str::to_owned)
        });
    (interpreter, needed, soname)
}

#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_debian_s_programs_and_libraries() {
    for path in [
        "/usr/bin/ls",
        "/usr/bin/ssh",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        // And a program Rust built, this test itself.
        &std::env::current_exe()
            .expect("the test knows where it is")
            .to_string_lossy(),
    ] {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let read = atomos_image::elf::read(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        let (interpreter, needed, soname) = readelf(path);
        assert_eq!(read.interpreter, interpreter, "{path}");
        assert_eq!(read.needed, needed, "{path}");
        assert_eq!(atomos_image::elf::soname(&bytes), Ok(soname), "{path}");
    }
}

#[test]
fn this_test_s_own_program_is_measured_exactly_where_it_was_built_for_measuring() {
    // A real program Rust linked, its section headers whole: the coverage
    // stage builds it with `-C instrument-coverage` and `--cfg coverage`,
    // every other stage with neither.
    let path = std::env::current_exe().expect("the test knows where it is");
    let bytes = std::fs::read(&path).expect("the test's program is readable");
    assert_eq!(
        atomos_image::elf::measured(&bytes),
        Ok(cfg!(coverage)),
        "{}",
        path.display()
    );
}

/// How a binary was linked to be hard to exploit, as `readelf` prints it:
/// its file type, program headers, dynamic section and notes.
fn readelf_hardening(path: &str) -> atomos_image::elf::Hardening {
    let out = atomos_testkit::run::command("readelf")
        .args([
            "--file-header",
            "--program-headers",
            "--dynamic",
            "--notes",
            "--wide",
            path,
        ])
        .output()
        .expect("readelf is installed; the mechanism stage checks for it");
    let said = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = said.lines().map(str::trim).collect();
    let segment = |kind: &str| lines.iter().find(|line| line.starts_with(kind));
    let flags = |tag: &str| {
        lines.iter().filter(|line| line.contains(tag)).any(|line| {
            line.split_whitespace()
                .any(|word| word == "NOW" || word == "BIND_NOW")
        })
    };
    let features = lines
        .iter()
        .find_map(|line| line.split_once("x86 feature: ").map(|(_, rest)| rest))
        .unwrap_or_default();
    let feature = |name: &str| features.split(", ").any(|word| word == name);
    atomos_image::elf::Hardening {
        position_independent: lines
            .iter()
            .any(|line| line.starts_with("Type:") && line.contains("DYN")),
        relro: segment("GNU_RELRO").is_some(),
        bind_now: flags("(FLAGS)") || flags("(FLAGS_1)"),
        stack_not_executable: segment("GNU_STACK").is_some_and(|line| {
            // Its flags are the column before the alignment: RW, or RWE.
            line.split_whitespace().rev().nth(1) == Some("RW")
        }),
        indirect_branch_tracking: feature("IBT"),
        shadow_stack: feature("SHSTK"),
    }
}

/// Requirement: the reader says of a real program or library what the
/// loader reads -- what `readelf` says -- for every protection the base
/// line's build profile asks for (decision 0300, M24.2). Technique: oracle
/// comparison over Debian's programs, its libraries and a program Rust
/// built. Oracle: binutils' readelf.
#[test]
#[ignore = "an oracle: needs readelf, and the mechanism stage runs it"]
fn readelf_and_the_reader_agree_on_how_programs_and_libraries_are_hardened() {
    for path in [
        "/usr/bin/ls",
        "/usr/bin/ssh",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libdbus-1.so.3",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        &std::env::current_exe()
            .expect("the test knows where it is")
            .to_string_lossy(),
    ] {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let read =
            atomos_image::elf::hardening(&bytes).unwrap_or_else(|why| panic!("{path}: {why}"));
        assert_eq!(read, readelf_hardening(path), "{path}");
    }
}
