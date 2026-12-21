// SPDX-License-Identifier: Apache-2.0

//! The ELF reader, held to what `readelf` says of real programs and
//! libraries: Debian's own, as an image holds them.

use std::process::Command;

/// The interpreter and the needed libraries, as `readelf` prints them.
fn readelf(path: &str) -> (Option<String>, Vec<String>) {
    let out = Command::new("readelf")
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
    (interpreter, needed)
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
        let (interpreter, needed) = readelf(path);
        assert_eq!(read.interpreter, interpreter, "{path}");
        assert_eq!(read.needed, needed, "{path}");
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
