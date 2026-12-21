// SPDX-License-Identifier: Apache-2.0

//! The workspace's `.cargo/config.toml`, as the build of the image programs
//! reads what of it reaches the compile (§7: every parser boundary): the
//! target's rustflags and the C compiler's flags for it, and nothing else.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! chooses the processor and nothing more -- rustc's flags in pairs of `-C`
//! and `target-cpu=` or `target-feature=`, C's each `-march=` or `-mtune=`
//! -- and what it writes for cargo's home reads back as the same. A seed is
//! the workspace's own file.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(settings) = atomos_engine::programs::cargo_config::read(text) else {
        return;
    };
    for pair in settings.rustflags.chunks(2) {
        assert!(
            pair.len() == 2
                && pair[0] == "-C"
                && (pair[1].starts_with("target-cpu=") || pair[1].starts_with("target-feature=")),
            "a rustc flag that chooses more than the processor"
        );
    }
    for flag in settings.cflags.iter().flat_map(|flags| flags.split(' ')) {
        assert!(
            flag.starts_with("-march=") || flag.starts_with("-mtune="),
            "a C flag that chooses more than the processor"
        );
    }
    let written = settings.written("/cargo/registry/src/index");
    let tables: String = written
        .split("\n\n")
        .filter(|table| table.starts_with("[target.") || table.starts_with("[env]"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        atomos_engine::programs::cargo_config::read(&tables).ok(),
        Some(settings),
        "what is written for cargo reads back as another setting"
    );
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_cargo_config: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
