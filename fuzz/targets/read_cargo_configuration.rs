// SPDX-License-Identifier: Apache-2.0

//! The workspace's `.cargo/config.toml`, as the one reader of Cargo's
//! configuration, `atomos-cargo`'s `configuration`, reads it -- for the
//! CI's deps stage, which holds every such file of the tree to it, and for
//! the build of the image programs, which passes what of it reaches the
//! compile (§7: every parser boundary): the target's rustflags and the C
//! compiler's flags for it, the repository's `[alias] xtask`, as it is
//! written, and nothing else.
//!
//! The reader answers or refuses, never panics, and stops. Held to the
//! baseline, as the build reads, what it answers chooses the processor and
//! nothing more -- rustc's flags in pairs of `-C` and `target-cpu=`, C's
//! each `-march=` or `-mtune=` -- the processor named, for both compilers,
//! and named the baseline, no target feature beside it (decision 0301), and
//! what it writes for cargo's home reads back as the same. Held to the keys
//! alone, as the deps stage reads, it reads all the build reads, alike, and
//! refuses nothing the build reads. A seed is the workspace's own file.
//!
//! Checksums: none.

use atomos_cargo::configuration::{self, Processor};

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let baseline = atomos_hardware::level::BASELINE.word();
    let held = Processor::Baseline(baseline);
    let keys = configuration::read(text, Processor::Any);
    let Ok(settings) = configuration::read(text, held) else {
        return;
    };
    assert_eq!(
        keys.as_ref(),
        Ok(&settings),
        "the deps stage reads otherwise what the build reads"
    );
    for pair in settings.rustflags.chunks(2) {
        assert!(
            pair.len() == 2 && pair[0] == "-C",
            "a rustc flag that chooses more than the processor"
        );
        assert_eq!(
            pair[1].strip_prefix("target-cpu="),
            Some(baseline),
            "a rustc setting other than the baseline's processor"
        );
    }
    assert!(!settings.rustflags.is_empty(), "no processor for rustc");
    let mut marches = 0;
    for flag in settings.cflags.iter().flat_map(|flags| flags.split(' ')) {
        assert!(
            flag.starts_with("-march=") || flag.starts_with("-mtune="),
            "a C flag that chooses more than the processor"
        );
        if let Some(processor) = flag.strip_prefix("-march=") {
            assert_eq!(processor, baseline, "a processor other than the baseline");
            marches += 1;
        }
    }
    assert!(marches > 0, "no processor for C");
    let written = settings.written("/cargo/registry/src/index");
    let tables: String = written
        .split("\n\n")
        .filter(|table| table.starts_with("[target.") || table.starts_with("[env]"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        configuration::read(&tables, held).ok(),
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
        eprintln!("read_cargo_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
