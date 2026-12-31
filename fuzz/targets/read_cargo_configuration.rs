// SPDX-License-Identifier: Apache-2.0

//! The workspace's `.cargo/config.toml`, as the one reader of Cargo's
//! configuration, `atomos-cargo`'s `configuration`, reads it -- for the
//! CI's deps stage, which holds every such file of the tree to it, and for
//! the repository's processor rule (`atomos-conformance`), which holds the
//! workspace's to the baseline (§7: every parser boundary): the target's
//! rustflags and rustdocflags and the C compiler's flags for it, the
//! repository's `[alias] xtask`, as it is written, and nothing else.
//!
//! The reader answers or refuses, never panics, and stops. Held to the
//! baseline, as the processor rule reads, what it answers chooses the
//! processor and nothing more, but for the linker's compression of the
//! debug sections and its hash table's form, and the build profile's C
//! flags -- rustc's and rustdoc's flags in pairs of `-C` and `target-cpu=`
//! or one of those two, C's each `-march=`, `-mtune=` or one of the
//! profile's, as written -- the processor named, for both compilers, and
//! named the baseline, no target feature beside it (decision 0301), and
//! what it writes for cargo's home reads back as the same. Held to the keys
//! alone, as the deps stage reads, it reads all the processor rule reads,
//! alike, and refuses nothing the processor rule takes. A seed is the
//! workspace's own file.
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
    for pair in settings
        .rustflags
        .chunks(2)
        .chain(settings.rustdocflags.chunks(2))
    {
        assert!(
            pair.len() == 2 && pair[0] == "-C",
            "a rustc or rustdoc flag that chooses more than the processor"
        );
        if [
            configuration::COMPRESSED_DEBUG_SECTIONS,
            configuration::HASH_STYLE,
        ]
        .contains(&pair[1].as_str())
        {
            continue;
        }
        assert_eq!(
            pair[1].strip_prefix("target-cpu="),
            Some(baseline),
            "a rustc or rustdoc setting other than the baseline's processor or the linker's two"
        );
    }
    assert!(
        settings
            .rustflags
            .chunks(2)
            .any(|pair| pair[1].starts_with("target-cpu=")),
        "no processor for rustc"
    );
    let mut marches = 0;
    for flag in settings.cflags.iter().flat_map(|flags| flags.split(' ')) {
        assert!(
            flag.starts_with("-march=")
                || flag.starts_with("-mtune=")
                || configuration::PROFILE_C_FLAGS.contains(&flag),
            "a C flag that chooses more than the processor, and no flag of the build profile's"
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
