// SPDX-License-Identifier: Apache-2.0

//! The kernel's table of the oldest acceptable microcode
//! (`arch/x86/kernel/cpu/microcode/intel-ucode-defs.h`), as
//! `atomos-kernel-firmware` reads it (roadmap M8.45): a file of the
//! kernel's release the build fetches, which the microcode an image lays is
//! held to (CONTRIBUTING.md 7: every parser boundary). What is checked, and
//! nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a table read has an entry; and for a table of a few entries, as the
//!   kernel's are counted in hundreds: for each processor an entry names
//!   the kernel's matching finds an entry, no entry matches a stepping or
//!   platform id beyond CPUID's and the platform register's bits, and
//!   judged against no update, every processor it judges falls short,
//!   with nothing loaded.
//!
//! Its seed is the head of Linux 7.3.10's own file: its comments, its
//! first ten entries -- the first of them for every platform, its mask 0
//! -- and family 15's stepping 7 of model 0 before that of model 4.
//!
//! Checksums: none.

use atomos_kernel_firmware::microcode::{PLATFORMS, Processor};
use atomos_kernel_firmware::minimum;

/// The most entries a table is matched and judged with: the work grows
/// with the entries times the processors they name.
const JUDGED: usize = 64;

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let first = minimum::read(&text);
    assert_eq!(
        first,
        minimum::read(&text),
        "read, or refused, the same each time"
    );
    let Ok(table) = first else {
        return;
    };
    assert!(!table.entries().is_empty(), "a table read has an entry");
    if table.entries().len() > JUDGED {
        return;
    }
    for entry in table.entries() {
        let beyond = Processor {
            family: entry.family,
            model: entry.model,
            stepping: 16,
        };
        assert!(!entry.matches(beyond, 0), "no seventeenth stepping");
        for stepping in (0..16_u8).filter(|stepping| entry.steppings & (1 << stepping) != 0) {
            let processor = Processor {
                family: entry.family,
                model: entry.model,
                stepping,
            };
            for platform in (0..8_u8)
                .filter(|platform| entry.platforms == 0 || entry.platforms & (1 << platform) != 0)
            {
                assert!(
                    table.matched(processor, platform).is_some(),
                    "{processor} of {platform}"
                );
            }
            assert!(!entry.matches(processor, PLATFORMS), "no ninth platform");
        }
    }
    let judgement = minimum::judge(&table, &[], |_| true);
    assert_eq!(judgement.shortfalls.len(), judgement.judged);
    assert!(
        judgement
            .shortfalls
            .iter()
            .all(|short| short.loaded.is_none())
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
