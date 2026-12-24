// SPDX-License-Identifier: Apache-2.0

//! A process's files as the hardware harness's accounting reads them (§7:
//! every parser boundary; decision 0263, measurement 0337), the first byte
//! picking the reader: `/proc/<pid>/stat` (its flags, its times summed and
//! its start, counted from the name's last parenthesis), a keyed line of
//! `status` or `smaps_rollup`, the unified line of `cgroup`, and a status's
//! confinement.
//!
//! Each reads or refuses any bytes without a panic and the same each time;
//! a stat line read holds the parenthesis its fields are counted from, a
//! group read is part of the text it came from, and a group counted as a
//! person's is below the people's slice.
//!
//! Checksums: none.

use atomos_hardware_harness::accounting;
use atomos_hardware_harness::claims::surface;

/// One run: read the input, and hold what reads to what it says.
fn exercise(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match pick % 4 {
        0 => {
            let read = accounting::stat(text);
            assert_eq!(read, accounting::stat(text));
            if read.is_some() {
                assert!(text.contains(')'));
            }
        }
        1 => {
            for key in ["voluntary_ctxt_switches", "Pss"] {
                assert_eq!(accounting::keyed(text, key), accounting::keyed(text, key));
            }
        }
        2 => {
            if let Some(group) = accounting::group(text) {
                assert!(text.contains(group));
                if accounting::person_s(group) {
                    assert!(group.starts_with("/user.slice/user-"));
                }
            }
        }
        _ => {
            let confined = surface::confinement(text);
            assert_eq!(confined, surface::confinement(text));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
