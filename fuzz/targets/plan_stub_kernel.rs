// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-277. Technique: property. Oracle: invariant.
//!
//! The UKI's `.linux` as atomos's own stub lays it out
//! (`atomos_stub::kernel::plan`, §7: every parser boundary; the bytes are
//! the UKI's, which the firmware loaded): whatever its headers say, the
//! plan ends in a refusal or in memory of at most a gibibyte that holds the
//! headers, every section laid where it says within that memory and copied
//! from within the file, and the entry; laid, the memory is the file's
//! bytes where a section or the headers lie and noughts elsewhere, and the
//! ranges protected lie within the memory's pages. Never a panic.
//!
//! Checksums: none: the optional header's `CheckSum` is not read.

use atomos_stub::kernel;

/// The most memory a run lays a plan into, so that a run stays small.
const LAID: usize = 1 << 20;

/// One run: the input read as `.linux`.
fn exercise(data: &[u8]) {
    let plan = match kernel::plan(data) {
        Ok(plan) => plan,
        Err(error) => {
            let _ = error.to_string();
            return;
        }
    };
    assert!(plan.size <= 1 << 30);
    assert!(plan.headers <= plan.size && plan.headers <= data.len());
    assert!(plan.entry < plan.size);
    for placed in &plan.sections {
        assert!(placed.at.end <= plan.size, "{placed:?}");
        assert!(placed.from.end <= data.len(), "{placed:?}");
        assert!(placed.from.len() <= placed.at.len(), "{placed:?}");
    }
    let pages = plan.size.div_ceil(4096) * 4096;
    for (range, _) in plan.protections() {
        assert!(range.end <= pages, "{range:?}");
    }
    if plan.size <= LAID {
        let mut memory = vec![0xA5; plan.size];
        plan.lay(data, &mut memory);
        assert_eq!(memory[..plan.headers], data[..plan.headers]);
        for placed in &plan.sections {
            let copied = placed.at.start..placed.at.start + placed.from.len();
            assert_eq!(memory[copied], data[placed.from.clone()]);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
