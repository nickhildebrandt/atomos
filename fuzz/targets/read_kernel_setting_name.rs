// SPDX-License-Identifier: Apache-2.0

//! What a kernel setting's name is read with (§7: every parser boundary):
//! a name as the build writes it into a claim and a breaker or the prober's
//! `set-kernel-setting` hands it to the test daemon, in either of
//! `sysctl.d(5)`'s spellings with a `*` within a component -- read by the one
//! reading both sides link, `atomos_objects::SysctlKey`, into the components
//! of its path under `/proc/sys`, or refused -- and each component matched
//! against the names of a directory's entries, as the daemon walks
//! `/proc/sys`; and a value as the kernel prints one, and another value for
//! it.
//!
//! Checksums: none.

use atomos_objects::SysctlKey;
use atomos_testd::setting;

/// One run: the first line a name, each line after it an entry's name and a
/// value at once.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let name = lines.next().unwrap_or_default();
    let components = SysctlKey::read(name).map(|key| key.components());
    for line in lines {
        if let Ok(components) = &components {
            for component in components {
                let _ = SysctlKey::matches(component, line);
            }
        }
        let _ = setting::another(&setting::words(line));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
