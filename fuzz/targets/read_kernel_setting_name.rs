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
        eprintln!("read_kernel_setting_name: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
