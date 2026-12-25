// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-4. Technique: syntax, property. Oracle: invariant.
//! What the health watch reads of a hardware monitor (roadmap M7.16, §7:
//! every parser boundary): a temperature in millidegrees, an alarm, a
//! chip's name -- each as the kernel writes it in sysfs -- and the name of
//! an alarm's attribute. Whatever the text is, each reader refuses it or
//! reads what it says, the same each time, never a crash: a value read is
//! written again as the very text it was read from, a name read is the
//! text it came from.

use atomos_hardware::hwmon;

/// One run: read the text with every reader of a monitor's, and hold what
/// is read to what it says.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(millidegrees) = hwmon::millidegrees(&text) {
        assert_eq!(format!("{millidegrees}\n"), text);
    }
    if let Some(raised) = hwmon::raised(&text) {
        assert_eq!(format!("{}\n", u8::from(raised)), text);
    }
    if let Some(chip) = hwmon::chip(&text) {
        assert_eq!(format!("{chip}\n"), text);
        assert!(!chip.is_empty() && chip.bytes().all(|byte| byte.is_ascii_graphic()));
    }
    if let Some(severity) = hwmon::severity(&text) {
        assert!(text.ends_with("_alarm"));
        assert_eq!(hwmon::severity(&text), Some(severity));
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
        eprintln!("read_hwmon_attributes: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
