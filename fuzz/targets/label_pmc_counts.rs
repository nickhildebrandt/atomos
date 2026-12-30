// SPDX-License-Identifier: Apache-2.0

//! The PMC's labelled counts as the hardware harness's power counters
//! read them (§7: every parser boundary; decision 0263, roadmap M22.750):
//! `pmc_core`'s `package_cstate_show` and `substate_residencies`.
//!
//! Each label read is trimmed, not empty and ends in no colon, and its
//! line holds it; each label as a word of a measure's name is lower-case
//! letters and digits with single hyphens between, none at either end.
//!
//! Checksums: none.

use atomos_hardware_harness::power_counters::{labelled, word};

/// One run: read the input, and hold what reads to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for (label, _) in labelled(text) {
        assert!(!label.is_empty());
        assert_eq!(label, label.trim());
        assert!(!label.ends_with(':'));
        assert!(text.lines().any(|line| line.contains(label.as_str())));
        let said = word(&label);
        assert!(
            said.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
        assert!(!said.starts_with('-') && !said.ends_with('-') && !said.contains("--"));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
