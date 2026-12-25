// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-329. Technique: property. Oracle: invariant.
//!
//! A PAM stack as `atomos_plugin_registries::pam::read` reads it, as Linux-PAM
//! 1.7.4 reads a file of `/etc/pam.d` -- the stacks the build draws each
//! module's slot from (roadmap M15.63), and the audit the programs
//! `pam_exec` starts. Whatever the bytes hold -- continued lines, comments,
//! brackets, controls PAM cannot read --, the reading ends in the rules or
//! in a refusal at a line of the text, never in a panic: every rule at a
//! line the text has, every module named, and a stack read by its lines and
//! words alike.

/// One run: the input read as PAM's stack.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split_inclusive('\n').count().max(1);
    match atomos_plugin_registries::pam::read(text) {
        Ok(stack) => {
            let assembled =
                atomos_plugin_registries::pam::lines(text).expect("lines of a stack read");
            assert_eq!(assembled.len(), stack.rules.len());
            for rule in &stack.rules {
                assert!(rule.line >= 1 && rule.line <= lines);
                if let Some(module) = rule.module() {
                    assert!(!module.is_empty());
                }
                let _ = rule.absence_borne();
            }
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= lines);
            let _ = error.to_string();
        }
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
        eprintln!("read_pam_stack: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
