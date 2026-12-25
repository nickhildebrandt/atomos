// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-329. Technique: property. Oracle: invariant.
//!
//! A PAM stack as `atomos_plugin_registries::pam::read` reads it, as Linux-PAM
//! 1.7.4 and Debian's libpam read a file of `/etc/pam.d` -- the stacks the
//! build draws each module's slot from (roadmap M15.63). Whatever the bytes
//! hold -- continued lines, comments, brackets, controls PAM cannot read,
//! `@include` --, either reading ends in the rules or in a refusal at a line
//! of the text, never in a panic: every rule at a line the text has, every
//! module named, a stack Linux-PAM reads read by its lines and words alike,
//! and read alike by Debian's wherever Linux-PAM reads it.

use atomos_plugin_registries::pam;

/// One run: the input read as PAM's stack.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split_inclusive('\n').count().max(1);
    let debian = pam::read(text, pam::Libpam::Debian);
    match pam::read(text, pam::Libpam::Linux) {
        Ok(stack) => {
            assert_eq!(debian.as_ref(), Ok(&stack));
            let assembled = pam::lines(text).expect("lines of a stack read");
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
    if let Ok(stack) = debian {
        for rule in &stack.rules {
            assert!(rule.line >= 1 && rule.line <= lines);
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
