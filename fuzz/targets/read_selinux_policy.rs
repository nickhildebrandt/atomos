// SPDX-License-Identifier: Apache-2.0

//! A program's part of the SELinux policy as the policy's build step is to
//! read it back from its input (roadmap M4.311, D-20261229-2247): any bytes are
//! read to a policy or refused at a place inside them, never a panic; a
//! text read is exactly the text the policy it holds prints, so no two
//! texts are one policy. The seeds are policies as atomos prints them, one
//! at the depth bound, and texts written otherwise.
//!
//! Its input is a program's CIL as the program manifest prints it.
//!
//! Verifies: M4.311. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_selinux_policy::Policy;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Policy::read(text) {
        Ok(policy) => assert_eq!(policy.text(), text, "a text read prints otherwise"),
        Err(error) => {
            let ends = text.matches(['\n', '\r']).count();
            let line = usize::try_from(error.at.line()).expect("a line");
            assert!(
                (1..=ends + 1).contains(&line),
                "a refusal outside the text: {error}"
            );
            assert!(
                text.is_char_boundary(error.at.offset()) && error.at.column() >= 1,
                "a refusal inside a character: {error}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
