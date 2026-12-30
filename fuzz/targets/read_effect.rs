// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-RESOURCE-17. Technique: fuzz. Oracle: invariant.
//!
//! Any text, as `atomos-composition` reads an effect outside the build
//! (decision 0275 point 10): a publication or a request with its method,
//! URL, body, expected status, idempotency key and authentication. Never a
//! panic, and whatever is read is written back as exactly the bytes it was
//! read from. A refusal says no run of the text's letters and digits
//! longer than any word of the reader's own that mixes both
//! (`LONGEST_OWN_WORD`) -- in its message, said whole or by `Debug`
//! (C-SECRET-1, REQ-RESOURCE-85). A seed is a request with a structured
//! body and a publication.
//!
//! Checksums: none.

use atomos_composition::Effect;
use atomos_testkit::withheld::run_said;

/// The longest run of letters and digits both that a refusal of an effect
/// says of its own -- a field's, a variant's or a type's name in its path
/// or its words (`u16`) --, past which a run it says is the text's.
const LONGEST_OWN_WORD: usize = 8;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = Effect::read(text);
    if let Err(refusal) = &read {
        for said in [atomos_error::said(refusal), format!("{refusal:?}")] {
            assert_eq!(
                run_said(text, &said, LONGEST_OWN_WORD),
                None,
                "a refusal says what the effect holds"
            );
        }
    }
    if let Ok(effect) = read {
        assert_eq!(
            effect.canonical(),
            text,
            "an effect read that is not its own canonical form"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
