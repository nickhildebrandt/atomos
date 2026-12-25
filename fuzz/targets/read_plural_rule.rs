// SPDX-License-Identifier: Apache-2.0

//! A catalogue's plural rule, the `Plural-Forms` field of a PO file's header,
//! read by `atomos-gettext` as the C library reads it (§7: every parser
//! boundary). The rule is text a translator wrote: the reading ends in a
//! rule or a refusal, never in a panic, and a rule read is evaluated for
//! any number without one either -- a division by nought gives no form.
//!
//! Checksums: none.

/// One run: the field read and, where it reads, evaluated for the numbers
/// the input's first bytes make and for the edges of the type.
fn exercise(data: &[u8]) {
    let Ok(field) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(rule) = atomos_gettext::plural::Rule::read(field) {
        assert!(rule.forms() > 0, "a rule read has a form");
        let mut word = [0_u8; 8];
        for (to, from) in word.iter_mut().zip(data) {
            *to = *from;
        }
        for count in [0, 1, 2, u64::MAX, u64::from_le_bytes(word)] {
            let _ = rule.form(count);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
