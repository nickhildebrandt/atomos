// SPDX-License-Identifier: Apache-2.0

//! A catalogue's plural rule, the `Plural-Forms` field of a PO file's header,
//! read by `atomos-gettext` as the C library reads it (§7: every parser
//! boundary). The rule is text a translator wrote: the reading ends in a
//! rule or a refusal, never in a panic, and a rule read is evaluated for
//! any number without one either -- a division by nought gives no form. The
//! same text is read as a whole header, as the C library reads one at run
//! time (`Rule::of_header`), which always gives a rule, and as the build
//! takes one (`Rule::compiled`): where the build takes a rule, the run time
//! reads the very same, and gives every count it checked a form in range.
//!
//! Checksums: none.

use atomos_gettext::plural::Rule;

/// One run: the field read and, where it reads, evaluated for the numbers
/// the input's first bytes make and for the edges of the type.
fn exercise(data: &[u8]) {
    let Ok(field) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(rule) = Rule::read(field) {
        assert!(rule.forms() > 0, "a rule read has a form");
        let mut word = [0_u8; 8];
        for (to, from) in word.iter_mut().zip(data) {
            *to = *from;
        }
        for count in [0, 1, 2, u64::MAX, u64::from_le_bytes(word)] {
            let _ = rule.form(count);
        }
    }
    let read = Rule::of_header(field);
    let _ = read.chosen(u64::MAX);
    // The whole check counts a million: it is run only where the field is
    // short, as every language's rule is.
    if field.len() <= 160
        && let Ok(compiled) = Rule::compiled(field)
    {
        assert_eq!(
            compiled, read,
            "the build takes the rule the run time reads"
        );
        for count in [0, 1, 2, 11, 100, 1_000_000] {
            assert!(
                compiled
                    .form(count)
                    .is_some_and(|form| form < compiled.forms()),
                "a compiled rule gives every count it checked a form in range"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
