// SPDX-License-Identifier: Apache-2.0

//! A catalogue's plural rule, the `Plural-Forms` field of a PO file's header,
//! read by `atomos-gettext` as the C library reads it (§7: every parser
//! boundary). The rule is text a translator wrote: the reading ends in a
//! rule or a refusal, never in a panic, and a rule read is evaluated for
//! any number without one either -- a division by nought gives no form.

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
        eprintln!("read_plural_rule: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
