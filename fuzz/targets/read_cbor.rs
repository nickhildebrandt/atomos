// SPDX-License-Identifier: Apache-2.0

//! CBOR as atomos-cbor reads it (§7: every parser boundary; decision 0322),
//! for every reader of the project: what an authenticator sends over CTAP2,
//! WebAuthn's attestation objects and COSE's keys. The first byte says what
//! is admitted -- bit 0 the tags of `TAGS`, bit 1 floats, bits 2 and 3 the
//! form required: none, the deterministic or CTAP2's canonical -- and the
//! rest is the input. Whatever is read, written again in either form, reads
//! as the same value in that form, and is the very input exactly when the
//! input is in that form; a value CTAP2's form cannot write holds a tag.
//! The first item of the input is the item a reading of its bytes alone
//! gives. A refusal is at a byte within the input.
//!
//! Verifies: REQ-CBOR-2, REQ-CBOR-4, REQ-CBOR-9, REQ-CBOR-10. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_cbor::{Admission, Departure, Fault, Form, read, read_first, write};

/// The tag numbers bit 0 admits: RFC 8949 section 3.4's and one of no
/// standard meaning.
const TAGS: &[u64] = &[0, 1, 2, 3, 23, 24, 32, 55799, 40_000];

/// The forms, in the order bits 2 and 3 name them.
const FORMS: [Form; 2] = [Form::Deterministic, Form::Ctap2Canonical];

/// One run.
fn exercise(data: &[u8]) {
    let [choice, input @ ..] = data else {
        return;
    };
    let admission = Admission {
        depth: 16,
        length: 1 << 16,
        tags: if choice & 1 == 0 { &[] } else { TAGS },
        floats: choice & 2 != 0,
        form: FORMS
            .get(usize::from(choice >> 2 & 3).wrapping_sub(1))
            .copied(),
    };
    let decoded = match read(input, &admission) {
        Ok(decoded) => decoded,
        Err(error) => {
            assert!(error.at <= input.len(), "{error}");
            if let Ok((first, end)) = read_first(input, &admission) {
                assert_eq!(read(&input[..end], &admission), Ok(first));
            }
            return;
        }
    };
    for form in FORMS {
        match write(&decoded.value, form) {
            Ok(written) => {
                let again = read(
                    &written,
                    &Admission {
                        form: Some(form),
                        ..admission
                    },
                )
                .expect("what is written reads in its form");
                assert_eq!(again.value, decoded.value);
                assert_eq!(decoded.forms.departure(form).is_none(), written == input);
            }
            Err(error) => {
                assert_eq!(form, Form::Ctap2Canonical);
                assert_eq!(
                    error.fault,
                    Fault::NotInForm {
                        form,
                        departure: Departure::Tag
                    }
                );
                assert!(decoded.forms.departure(form).is_some());
            }
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_cbor: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
