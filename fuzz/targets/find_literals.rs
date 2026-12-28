// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PATTERN-1, REQ-PATTERN-2. Technique: property. Oracle: reference.
//! A literal set (`atomos_patterns::Literals`, roadmap M5.254) built from
//! the input's literals and run over its text: every occurrence it
//! reports is the one a comparison at every offset finds -- a literal of
//! its own case byte for byte, one insensitive to case in either ASCII
//! case -- and a scan of the text in two segments, cut where the input
//! says, reports the same.
//!
//! Checksums: none.

use std::ops::ControlFlow;

use atomos_patterns::{Case, Literal, Literals, Occurrence};

/// One run: the first byte where the text is cut, then literals each ended
/// by a zero byte, the first byte of each its case, up to one of no bytes;
/// the rest the text.
fn exercise(data: &[u8]) {
    let Some((&cut, rest)) = data.split_first() else {
        return;
    };
    let mut rest = rest;
    let mut literals: Vec<(Vec<u8>, Case)> = Vec::new();
    while literals.len() < 64 {
        let Some(zero) = rest.iter().position(|&byte| byte == 0) else {
            break;
        };
        let part = &rest[..zero];
        rest = &rest[zero + 1..];
        let Some((&case, bytes)) = part.split_first().filter(|(_, bytes)| !bytes.is_empty()) else {
            break;
        };
        let case = if case & 1 == 0 {
            Case::Sensitive
        } else {
            Case::AsciiInsensitive
        };
        literals.push((bytes.to_vec(), case));
    }
    let text = &rest[..rest.len().min(4096)];
    let Ok(set) = Literals::new(
        literals
            .iter()
            .map(|(bytes, case)| Literal { bytes, case: *case }),
    ) else {
        unreachable!("no literal is empty");
    };
    let mut expected = Vec::new();
    for end in 1..=text.len() {
        for (literal, (bytes, case)) in literals.iter().enumerate() {
            let Some(start) = end.checked_sub(bytes.len()) else {
                continue;
            };
            let window = &text[start..end];
            let equal = match case {
                Case::Sensitive => window == bytes.as_slice(),
                Case::AsciiInsensitive => window.eq_ignore_ascii_case(bytes),
            };
            if equal {
                expected.push(Occurrence { literal, end });
            }
        }
    }
    let mut found = Vec::new();
    set.find(text, |occurrence| {
        found.push(occurrence);
        ControlFlow::Continue(())
    });
    found.sort_by_key(|occurrence| (occurrence.end, occurrence.literal));
    assert_eq!(found, expected);
    let cut = usize::from(cut) % (text.len() + 1);
    let mut scan = set.scan();
    let mut resumed = Vec::new();
    for segment in [&text[..cut], &text[cut..]] {
        let _ = set.resume(&mut scan, segment, |occurrence| {
            resumed.push(occurrence);
            ControlFlow::Continue(())
        });
    }
    resumed.sort_by_key(|occurrence| (occurrence.end, occurrence.literal));
    assert_eq!(resumed, expected);
}

fn main() {
    atomos_fuzz::run(exercise);
}
