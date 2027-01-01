// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TPM-7, REQ-TPM-9, REQ-TPM-31, REQ-TPM-32, REQ-BUILD-785. Technique: property. Oracle: relation.
//! What the device signer and the signer beside a build read (§7: every
//! parser boundary, roadmap M4.69 and M15.155), the first byte choosing:
//!
//! - `0`: the rest as a request on its socket, through
//!   `protocol::Request::read`: a request read is the record it reads from
//!   when written again;
//! - `1`: the rest as an answer to each operation, through
//!   `protocol::Answer::read`, which a caller reads: an answer read is the
//!   record it reads from when written again;
//! - `2`: the rest as the image's admissions, through
//!   `admission::Admissions::read`: a list read is the text it reads from
//!   when written again.
//!
//! A request comes from any process that connects, or from the build a
//! signer answers; an answer from the signer; the admissions from the
//! image.
//!
//! Checksums: none.

use atomos_signer::admission::Admissions;
use atomos_signer::protocol::{Answer, Operation, Request};

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => {
            if let Ok(request) = Request::read(rest) {
                assert_eq!(
                    request.encoded().expect("encoded").as_slice(),
                    rest,
                    "a request written again differs"
                );
            }
        }
        1 => {
            for operation in Operation::ALL {
                if let Ok(answer) = Answer::read(rest, operation) {
                    assert_eq!(
                        answer.encoded().expect("encoded").as_slice(),
                        rest,
                        "an answer written again differs"
                    );
                }
            }
        }
        _ => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Ok(admissions) = Admissions::read(text) {
                assert_eq!(admissions.written(), text, "a list written again differs");
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
