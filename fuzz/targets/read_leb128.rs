// SPDX-License-Identifier: Apache-2.0

//! A number in LEB128 as `atomos-leb128` reads it (CONTRIBUTING.md §7:
//! every parser boundary): the one variable-length integer of atomos's
//! formats and of protobuf's wire. The input's first
//! byte names the width, 1 to 64 bits; the rest is read in both forms.
//! What is checked, and nothing more:
//!
//! - the input is read or refused, never a panic;
//! - a number read lies within its width, in no more bytes than a number of
//!   that width takes;
//! - what the shortest form reads, any form reads as the same number in the
//!   same bytes, and those bytes are the writer's of it;
//! - a signed reading is the zigzagged form of the unsigned one.
//!
//! Verifies: REQ-VARINT-2, REQ-VARINT-3. Technique: fuzz. Oracle:
//! invariant, relation.
//!
//! Checksums: none.

use atomos_leb128::{Form, read_signed, read_unsigned, unzigzag, write_unsigned};

/// One run.
fn exercise(input: &[u8]) {
    let Some((&first, rest)) = input.split_first() else {
        return;
    };
    let bits = u32::from(first % 64) + 1;
    let any = read_unsigned(rest, bits, Form::Any);
    if let Ok((value, length)) = any {
        assert!(bits == 64 || value >> bits == 0);
        assert!(length <= bits.div_ceil(7) as usize && length <= rest.len());
        assert_eq!(
            read_signed(rest, bits, Form::Any),
            Ok((unzigzag(value), length))
        );
    }
    if let Ok((value, length)) = read_unsigned(rest, bits, Form::Shortest) {
        assert_eq!(any, Ok((value, length)));
        let mut written = Vec::new();
        write_unsigned(&mut written, value);
        assert_eq!(rest.get(..length), Some(written.as_slice()));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
