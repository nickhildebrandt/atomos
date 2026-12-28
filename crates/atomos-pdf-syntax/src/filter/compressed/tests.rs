// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The compressed filters' decoders and the budget they reserve their
//! memory of.

use std::io::Read as _;

use atomos_archive_decoder::{Encoding, Error, brotli_memory};
use atomos_budget::{Budget, Exhausted, Limits, Resource};

use super::{Fault, brotli_decoder, fault};

/// google/brotli's test stream `ukkonooa.compressed`, the filters' tests'
/// fixture, which names its source (MIT licence).
const UKKONOOA: &[u8] =
    include_bytes!("../../../tests/fixtures/filters/brotli-ukkonooa.compressed");

/// Verifies: REQ-PDF-5. Technique: state-transition (two decoders alive at
/// once under one account that holds one's memory and a half: the second
/// refused while the first holds its memory, given it once the first's is
/// back). Oracle: invariant (the account's drawn bytes are the memory of
/// the decoders alive, never more than it holds).
#[test]
fn two_brotli_decoders_under_one_account_draw_their_memory_from_it_each() {
    let memory = brotli_memory(UKKONOOA);
    let document = Budget::new(Limits {
        bytes: memory + memory / 2,
        work: u64::MAX,
    });
    let (first_memory, mut first) = brotli_decoder(UKKONOOA, &document).expect("the first's");
    assert_eq!(document.drawn(Resource::Bytes), memory);
    assert!(
        matches!(
            brotli_decoder(UKKONOOA, &document),
            Err(Fault::MemoryRefused(_))
        ),
        "the second decoder is refused while the first holds its memory"
    );
    let mut decoded = Vec::new();
    first
        .read_to_end(&mut decoded)
        .expect("decoded within its memory");
    assert_eq!(decoded.len(), 119);
    drop((first, first_memory));
    assert_eq!(document.drawn(Resource::Bytes), 0);
    let (second_memory, _second) = brotli_decoder(UKKONOOA, &document).expect("the second's");
    assert_eq!(second_memory.bytes(), memory);
    assert_eq!(document.drawn(Resource::Bytes), memory);
}

/// Verifies: REQ-PDF-5. Technique: partition (a decoder's refusal of
/// memory past its bound, and every other refusal). Oracle: specification
/// (a decoder that asks past what was reserved for it is refused memory,
/// one byte past its bound at least; anything else breaks the data).
#[test]
fn a_decoder_s_memory_past_its_bound_is_memory_refused_and_any_other_refusal_broken_data() {
    let refused = Error::Memory {
        encoding: Encoding::Brotli,
        limit: 4096,
    };
    assert_eq!(
        fault(Some(&refused)),
        Fault::MemoryRefused(Exhausted {
            resource: Resource::Bytes,
            asked: 4097,
            available: 4096,
        })
    );
    let past_all = Error::Memory {
        encoding: Encoding::Lzw,
        limit: u64::MAX,
    };
    assert!(
        matches!(
            fault(Some(&past_all)),
            Fault::MemoryRefused(Exhausted {
                asked: u64::MAX,
                ..
            })
        ),
        "the bytes asked saturate"
    );
    let trailing = Error::Trailing {
        encoding: Encoding::Brotli,
    };
    assert_eq!(fault(Some(&trailing)), Fault::Broken);
    assert_eq!(fault(None), Fault::Broken);
}
