// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share (§5d rule 30): the limits they hold a
//! message to, and the strategies of a field's name and value.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_http::client::Idle;
use atomos_http::{Limits, MessageLimits};
use proptest::prelude::*;

/// A message's limits for the tests: the standard head, a content of a
/// MiB, 64 bytes of chunk extensions, a trailer section of 256 bytes, four
/// interim answers.
pub(crate) const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 20,
    extension: 64,
    trailers: 256,
    interim: 4,
};

/// A client's machine, idle, within [`LIMITS`]: the one place the tests
/// make one.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-http's own tests of its client machine (decision 0405)"
)]
pub(crate) fn idle() -> Idle {
    Idle::new(LIMITS)
}

/// A token (RFC 9110 section 5.6.2).
pub(crate) fn token() -> impl Strategy<Value = String> {
    "[!#$%&'*+.^_`|~0-9A-Za-z-]{1,12}"
}

/// A field's value: text, no white space around it.
pub(crate) fn value() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![
            8 => 0x21_u8..=0x7e,
            1 => Just(b' '),
            1 => Just(b'\t'),
            1 => 0x80_u8..=0xff,
        ],
        0..24,
    )
    .prop_map(|value| value.trim_ascii().to_vec())
}
