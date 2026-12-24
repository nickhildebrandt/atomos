// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share, a topic a file of its own
//! (§5d rule 30): a daemon of the test's own that speaks the protocol by
//! script ([`fake`]), and PipeWire's own daemon on a runtime directory of
//! the test's ([`daemon`]).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod daemon;
pub(crate) mod fake;
