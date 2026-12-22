// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod bus;
pub(crate) mod driven;
pub(crate) mod reference;
pub(crate) mod transcript;
