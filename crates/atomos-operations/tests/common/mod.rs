// SPDX-License-Identifier: Apache-2.0

//! What the operations service's integration tests share, a topic a file
//! of its own (§5d rule 30): a model of a file system's durability, where
//! a test works, and the work the tests hand over.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod model;
pub(crate) mod places;
pub(crate) mod works;
