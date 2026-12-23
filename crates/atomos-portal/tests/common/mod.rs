// SPDX-License-Identifier: Apache-2.0

//! What the portal's integration tests share, a topic a file of its own
//! (§5d rule 30): a bus of the test's own, and the portal serving on a bus
//! over the fixtures.

pub(crate) mod bus;
pub(crate) mod portal;
