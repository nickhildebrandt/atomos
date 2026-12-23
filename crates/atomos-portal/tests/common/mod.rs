// SPDX-License-Identifier: Apache-2.0

//! What the portal's integration tests share, a topic a file of its own
//! (§5d rule 30): a bus of the test's own, a fake bus whose answers the
//! test writes, the portal serving on a bus over the fixtures, and a portal
//! that asks, through the request and session objects.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod asking;
pub(crate) mod bus;
pub(crate) mod fake;
pub(crate) mod portal;
