// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share, a topic a file of its own
//! (§5d rule 30): a bus of the test's own, BlueZ's values as its API
//! writes them, and a BlueZ that holds a machine of the test's making.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod bluez;
pub(crate) mod bus;
pub(crate) mod values;
