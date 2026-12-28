// SPDX-License-Identifier: Apache-2.0

//! What more than one test file of this crate needs, a topic a file of its
//! own (CONTRIBUTING 5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod directory;
pub(crate) mod nts;
pub(crate) mod steering;
pub(crate) mod watching;
