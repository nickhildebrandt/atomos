// SPDX-License-Identifier: GPL-3.0-or-later

//! What the crate's integration tests share (CONTRIBUTING.md 5d rule 30),
//! a topic a module.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod layers;
pub(crate) mod oracle;
pub(crate) mod table;
