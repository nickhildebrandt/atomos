// SPDX-License-Identifier: GPL-3.0-or-later

//! What more than one test file of this crate needs, a topic a file of its
//! own (CONTRIBUTING 5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod alarms;
pub(crate) mod fixtures;
pub(crate) mod identifiers;
pub(crate) mod moments;
