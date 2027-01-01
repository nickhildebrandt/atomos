// SPDX-License-Identifier: GPL-3.0-or-later

//! What the helper's integration tests share, a topic a file of its own
//! (§5d rule 30).

#![allow(
    dead_code,
    reason = "every test binary compiles all of this, and only some use all of it"
)]

pub(crate) mod difference;
pub(crate) mod directories;
pub(crate) mod frames;
pub(crate) mod images;
