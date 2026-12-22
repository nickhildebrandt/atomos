// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model's integration tests share: a synthetic photo, PNG
//! files to keep golden pictures in, the comparison with them, and the
//! point adjustments written again in double precision.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod golden;
pub(crate) mod photo;
pub(crate) mod png;
pub(crate) mod reference;
