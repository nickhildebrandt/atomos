// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model's integration tests share: a synthetic photo, PNG
//! files to keep golden pictures in, and the comparison with them.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod golden;
pub(crate) mod photo;
pub(crate) mod png;
