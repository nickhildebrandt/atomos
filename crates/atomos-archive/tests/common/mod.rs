// SPDX-License-Identifier: Apache-2.0

//! What the writers' tests share: a directory of the test's own, streams
//! that fail as a disk or a pipe fails ([`streams`]), and Debian's programs
//! the oracles ask ([`oracle`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod oracle;
mod streams;

pub(crate) use streams::{Failing, Full, Interrupted, Unflushable};
