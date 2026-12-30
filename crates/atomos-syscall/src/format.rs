// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A C library's log line formatted the way C formats it: glibc's
//! `vsnprintf(3)`, for the binding crates' log handlers (decision 0422
//! §5.5) -- the one `unsafe fn` this crate gives a caller, since only the
//! library that hands its handler a format and its `va_list` can promise
//! that the two agree.

pub use crate::raw::format::vsnprintf;
