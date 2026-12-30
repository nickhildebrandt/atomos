// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the 32-bit code
// unit alone, the binding a module of the crate.
//! Follows `rust-pcre2`: `src/lib.rs`; the 32-bit code unit alone; the binding
//! a module of the crate.

/*!
This crate provides a safe high level Rust binding to
[PCRE2](https://www.pcre.org/).

The API of this crate attempts to correspond closely to the API of Rust's
[`regex`](https://docs.rs/regex)
crate. The API provided by this crate neither matches the full API of Rust's
regex crate nor does it expose the full functionality of PCRE2. Contributions
are welcome to improve this.
*/

#![deny(missing_docs)]

extern crate alloc;

pub use crate::{
    error::{Error, ErrorKind},
    ffi::{escape, is_jit_available, version},
};

mod error;
#[expect(
    unsafe_op_in_unsafe_fn,
    reason = "fish's rust-pcre2 calls the binding inside its own unsafe functions; block U4 \
              (03-aoshu4) puts the binding behind safe ones (decision 0422 section 9)"
)]
mod ffi;
mod pool;
mod regex_impl;

mod sys;
/**
PCRE2 regular expressions for matching on UTF-32 slices.
*/
pub mod utf32;
