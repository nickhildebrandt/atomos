// SPDX-License-Identifier: Apache-2.0

//! What every binding of a C library shares, in safe Rust alone (decision
//! 0422 section 5): the parts of the border with a C library that need no
//! `unsafe`, written once, so that every binding crate's `raw` module holds
//! only the foreign calls and the pointers.
//!
//! - **A callback's body** ([`contain`]): no panic unwinds into a C library.
//!   A callback's body runs contained; a panic is caught, the callback
//!   answers the value its library reads as a failure, and the panic is kept
//!   in the binding's [`Caught`] until the foreign call that called back has
//!   returned, where the binding resumes it ([`Caught::resume`]).
//! - **A foreign call's failure** ([`Failure`]): the call's name, the
//!   library's code and the library's text, never a bare status.
//! - **A text across the border** ([`c_string`], [`text`]): a Rust text
//!   handed to C refused where it holds a NUL, which would end C's string
//!   early; a C string read as UTF-8 or refused, each at its byte.
//! - **What a library's allocations hold** ([`Allocations`]): the account
//!   a binding's allocator hooks count each block through, refusing the
//!   byte past its bound and saying that its bound refused (section 7.7).
//!
//! A crate of its own with no `unsafe`, so that what every binding shares is
//! no exception of §3: a binding's own `unsafe` stays in its `raw` module,
//! and the generated handles of each binding are its own (decision 0422
//! section 4).
//!
//! ```
//! use atomos_foreign::{Caught, c_string, contain};
//!
//! // A callback's body, as a binding's `extern "C" fn` runs it: what it
//! // answers, or the library's failure value where it panicked.
//! let caught = Caught::new();
//! assert_eq!(contain(&caught, -1, || 7), 7);
//! assert!(!caught.holds());
//!
//! // A text with a NUL is refused where C would read it shorter.
//! assert_eq!(c_string("a\0b").map_err(|refused| refused.offset()), Err(1));
//! ```

#![forbid(unsafe_code)]

mod allocations;
mod containment;
mod failure;
mod strings;

pub use allocations::Allocations;
pub use containment::{Caught, contain};
pub use failure::Failure;
pub use strings::{InteriorNul, NotUtf8, c_string, text};
