// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the 32-bit code
// unit alone, the binding a module of the crate.
//! Follows `rust-pcre2`: `pcre2-sys/src/lib.rs`; the binding a module of the
//! crate, its paths relative to it.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

pub use self::bindings::*;

mod bindings;
#[cfg(test)]
mod tests;

// It is weird that this isn't caught by bindgen. Dunno why.
pub const PCRE2_UNSET: usize = ::std::usize::MAX;
