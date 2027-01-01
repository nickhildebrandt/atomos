// SPDX-License-Identifier: Apache-2.0

//! What seals the crate's public traits whose implementations and methods
//! are its own alone -- [`crate::Readable`], [`crate::Output`]: a trait no
//! other crate can implement, and a value no other crate can make, which
//! their methods take, so no other crate can call them.

/// A trait no other crate can implement.
pub trait Sealed {}

/// A value no other crate can make.
#[derive(Debug, Clone, Copy)]
pub struct Token(pub(crate) ());
