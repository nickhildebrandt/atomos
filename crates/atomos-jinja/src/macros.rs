// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

//! `ok!` and `some!`: the try operator `?` without its conversion. The
//! engine never converts one error into another on the way out, so a plain
//! match does, and compiles to less code on its hot paths than `?`'s
//! `From::from` and `Try` calls.

/// The `Ok` value of `$expr`, or a return of its error, unconverted.
macro_rules! ok {
    ($expr:expr) => {
        match $expr {
            Ok(value) => value,
            Err(error) => return Err(error),
        }
    };
}

/// The `Some` value of `$expr`, or a return of `None`.
macro_rules! some {
    ($expr:expr) => {
        match $expr {
            Some(value) => value,
            None => return None,
        }
    };
}

pub(crate) use ok;
pub(crate) use some;
