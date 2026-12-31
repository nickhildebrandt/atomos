// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/lib.rs`; the crate paths in its
//! examples renamed to atomos's crate; its items documented, an example at
//! its root, and a format `sprintf!` is handed that does not fit its
//! arguments refused by a panic that says so rather than by `unwrap`; no
//! `unsafe` (`forbid`).
//!
//! Rust printf implementation, based on musl: values formatted by a C
//! format string (ISO C 7.21.6.1) -- for the Shell's `printf` builtin in
//! the locale it is handed ([`sprintf_locale`]), and for the Shell's own
//! messages in the C locale ([`sprintf!`], [`printf_c_locale`]).
//!
//! ```
//! use atomos_aosh_printf::{ToArg, locale, sprintf, sprintf_locale};
//!
//! // The C locale, as the Shell's own messages are written.
//! assert_eq!(sprintf!("%6.2f|%-4d|%s", 2.5, 42, "fish"), "  2.50|42  |fish");
//!
//! // A locale's thousands separator, as `printf`'s `%'d` writes it.
//! let mut output = String::new();
//! let width = sprintf_locale(&mut output, "%'d", &locale::EN_US_LOCALE, &mut [1234567.to_arg()]);
//! assert_eq!(width, Ok(9));
//! assert_eq!(output, "1,234,567");
//! ```

#![forbid(unsafe_code)]

mod arg;
mod fmt_fp;
pub mod locale;
mod printf_impl;

pub use arg::{Arg, ToArg};
pub use printf_impl::{Error, FormatString, sprintf_locale};

/// A macro to format a string using `atomos_aosh_printf` with C-locale formatting rules.
///
/// # Panics
///
/// Where the format does not fit its arguments -- a directive C does not
/// define, an argument too few or too many, or one its conversion cannot
/// write: the format of a `sprintf!` is the program's own, and a misfit
/// is the program's error.
///
/// # Examples
///
/// ```
/// use atomos_aosh_printf::sprintf;
///
/// // Create a `String` from a format string.
/// let s = sprintf!("%0.5g", 123456.0);
/// assert_eq!(s, "1.2346e+05");
///
/// // Append to an existing string.
/// let mut s = String::new();
/// sprintf!(=> &mut s, "%0.5g", 123456.0);
/// assert_eq!(s, "1.2346e+05");
/// ```
#[macro_export]
macro_rules! sprintf {
    // Write to a newly allocated String, and return it.
    // This panics if the format string or arguments are invalid.
    (
        $fmt:expr // Format string, which should implement FormatString.
        $(, $($arg:expr),*)? // arguments
    ) => {
        {
            let mut target = String::new();
            $crate::sprintf!(=> &mut target, $fmt $(, $($arg),*)?);
            target
        }
    };

    // Variant which writes to a target.
    // The target should implement std::fmt::Write.
    (
        => $target:expr, // target string
        $fmt:expr // format string
        $(, $($arg:expr),*)? // arguments
    ) => {
        {
            #[allow(
                unused_imports,
                reason = "the trait makes the arguments, and a format given none leaves it unused"
            )]
            use $crate::ToArg as _;
            match $crate::printf_c_locale(
                $target,
                $fmt,
                &mut [$( $($arg.to_arg()),* )?],
            ) {
                ::core::result::Result::Ok(width) => width,
                ::core::result::Result::Err(_) => ::core::panic!(
                    "the format handed to sprintf! does not fit its arguments"
                ),
            }
        }
    };
}

/// Formats a string using the provided format specifiers and arguments, using the C locale,
/// and writes the output to the given `Write` implementation.
///
/// # Parameters
/// - `f`: The receiver of formatted output.
/// - `fmt`: The format string being parsed.
/// - `args`: Iterator over the arguments to format.
///
/// # Returns
/// A `Result` which is `Ok` containing the width of the string written on success, or an `Error`.
///
/// # Errors
///
/// What [`sprintf_locale`] refuses.
///
/// # Example
///
/// ```
/// use atomos_aosh_printf::{printf_c_locale, ToArg, FormatString};
/// use std::fmt::Write;
///
/// let mut output = String::new();
/// let fmt: &str = "%0.5g";  // Example format string
/// let mut args = [123456.0.to_arg()];
///
/// let result = printf_c_locale(&mut output, fmt, &mut args);
///
/// assert_eq!(result, Ok(10));
/// assert_eq!(output, "1.2346e+05");
/// ```
pub fn printf_c_locale(
    f: &mut impl std::fmt::Write,
    fmt: impl FormatString,
    args: &mut [Arg],
) -> Result<usize, Error> {
    sprintf_locale(f, fmt, &locale::C_LOCALE, args)
}

#[cfg(test)]
mod tests;
