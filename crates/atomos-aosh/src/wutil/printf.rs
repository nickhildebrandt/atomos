// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/printf.rs`; its crate paths renamed to
//! atomos's crates, the macros reached by one path, and its documentation
//! and test by atomos's rules.
//!
//! The Shell's `printf`-style formatting into a wide string, a file
//! descriptor, standard output and standard error. Each is a macro: it
//! forwards any number of format arguments, which only a macro can do.

/// Format `$fmt` with its arguments as `printf` does, into a new wide string
/// (`sprintf!(fmt, args...)`), or append to the wide or narrow string
/// `$target` (`sprintf!(=> target, fmt, args...)`).
#[macro_export]
macro_rules! sprintf {
    // Allow a `&str` or `&Utf32Str` as a format, and return a `Utf32String`.
    ($fmt:expr $(, $arg:expr)* $(,)?) => {
        {
            let mut target = atomos_aosh_widestring::WString::new();
            $crate::sprintf!(=> &mut target, $fmt, $($arg),*);
            target
        }
    };

    // Allow a `&str` or `&Utf32Str` as a format, and write to a target,
    // which should be a `&mut String` or `&mut Utf32String`.
    //
    (=> $target:expr, $fmt:expr $(, $arg:expr)* $(,)?) => {
        {
            _ = atomos_aosh_printf::sprintf!(=> $target, $fmt, $($arg),*);
        }
    };
}

/// Format `$fmt` with its arguments as `printf` does and write the text to
/// the file descriptor `$fd`, its private-use characters written as the bytes
/// they stand for.
#[macro_export]
macro_rules! fprintf {
    // Allow a `&str` or `&Utf32Str` as a format, and write to an fd.
    ($fd:expr, $fmt:expr $(, $arg:expr)* $(,)?) => {
        {
            let wide = $crate::sprintf!($fmt, $( $arg ),*);
            $crate::wutil::unescape_bytes_and_write_to_fd(&wide, $fd);
        }
    }
}

/// Format `$fmt` with its arguments as `printf` does and write the text to
/// standard output.
#[macro_export]
macro_rules! printf {
    // Allow a `&str` or `&Utf32Str` as a format, and write to stdout.
    ($fmt:expr $(, $arg:expr)* $(,)?) => {
        $crate::fprintf!(libc::STDOUT_FILENO, $fmt $(, $arg)*)
    }
}

/// Format `$fmt` with its arguments as `printf` does and write the text to
/// standard error.
#[macro_export]
macro_rules! eprintf {
    // Allow a `&str` or `&Utf32Str` as a format, and write to stderr.
    ($fmt:expr $(, $arg:expr)* $(,)?) => {
        $crate::fprintf!(libc::STDERR_FILENO, $fmt $(, $arg)*)
    }
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-SHELL-224. Technique: partition (each kind of directive). Oracle:
    /// specification (`printf(3)`'s formatting).
    ///
    /// `sprintf!` formats a literal and a string argument into a wide string.
    #[test]
    fn sprintf_writes_its_arguments_into_the_format() {
        assert_eq!(sprintf!("Hello, %s!", "world"), "Hello, world!");
    }
}
