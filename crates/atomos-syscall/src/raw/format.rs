// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A C library's log line formatted the way C formats it: glibc's
//! `vsnprintf(3)` over the format and the `va_list` a library hands its
//! log handler (decision 0422 §5.5) -- libinput's, libxkbcommon's, FFmpeg's
//! -- so that no binding writes a printf of its own and no line of a
//! library is printed to standard error: the binding's handler writes what
//! this answers to the journal through atomos's diagnostics.
//!
//! The declaration is generated from glibc's `<stdio.h>` (`raw::ffi`,
//! `cargo xtask build binding atomos-syscall`), its `va_list` Rust's
//! [`VaList`], stable since Rust 1.99.0. A binding's `raw` module calls
//! [`vsnprintf`] under a precondition of its own crate's, which says that
//! the library hands its handler a format and the arguments its
//! conversions take: no Rust type can hold that promise, so the function is
//! `unsafe` to call, and it is the one `unsafe fn` atomos-syscall gives a
//! caller.

use std::ffi::{CStr, VaList, c_ulong};

use atomos_syscall_process::Errno;

use super::ffi;

/// The bytes the first call writes into: a log line rarely needs more, and
/// one that does is formatted a second time into a buffer of its length.
const FIRST: usize = 256;

/// `format` filled from `arguments` as C's `printf` family fills it (ISO C
/// 7.21.6.1; glibc's `vsnprintf(3)`), without the NUL that ends it.
///
/// It formats into a buffer of 256 bytes; where the line is longer, glibc
/// says how long, and it formats a copy of `arguments` (`va_copy`, which
/// [`VaList::clone`] is) again into a buffer of exactly that length.
///
/// # Safety
///
/// `arguments` holds, in order, an argument of the type each conversion
/// of `format` takes -- the promise of the library whose log handler is
/// handed both, which its caller's precondition names. A string a `%s`
/// takes is NUL-ended and lives for the call.
///
/// # Errors
///
/// The [`Errno`] glibc set where it could not format: `EILSEQ` for a wide
/// character the locale cannot write, `EOVERFLOW` for a line longer than
/// `INT_MAX` bytes.
// SAFETY: SC-22: its `# Safety` says what the caller holds.
pub unsafe fn vsnprintf(format: &CStr, arguments: VaList<'_>) -> Result<Vec<u8>, Errno> {
    let mut buffer = vec![0_u8; FIRST];
    // SAFETY: SC-22: the caller's contract, handed on whole; the first call
    // reads a copy of the arguments' cursor, so that a second reads them
    // again from the start.
    let length = unsafe { written(&mut buffer, format, arguments.clone()) }?;
    if length >= FIRST {
        // The line's length and its NUL: glibc says at most `INT_MAX`, so
        // the sum never saturates.
        buffer = vec![0_u8; length.saturating_add(1)];
        // SAFETY: SC-22: the caller's contract, over the arguments' own
        // cursor, which the first call left unread.
        unsafe { written(&mut buffer, format, arguments) }?;
    }
    buffer.truncate(length);
    Ok(buffer)
}

/// The length of the line `format` makes of `arguments`, which glibc writes
/// into `buffer` as far as it holds it, with its NUL.
///
/// # Safety
///
/// As [`vsnprintf`]'s.
///
/// # Errors
///
/// As [`vsnprintf`]'s.
// SAFETY: SC-22: its `# Safety` says what the caller holds.
unsafe fn written(buffer: &mut [u8], format: &CStr, arguments: VaList<'_>) -> Result<usize, Errno> {
    // SAFETY: SC-22: the caller's contract, `arguments` holding what
    // `format`'s conversions take; SC-1: `format` ends with its NUL and
    // outlives the call; SC-3: glibc is told the buffer's length and writes
    // no more, its NUL included.
    let length = unsafe {
        ffi::vsnprintf(
            buffer.as_mut_ptr().cast(),
            buffer.len() as c_ulong,
            format.as_ptr(),
            arguments,
        )
    };
    usize::try_from(length).map_err(|_| Errno::last())
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char, c_int, c_void};

    use atomos_syscall_process::Errno;

    use super::vsnprintf;

    /// What [`logged`] answered: the line, or the error.
    type Answer = Result<Vec<u8>, Errno>;

    /// A log handler as a library calls one: its format and its variable
    /// arguments, the line formatted by [`vsnprintf`] into the answer
    /// `answer` points to.
    ///
    /// # Safety
    ///
    /// `answer` points to an [`Answer`] of the caller's, and the arguments
    /// are what `format`'s conversions take.
    // SAFETY: SC-22: test-only: its `# Safety` says what the caller holds.
    unsafe extern "C" fn logged(answer: *mut c_void, format: *const c_char, arguments: ...) {
        // SAFETY: SC-1: each test hands a format of a C string literal,
        // NUL-ended and of the program's whole life.
        let format = unsafe { CStr::from_ptr(format) };
        // SAFETY: SC-22: each test hands the arguments its format's
        // conversions take, as a library's log call does.
        let line = unsafe { vsnprintf(format, arguments) };
        // SAFETY: SC-3: `answer` is the test's own `Answer`, borrowed
        // mutably for this call alone.
        unsafe { *answer.cast::<Answer>() = line };
    }

    /// Verifies: SC-22. Technique: known answers, a case for each
    /// conversion libinput's and libxkbcommon's log lines use (their
    /// sources' `log_*` and `log_err` calls: `%s`, `%d`, `%u`, `%x` with
    /// `#` and a zero-padded width, `%ld`, `%lu`, `%zu`, `%c`, `%.2f`,
    /// `%.*s`, `%-5s`, `%%`). Oracle: ISO C 7.21.6.1, each answer worked
    /// out by hand.
    #[test]
    fn a_library_s_log_line_is_formatted_as_c_formats_it() {
        let mut answer: Answer = Ok(Vec::new());
        let at = (&raw mut answer).cast::<c_void>();
        let name = c"event4";
        // SAFETY: SC-22: each call hands the arguments its format's
        // conversions take, by C's promotions: an `int` for `%d` and `%c`,
        // an `unsigned` for `%u` and `%x`, a `double` for `%f`.
        unsafe {
            logged(
                at,
                c"%s: device %d, keycode %u, mask %#x %08x".as_ptr(),
                name.as_ptr(),
                -3_i32,
                272_u32,
                0x1f_u32,
                0xbeef_u32,
            );
        }
        assert_eq!(
            answer.as_deref(),
            Ok(&b"event4: device -3, keycode 272, mask 0x1f 0000beef"[..])
        );
        // SAFETY: SC-22: a `long`, an `unsigned long`, a `size_t`, an
        // `int` for `%c`, a `double` and, for `%.*s`, an `int` then a string.
        unsafe {
            logged(
                at,
                c"%ld %lu %zu %c %.2f [%.*s] [%-5s] 100%%".as_ptr(),
                -40_000_000_000_i64,
                40_000_000_000_u64,
                7_usize,
                c_int::from(b'k'),
                2.345_f64,
                3_i32,
                c"layout".as_ptr(),
                c"us".as_ptr(),
            );
        }
        assert_eq!(
            answer.as_deref(),
            Ok(&b"-40000000000 40000000000 7 k 2.35 [lay] [us   ] 100%"[..])
        );
    }

    /// Verifies: SC-22. Technique: boundary values -- a line of 255 bytes,
    /// which fits the first buffer with its NUL, of 256, which does not,
    /// and of 10,000. Oracle: ISO C 7.21.6.5 -- `vsnprintf` answers the
    /// length it would have written, so that the second call, over its own
    /// cursor, writes the whole line.
    #[test]
    fn a_line_longer_than_the_first_buffer_is_formatted_whole() {
        for length in [255_usize, 256, 10_000] {
            let mut answer: Answer = Ok(Vec::new());
            let width = c_int::try_from(length).expect("a width");
            // SAFETY: SC-22: `%*d` takes an `int` width and an `int`.
            unsafe {
                logged(
                    (&raw mut answer).cast::<c_void>(),
                    c"%*d".as_ptr(),
                    width,
                    7_i32,
                );
            }
            let line = answer.expect("formatted");
            assert_eq!(line.len(), length, "{length}");
            assert!(line.ends_with(b" 7"), "{length}");
        }
    }

    /// Verifies: SC-22. Technique: error guessing. Oracle: glibc's
    /// `vsnprintf(3)` and ISO C 7.21.6.1 -- a wide character the locale
    /// cannot write (U+0100 in the C locale, which the test's process
    /// keeps: Rust sets none) fails the call with `EILSEQ`, which is
    /// answered, never a line.
    #[test]
    fn a_line_the_locale_cannot_write_is_its_error() {
        let mut answer: Answer = Ok(Vec::new());
        // SAFETY: SC-22: `%lc` takes a `wint_t`, an unsigned 32 bits here.
        unsafe {
            logged(
                (&raw mut answer).cast::<c_void>(),
                c"%lc".as_ptr(),
                0x100_u32,
            );
        }
        assert_eq!(answer, Err(Errno::ILSEQ));
    }
}
