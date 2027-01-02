// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/locale.rs`; the `localeconv_l` variant of other
//! platforms cut, the numeric and time categories no longer taken from the
//! environment and the numeric locale's reading cut: printf writes its
//! numbers in one English form whatever the locale says (D-20261227-1936-3).
//!
//! The C library's locale as far as the Shell still needs it: its character
//! classification in UTF-8 (`LC_CTYPE`, C.UTF-8 first) and the categories
//! its C library's messages follow (`LC_MESSAGES`). `printf` writes numbers
//! in one English form, which no locale changes (`EN_US_LOCALE`, named in
//! `builtins/printf.rs`).

use std::ffi::CStr;
use std::sync::Mutex;

/// The lock that keeps two calls of the C library's `setlocale()` from
/// racing: whoever changes the locale while a thread may read it holds it.
pub(crate) static LOCALE_LOCK: Mutex<()> = Mutex::new(());

/// Sets the C library's locale categories the Shell reads: `LC_CTYPE` to
/// C.UTF-8 (the environment's only where the C library lacks it), and
/// `LC_MESSAGES` from the environment. Returns whether every category was
/// set; `log_ok` says whether each is logged to the `env_locale` category.
///
/// The numeric and time categories stay the C library's own (`C`): nothing
/// of the Shell's reads them -- `printf` writes numbers in its one English
/// form and `history --show-time` its times through jiff (`local_time.rs`).
///
/// # Safety
/// Call this either before starting any locale-using thread, or while
/// holding [`LOCALE_LOCK`].
#[expect(
    clippy::must_use_candidate,
    reason = "the program's start and the tests' set-up go on whatever the C library refused: \
              a category it lacks leaves its own `C`, which the Shell reads as well"
)]
pub unsafe fn set_libc_locales(log_ok: bool) -> bool {
    let from_environment = c"";
    let set = |category_name, category, value: &CStr| {
        let locale_string = setlocale(category, Some(value));
        if log_ok {
            crate::flog::flog!(env_locale, {
                let source = if value == from_environment {
                    "from environment".to_owned()
                } else {
                    format!("to '{}'", value.to_string_lossy())
                };
                match locale_string {
                    Some(locale_string) => {
                        format!(
                            "Set {category_name} {source}: {}",
                            locale_string.to_string_lossy()
                        )
                    }
                    None => {
                        format!("Failed to set {category_name} {source}")
                    }
                }
            });
        }
        locale_string.is_some()
    };
    let mut ok = true;
    // For strerror(3p) and strsignal(3p)
    ok &= set("LC_CTYPE", libc::LC_CTYPE, c"C.UTF-8")
        || set("LC_CTYPE", libc::LC_CTYPE, from_environment);
    ok &= set("LC_MESSAGES", libc::LC_MESSAGES, from_environment);
    ok
}

/// The C library's `setlocale(category, locale)`: the locale's name it
/// set, or none where it refused.
fn setlocale(category: libc::c_int, locale: Option<&CStr>) -> Option<&'static CStr> {
    let loc_ptr = {
        let locale = locale.map_or(std::ptr::null(), CStr::as_ptr);
        unsafe { libc::setlocale(category, locale) }
    };
    (!loc_ptr.is_null()).then(||
        // Safety: setlocale did not return a null-pointer, so it is a valid pointer
        unsafe{CStr::from_ptr(loc_ptr)})
}

#[cfg(test)]
mod tests {
    use libc::{STDERR_FILENO, STDOUT_FILENO};

    use crate::io::{IoBufferfill, IoChain};
    use crate::prelude::*;
    use crate::tests::prelude::{TestParser, serial, test_init};

    /// The output of `script`, run in a Shell of the test's own as the top
    /// level runs a line, asserted to have succeeded silently.
    fn printed(script: &str) -> String {
        let _serial = serial();
        test_init();
        let mut parser = TestParser::new();
        let output = IoBufferfill::create_opts(0, STDOUT_FILENO)
            .expect("a pipe for the script's standard output");
        let errors = IoBufferfill::create_opts(0, STDERR_FILENO)
            .expect("a pipe for the script's standard error");
        let mut chain = IoChain::new();
        chain.push(output.clone());
        chain.push(errors.clone());
        let result = parser.eval(&WString::from_str(script), &chain);
        chain.clear();
        let output = IoBufferfill::finish(output).newline_serialised();
        let errors = IoBufferfill::finish(errors).newline_serialised();
        assert_eq!(
            (
                String::from_utf8_lossy(&errors).as_ref(),
                result.status.status_value()
            ),
            ("", 0),
            "{script}"
        );
        String::from_utf8(output).expect("the script's output is UTF-8")
    }

    /// Verifies: REQ-SHELL-465. Technique: partition. Oracle: specification.
    ///
    /// The decimal sign of a written number is the point (the English
    /// ruling, D-20261227-1936-3).
    #[test]
    fn a_written_fraction_has_the_point_as_its_decimal_sign() {
        assert_eq!(printed("printf '%.2f|%e' 3.5 4.56"), "3.50|4.560000e+00");
    }

    /// Verifies: REQ-SHELL-465. Technique: partition. Oracle: specification.
    ///
    /// A format that asks for groups with `'` has its digits grouped by
    /// three with a comma; one that does not has none (the coordinator's
    /// ruling of 2026-12-30: "whoever writes %'d wants groups").
    #[test]
    fn digits_are_grouped_by_three_with_a_comma_only_where_the_format_asks() {
        assert_eq!(
            printed("printf \"%'d|%d|%'.1f\" 1234567 1234567 1234567.5"),
            "1,234,567|1234567|1,234,567.5"
        );
    }

    /// Verifies: REQ-SHELL-465. Technique: partition. Oracle: specification.
    ///
    /// A locale whose numbers differ from the English form (`de_DE.UTF-8`
    /// writes 1.234 and 2,5), named by each variable that could choose the
    /// numeric form, leaves what `printf` writes and reads in the English
    /// one.
    #[test]
    fn a_locale_variable_leaves_printf_s_numbers_in_the_english_form() {
        for variable in ["LC_NUMERIC", "LC_ALL", "LANG"] {
            assert_eq!(
                printed(&format!(
                    "set -gx {variable} de_DE.UTF-8; printf \"%'d %.1f\" 1234 2.5; set -eg {variable}"
                )),
                "1,234 2.5",
                "{variable}"
            );
        }
    }
}
