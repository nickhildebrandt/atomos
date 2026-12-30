// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the 32-bit
// library, the one linked.
//! Follows `rust-pcre2`: `pcre2-sys/src/tests.rs`; the test of the 32-bit
//! library, the one linked.

use std::ptr;

use super::bindings::*;

#[test]
fn itworks() {
    let mut error_code = 0;
    let mut error_offset = 0;
    let pattern: Vec<u32> = r"\w+".chars().map(u32::from).collect();
    let code = unsafe {
        pcre2_compile_32(
            pattern.as_ptr(),
            pattern.len(),
            PCRE2_UCP | PCRE2_UTF,
            &mut error_code,
            &mut error_offset,
            ptr::null_mut(),
        )
    };
    if code.is_null() {
        panic!(
            "compilation failed; error code: {:?}, offset: {:?}",
            error_code, error_offset
        );
    }

    let match_data = unsafe { pcre2_match_data_create_from_pattern_32(code, ptr::null_mut()) };
    if match_data.is_null() {
        unsafe {
            pcre2_code_free_32(code);
        }
        panic!("could not allocate match_data");
    }

    let ovector = unsafe { pcre2_get_ovector_pointer_32(match_data) };
    if ovector.is_null() {
        unsafe {
            pcre2_match_data_free_32(match_data);
            pcre2_code_free_32(code);
        }
        panic!("could not get ovector");
    }

    let subject: Vec<u32> = "  βabcβ foo".chars().map(u32::from).collect();
    let rc = unsafe {
        pcre2_match_32(
            code,
            subject.as_ptr(),
            subject.len(),
            0,
            0,
            match_data,
            ptr::null_mut(),
        )
    };
    if rc <= 0 {
        unsafe {
            pcre2_match_data_free_32(match_data);
            pcre2_code_free_32(code);
        }
        panic!("error executing match");
    }

    let (s, e) = unsafe { (*ovector.offset(0), *ovector.offset(1)) };
    unsafe {
        pcre2_match_data_free_32(match_data);
        pcre2_code_free_32(code);
    }

    let found: String = subject[s..e]
        .iter()
        .filter_map(|&unit| char::from_u32(unit))
        .collect();
    assert_eq!("βabcβ", found);
}
