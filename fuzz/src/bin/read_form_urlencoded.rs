// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-271, REQ-FORMAT-272, REQ-FORMAT-273. Technique: property. Oracle: relation, invariant.
//! The form encoding, `application/x-www-form-urlencoded`, as
//! `atomos-uri` reads it for the web guard and every server (the roadmap's
//! M5.223): any bytes read as fields or refused at the byte the refusal
//! names -- a `%` for a malformed escape, a `;` for a separator some
//! readers take, a zero byte or its escape -- never a panic; never more
//! fields, nor longer names and values, than the limits; and fields read
//! written again as a browser writes them and read back as themselves.
//! It is read on `atomos-uri`'s one percent decoder, within small limits,
//! and is any client's of a web application behind atomos's edge: a form's
//! body and a request's query.
//!
//! Its seeds are a browser's form, a separator some readers take, a
//! malformed escape and a field without a name.
//!
//! Checksums: none.

use atomos_uri::form::{self, Error, Field, Limits};
use atomos_uri::percent;

/// The limits the input is read within: small, so that the fuzzer meets
/// them.
const LIMITS: Limits = Limits {
    fields: 8,
    name: 16,
    value: 32,
};

/// `fields` written as a browser writes a form: each name and value
/// percent-encoded over the unreserved characters, a space as `+`.
fn written(fields: &[Field]) -> String {
    let encoded =
        |text: &str| percent::write(text.as_bytes(), percent::UNRESERVED).replace("%20", "+");
    fields
        .iter()
        .map(|field| format!("{}={}", encoded(&field.name), encoded(&field.value)))
        .collect::<Vec<String>>()
        .join("&")
}

/// One run: the input read as a form, and what it reads to written and
/// read again.
fn exercise(data: &[u8]) {
    match form::read(data, &LIMITS) {
        Ok(fields) => {
            assert!(fields.len() <= LIMITS.fields);
            for field in &fields {
                assert!(!field.name.is_empty() && field.name.len() <= LIMITS.name);
                assert!(field.value.len() <= LIMITS.value);
                assert!(!field.name.contains('\0') && !field.value.contains('\0'));
            }
            assert_eq!(form::read(written(&fields).as_bytes(), &LIMITS), Ok(fields));
        }
        Err(Error::Escape { offset }) => assert_eq!(data.get(offset), Some(&b'%')),
        Err(Error::Semicolon { offset }) => assert_eq!(data.get(offset), Some(&b';')),
        Err(Error::Zero { offset }) => {
            assert!(matches!(data.get(offset), Some(&(0 | b'%'))));
        }
        Err(
            Error::Unnamed { offset }
            | Error::Utf8 { offset }
            | Error::Name { offset, .. }
            | Error::Value { offset, .. },
        ) => assert!(offset <= data.len()),
        Err(Error::Fields { most }) => assert_eq!(most, LIMITS.fields),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
