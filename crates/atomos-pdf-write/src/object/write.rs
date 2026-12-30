// SPDX-License-Identifier: Apache-2.0

//! Objects written as section 7.3 spells them, in one form each, so that a
//! file the writer makes reads back as the very objects it wrote: names
//! with `#` escapes for every byte that is not a regular character
//! (7.3.5), strings literal where their bytes are printable ASCII and
//! hexadecimal otherwise (7.3.4.2, 7.3.4.3), reals in decimal with a
//! period, never an exponent (7.3.3), and the shortest digits that read
//! back as the same value.

use std::io::Write as _;

use super::{Indirect, Name, Object, Real, Reference, String};

/// `object` appended to `out`.
pub(crate) fn write_object(object: &Object, out: &mut Vec<u8>) {
    match object {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(true) => out.extend_from_slice(b"true"),
        Object::Boolean(false) => out.extend_from_slice(b"false"),
        Object::Integer(value) => {
            let _ = write!(out, "{value}");
        }
        Object::Real(value) => write_real(*value, out),
        Object::String(value) => write_string(value, out),
        Object::Name(value) => write_name(value, out),
        Object::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b' ');
                }
                write_object(item, out);
            }
            out.push(b']');
        }
        Object::Dictionary(dictionary) => {
            out.extend_from_slice(b"<<");
            for (key, value) in dictionary.entries() {
                write_name(key, out);
                out.push(b' ');
                write_object(value, out);
            }
            out.extend_from_slice(b">>");
        }
        Object::Reference(reference) => write_reference(*reference, out),
    }
}

/// `N G R`.
fn write_reference(reference: Reference, out: &mut Vec<u8>) {
    let _ = write!(out, "{} {} R", reference.number, reference.generation);
}

/// A real: the standard library's shortest digits that read back as the
/// same `f64` -- its `Display` writes no exponent -- with a period where
/// they have none, so that it is read as a real and not as an integer.
fn write_real(value: Real, out: &mut Vec<u8>) {
    let digits = format!("{}", value.get());
    out.extend_from_slice(digits.as_bytes());
    if !digits.contains('.') {
        out.extend_from_slice(b".0");
    }
}

/// A name, `/` first, each byte outside the regular characters `!` to `~`
/// -- and each delimiter and `#` among them -- as `#` and two digits.
fn write_name(name: &Name, out: &mut Vec<u8>) {
    out.push(b'/');
    for &byte in name.as_bytes() {
        if is_regular(byte) && byte != b'#' {
            out.push(byte);
        } else {
            let _ = write!(out, "#{byte:02X}");
        }
    }
}

/// Whether `byte` is a regular character (section 7.2.3): neither white
/// space nor a delimiter, and printable.
fn is_regular(byte: u8) -> bool {
    (b'!'..=b'~').contains(&byte)
        && !matches!(
            byte,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

/// A string: literal, `(` and `)` and `\` escaped, where every byte is
/// printable ASCII; hexadecimal otherwise.
fn write_string(string: &String, out: &mut Vec<u8>) {
    let bytes = string.as_bytes();
    if bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        out.push(b'(');
        for &byte in bytes {
            if matches!(byte, b'(' | b')' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b')');
    } else {
        out.push(b'<');
        out.extend_from_slice(atomos_hexadecimal::encode_upper(bytes).as_bytes());
        out.push(b'>');
    }
}

/// Indirect object `reference` holding `indirect`, as section 7.3.10
/// writes it, a stream's `/Length` its data's: `N G obj`, the object,
/// `endobj`, each on its own line.
pub(crate) fn write_indirect(reference: Reference, indirect: &Indirect, out: &mut Vec<u8>) {
    let _ = writeln!(out, "{} {} obj", reference.number, reference.generation);
    match indirect {
        Indirect::Object(object) => write_object(object, out),
        Indirect::Stream(stream) => {
            let length = i64::try_from(stream.data().len()).unwrap_or(i64::MAX);
            let dictionary = stream.dictionary().clone().with("Length", length);
            write_object(&Object::Dictionary(dictionary), out);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(stream.data());
            out.extend_from_slice(b"\nendstream");
        }
    }
    out.extend_from_slice(b"\nendobj\n");
}
