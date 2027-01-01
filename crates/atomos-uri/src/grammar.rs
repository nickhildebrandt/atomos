// SPDX-License-Identifier: MIT OR Apache-2.0

//! The characters of RFC 3986's appendix A each component takes, and the
//! one check of a component's text against them.

use crate::error::{Component, Error, Fault};

/// `text`, which stands at `at`, where each of its bytes is one `allowed`
/// takes or belongs to an escape -- a `%` and two hexadecimal digits.
pub(crate) fn checked(
    text: &str,
    at: usize,
    component: Component,
    allowed: fn(u8) -> bool,
) -> Result<&str, Error> {
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(&byte) = bytes.get(offset) {
        if byte == b'%' {
            match bytes.get(offset + 1..offset + 3) {
                Some([high, low]) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                    offset += 3;
                }
                _ => return Err(Error::new(Fault::Escape(component), at + offset)),
            }
        } else if allowed(byte) {
            offset += 1;
        } else {
            let fault = match component {
                Component::Userinfo => Fault::Credential,
                component => Fault::Byte { component, byte },
            };
            return Err(Error::new(fault, at + offset));
        }
    }
    Ok(text)
}

/// `text` read as a scheme (section 3.1): a letter, then letters, digits,
/// `+`, `-` and `.`; kept in lower case.
pub(crate) fn scheme(text: &str) -> Result<String, Error> {
    match text.bytes().next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return Err(Error::new(Fault::SchemeStart, 0)),
    }
    match text
        .bytes()
        .enumerate()
        .find(|(_, byte)| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
    {
        Some((offset, byte)) => Err(Error::new(Fault::SchemeByte(byte), offset)),
        None => Ok(text.to_ascii_lowercase()),
    }
}

/// `unreserved` (section 2.3).
pub(crate) fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// `sub-delims` (section 2.2).
fn sub_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// A byte of `userinfo` but an escape's (section 3.2.1).
pub(crate) fn userinfo_byte(byte: u8) -> bool {
    unreserved(byte) || sub_delimiter(byte) || byte == b':'
}

/// A byte of a path but an escape's: `pchar` or `/` (section 3.3).
pub(crate) fn path_byte(byte: u8) -> bool {
    unreserved(byte) || sub_delimiter(byte) || matches!(byte, b':' | b'@' | b'/')
}

/// A byte of a query or a fragment but an escape's: `pchar`, `/` or `?`
/// (sections 3.4 and 3.5).
pub(crate) fn query_byte(byte: u8) -> bool {
    path_byte(byte) || byte == b'?'
}
