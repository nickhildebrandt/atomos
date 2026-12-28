// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-chunked`: `crates/s3s-chunked/src/trailer.rs`; a name given
//! twice refused, and the signature taken out at most once.
//!
//! The trailer section of an `aws-chunked` body: the header lines after
//! the completion chunk, each `name:value` and CRLF, up to the empty line
//! that ends the body: a name is an HTTP token, folded to lower case; a
//! value is visible ASCII between optional spaces and tabs, which are not its own
//! (RFC 9110 section 5.5); a name given twice is refused, a checksum given
//! twice being two answers to one question; and `x-amz-trailer-signature`
//! is taken out of the headers, at most once. The canonical form the
//! trailer's signature is made over is every other header as
//! `name:value\n`, in the order of the names.

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::chunked::Error;
use crate::signature::{Signature, TRAILER_SIGNATURE, token};

/// A trailer section read.
#[derive(Debug)]
pub(crate) struct Section {
    /// The headers, the signature's not among them.
    pub(crate) headers: HeaderMap,
    /// What the trailer's signature is made over.
    pub(crate) canonical: Vec<u8>,
    /// The signature, where the section carries one.
    pub(crate) signature: Option<Signature>,
}

/// The trailer section `section`: its header lines, each ended by CRLF,
/// without the empty line that ends it -- exactly the headers `declared`
/// names, and at most the trailer's signature beside them.
///
/// # Errors
///
/// [`Error::Trailer`] for a line that is no header,
/// [`Error::DuplicateTrailer`] for a name given twice,
/// [`Error::UndeclaredTrailer`] for a name `declared` does not hold, and
/// [`Error::MissingTrailer`] for one it holds that the section does not
/// give.
pub(crate) fn read(section: &[u8], declared: &[String]) -> Result<Section, Error> {
    let mut entries: Vec<(String, &str)> = Vec::new();
    let mut signature = None;
    let mut rest = section;
    while !rest.is_empty() {
        let end = rest
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .ok_or(Error::Trailer)?;
        let (name, value) = header(&rest[..end])?;
        rest = &rest[end + 2..];
        if name == TRAILER_SIGNATURE {
            if signature.is_some() {
                return Err(Error::DuplicateTrailer { name });
            }
            signature = Some(Signature::read(value.as_bytes()).map_err(|_| Error::Trailer)?);
            continue;
        }
        if entries.iter().any(|(known, _)| *known == name) {
            return Err(Error::DuplicateTrailer { name });
        }
        if !declared.contains(&name) {
            return Err(Error::UndeclaredTrailer { name });
        }
        entries.push((name, value));
    }
    if let Some(name) = declared
        .iter()
        .find(|name| !entries.iter().any(|(given, _)| given == *name))
    {
        return Err(Error::MissingTrailer { name: name.clone() });
    }
    entries.sort_unstable_by(|one, other| one.0.cmp(&other.0));
    let mut canonical = Vec::new();
    let mut headers = HeaderMap::new();
    for (name, value) in entries {
        canonical.extend_from_slice(name.as_bytes());
        canonical.push(b':');
        canonical.extend_from_slice(value.as_bytes());
        canonical.push(b'\n');
        // A token and visible ASCII are what HTTP's types hold; the
        // refusal is theirs to say, should they hold less.
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Trailer)?;
        let value = HeaderValue::from_str(value).map_err(|_| Error::Trailer)?;
        headers.insert(name, value);
    }
    Ok(Section {
        headers,
        canonical,
        signature,
    })
}

/// One header line, without its CRLF: its name folded to lower case, and
/// its value without the spaces and tabs around it.
fn header(line: &[u8]) -> Result<(String, &str), Error> {
    let colon = line
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(Error::Trailer)?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&byte| token(byte)) {
        return Err(Error::Trailer);
    }
    let blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value
        .iter()
        .position(|byte| !blank(byte))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !blank(byte))
        .map_or(start, |last| last + 1);
    let value = &value[start..end];
    if !value
        .iter()
        .all(|&byte| byte.is_ascii_graphic() || byte == b' ' || byte == b'\t')
    {
        return Err(Error::Trailer);
    }
    // Visible ASCII, spaces and tabs are UTF-8.
    let value = std::str::from_utf8(value).map_err(|_| Error::Trailer)?;
    Ok((String::from_utf8_lossy(name).to_ascii_lowercase(), value))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::read;
    use crate::chunked::Error;
    use crate::signature::Signature;

    /// A signature's 64 characters.
    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The names of `names`, as a declaration holds them.
    fn declared(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    // Partition, AWS's trailer form ("Signature calculation: including
    // trailing headers"): a declared checksum and the signature; the
    // oracle is the canonical form the document hashes, `name:value\n`.
    #[test]
    fn a_checksum_and_its_signature_are_read_and_the_checksum_is_canonical() {
        let section =
            format!("x-amz-checksum-crc32c:sOO8/Q==\r\nx-amz-trailer-signature:{HEX}\r\n");
        let read_section =
            read(section.as_bytes(), &declared(&["x-amz-checksum-crc32c"])).expect("read");
        assert_eq!(read_section.canonical, b"x-amz-checksum-crc32c:sOO8/Q==\n");
        assert_eq!(read_section.signature, Signature::read(HEX.as_bytes()).ok());
        assert_eq!(read_section.headers.len(), 1);
        assert_eq!(
            read_section
                .headers
                .get("x-amz-checksum-crc32c")
                .map(http::HeaderValue::as_bytes),
            Some(&b"sOO8/Q=="[..])
        );
    }

    // Partition: names are folded, values lose the spaces around them,
    // and the canonical form is in the order of the names.
    #[test]
    fn names_are_folded_values_trimmed_and_the_canonical_form_sorted() {
        let section = b"X-Amz-Meta-B: two words\t\r\nx-amz-meta-a:\tone \r\n";
        let read_section =
            read(section, &declared(&["x-amz-meta-b", "x-amz-meta-a"])).expect("read");
        assert_eq!(
            read_section.canonical,
            b"x-amz-meta-a:one\nx-amz-meta-b:two words\n"
        );
        assert_eq!(read_section.signature, None);
        assert!(read(b"", &[]).is_ok_and(|empty| empty.headers.is_empty()));
    }

    // Partition of the malformed: every way a line is no header.
    #[test]
    fn a_line_that_is_no_header_is_refused() {
        let names = declared(&["x-amz-checksum-crc32c", "x-amz-checksum"]);
        for section in [
            &b"x-amz-checksum-crc32c:abc"[..],
            b"x-amz-checksum-crc32c:abc\n",
            b"x-amz-checksum-crc32c abc\r\n",
            b":abc\r\n",
            b"x amz:abc\r\n",
            b"x-amz-checksum:a\x01b\r\n",
            b"x-amz-checksum:\xc3\xa4\r\n",
            b"x-amz-trailer-signature:abc\r\n",
            b"\r\n",
        ] {
            assert!(
                matches!(read(section, &names), Err(Error::Trailer)),
                "{section:?}"
            );
        }
    }

    // Partition: a name twice, the signature's too, is refused.
    #[test]
    fn a_name_given_twice_is_refused() {
        let twice = b"x-amz-checksum-crc32:a\r\nX-Amz-Checksum-Crc32:b\r\n";
        assert!(matches!(
            read(twice, &declared(&["x-amz-checksum-crc32"])),
            Err(Error::DuplicateTrailer { name }) if name == "x-amz-checksum-crc32"
        ));
        let signatures =
            format!("x-amz-trailer-signature:{HEX}\r\nx-amz-trailer-signature:{HEX}\r\n");
        assert!(matches!(
            read(signatures.as_bytes(), &[]),
            Err(Error::DuplicateTrailer { name }) if name == "x-amz-trailer-signature"
        ));
    }

    // Partition, oracle: the trailer is what x-amz-trailer, which the
    // request signed, declares -- a header it does not declare is refused,
    // and so is a declared one the trailer lacks.
    #[test]
    fn exactly_the_declared_headers_are_read() {
        assert!(matches!(
            read(b"x-amz-checksum-crc32:a\r\nx-amz-meta-other:b\r\n", &declared(&["x-amz-checksum-crc32"])),
            Err(Error::UndeclaredTrailer { name }) if name == "x-amz-meta-other"
        ));
        assert!(matches!(
            read(b"x-amz-checksum-crc32:a\r\n", &declared(&["x-amz-checksum-crc32", "x-amz-checksum-sha256"])),
            Err(Error::MissingTrailer { name }) if name == "x-amz-checksum-sha256"
        ));
        assert!(matches!(
            read(b"", &declared(&["x-amz-checksum-crc32"])),
            Err(Error::MissingTrailer { name }) if name == "x-amz-checksum-crc32"
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: no section makes the reader panic, and what it reads
        // holds exactly the declared headers.
        #[test]
        fn any_section_is_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let names = declared(&["a", "b"]);
            if let Ok(section) = read(&bytes, &names) {
                prop_assert_eq!(section.headers.len(), 2);
            }
        }
    }
}
