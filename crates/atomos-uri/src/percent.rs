// SPDX-License-Identifier: MIT OR Apache-2.0

//! Percent-encoding, RFC 3986 section 2.1: a byte written as `%` and the
//! two hexadecimal digits of its value.
//!
//! [`read`] decodes every `%` followed by two hexadecimal digits, in
//! either case, to the byte they name and keeps every other byte as it is.
//! A `%` that is not followed by two such digits is refused, and the
//! refusal names the byte it stands at ([`Error`]): it is never passed
//! through, as the WHATWG URL parser and the `percent-encoding` crate pass
//! it, since a text one reader reads as `%` and another as an escape is
//! two texts. What the bytes are -- UTF-8, a path that may hold no zero
//! byte, a segment that may hold no `/` -- is the caller's format's to
//! judge.
//!
//! [`write()`] writes every byte outside a set the caller leaves bare
//! ([`Bare`]) as `%` and two upper-case digits, as section 2.1 asks a
//! producer to; a set holds ASCII alone and never `%`, so whatever
//! [`write()`] writes, [`read`] reads back as the bytes written. The sets
//! RFC 3986 names are here, and the Trash specification's, which two
//! writers share; a format's own set is its own constant, made from them.
//!
//! [`read_laxly`] reads a text as another program's lax reader reads it --
//! Suricata's `url_decode`, which an intrusion detection rule is evaluated
//! by --: a `%` without its two digits kept as it stands, and `+` a space. It is for saying what such a reader makes of the bytes,
//! never for a format of atomos's own, which [`read`] reads.

/// A set of bytes a writer leaves bare, every other byte escaped: ASCII
/// alone, never `%`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bare(u128);

impl Bare {
    /// The empty set: every byte escaped.
    pub const NONE: Self = Self(0);

    /// This set and `bytes`.
    ///
    /// # Panics
    ///
    /// Where `bytes` holds `%`, which begins an escape and so is never
    /// bare, or a byte outside ASCII, which a URI never holds bare. A set
    /// is a constant, so the build fails instead.
    #[must_use]
    pub const fn with(self, bytes: &[u8]) -> Self {
        let mut set = self.0;
        let mut at = 0;
        while at < bytes.len() {
            let byte = bytes[at];
            assert!(
                byte.is_ascii() && byte != b'%',
                "a bare byte is ASCII and never `%`"
            );
            set |= 1 << byte;
            at += 1;
        }
        Self(set)
    }

    /// Every ASCII byte but `%`: the set a writer takes bytes out of where
    /// it escapes only those a reader would read otherwise.
    pub const ASCII: Self = Self(!(1 << b'%'));

    /// This set without `bytes`.
    ///
    /// # Panics
    ///
    /// Where `bytes` holds a byte outside ASCII, which no set holds. A set
    /// is a constant, so the build fails instead.
    #[must_use]
    pub const fn without(self, bytes: &[u8]) -> Self {
        let mut set = self.0;
        let mut at = 0;
        while at < bytes.len() {
            let byte = bytes[at];
            assert!(byte.is_ascii(), "a set holds ASCII alone");
            set &= !(1 << byte);
            at += 1;
        }
        Self(set)
    }

    /// Whether `byte` is left bare.
    #[must_use]
    pub const fn contains(self, byte: u8) -> bool {
        byte.is_ascii() && self.0 & (1 << byte) != 0
    }
}

/// ASCII's letters and digits, RFC 3986's `ALPHA` and `DIGIT` (section
/// 1.3, after RFC 5234's core rules).
pub const ALPHANUMERIC: Bare = Bare::NONE
    .with(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    .with(b"abcdefghijklmnopqrstuvwxyz")
    .with(b"0123456789");

/// RFC 3986's unreserved characters (section 2.3): letters, digits and
/// `-._~`, which mean the same escaped or not.
pub const UNRESERVED: Bare = ALPHANUMERIC.with(b"-._~");

/// What a path's segment holds bare (RFC 3986 section 3.3, `pchar`): the
/// unreserved characters, the sub-delimiters `!$&'()*+,;=` (section 2.2),
/// `:` and `@`.
pub const SEGMENT: Bare = UNRESERVED.with(b"!$&'()*+,;=:@");

/// What a Trash information file's `Path` leaves bare (the freedesktop.org
/// Trash specification 1.0, "Contents of a trash directory": the path
/// escaped as in URIs), as GLib's `g_uri_escape_string` with `/` allowed
/// writes it: the unreserved characters and `/`. The portal's trash and
/// Files' both write it, so one file's information reads alike from
/// either.
pub const TRASH_PATH: Bare = UNRESERVED.with(b"/");

/// A `%` not followed by two hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the `%` at byte {offset} is not followed by two hexadecimal digits")]
pub struct Error {
    /// Where the `%` stands, counted in bytes from the start of the input.
    pub offset: usize,
}

/// The bytes `input` percent-decodes to.
///
/// # Errors
///
/// [`Error`] at the first `%` not followed by two hexadecimal digits.
pub fn read(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut decoded = Vec::new();
    read_into(input, &mut decoded)?;
    Ok(decoded)
}

/// [`read`], its bytes appended to `decoded`: room for `input`'s length is
/// made before the first byte is written and never again, as `input`
/// decodes to no more bytes than it holds -- so that a secret decoded into
/// a buffer that wipes itself leaves no copy behind where the buffer grew.
/// On a refusal `decoded` holds the bytes decoded before it.
///
/// # Errors
///
/// [`Error`] at the first `%` not followed by two hexadecimal digits.
pub fn read_into(input: &[u8], decoded: &mut Vec<u8>) -> Result<(), Error> {
    decoded.reserve(input.len());
    read_each(input, |byte| decoded.push(byte))
}

/// [`read`], each byte handed to `each` as it is decoded, in order: for a
/// buffer of the caller's own -- secret memory, made as long as `input`
/// before the first byte, as `input` decodes to no more bytes than it
/// holds. On a refusal `each` was handed the bytes decoded before it.
///
/// # Errors
///
/// [`Error`] at the first `%` not followed by two hexadecimal digits.
pub fn read_each(input: &[u8], mut each: impl FnMut(u8)) -> Result<(), Error> {
    let mut at = 0;
    while let Some(&byte) = input.get(at) {
        if byte == b'%' {
            let value = match input.get(at + 1..at + 3) {
                Some(&[high, low]) => digit(high).zip(digit(low)),
                _ => None,
            };
            let (high, low) = value.ok_or(Error { offset: at })?;
            each((high << 4) | low);
            at += 3;
        } else {
            each(byte);
            at += 1;
        }
    }
    Ok(())
}

/// The bytes `input` decodes to as Suricata's `url_decode` transform
/// decodes them (Suricata 8's rule documentation, "Transformations"):
/// every `%` and two hexadecimal digits of either case the byte they name,
/// every `+` a space, and every other byte -- a `%` without its two
/// digits among them, and so IIS's `%u` and four digits -- kept as it is.
/// Nothing is refused, and the bytes decoded are never decoded again.
#[must_use]
pub fn read_laxly(input: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(input.len());
    let mut at = 0;
    while let Some(&byte) = input.get(at) {
        let value = match input.get(at + 1..at + 3) {
            Some(&[high, low]) if byte == b'%' => digit(high).zip(digit(low)),
            _ => None,
        };
        match (byte, value) {
            (_, Some((high, low))) => {
                decoded.push((high << 4) | low);
                at += 3;
            }
            (b'+', None) => {
                decoded.push(b' ');
                at += 1;
            }
            (_, None) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    decoded
}

/// The value of a hexadecimal digit, in either case.
fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// `bytes` with every byte outside `bare` written as `%` and two
/// upper-case hexadecimal digits: made at its length at once, so that a
/// secret written -- a key in a query -- leaves no copy behind where the
/// text grew.
#[must_use]
pub fn write(bytes: &[u8], bare: Bare) -> String {
    let length = bytes
        .iter()
        .map(|&byte| if bare.contains(byte) { 1 } else { 3 })
        .sum();
    let mut written = String::with_capacity(length);
    for &byte in bytes {
        if bare.contains(byte) {
            written.push(char::from(byte));
        } else {
            written.push('%');
            written.push(upper_digit(byte >> 4));
            written.push(upper_digit(byte & 0x0f));
        }
    }
    written
}

/// The upper-case hexadecimal digit of a nibble.
fn upper_digit(nibble: u8) -> char {
    char::from(if nibble < 10 {
        b'0' + nibble
    } else {
        b'A' + nibble - 10
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ALPHANUMERIC, Bare, Error, SEGMENT, UNRESERVED, read, read_into, read_laxly, write,
    };

    /// Verifies: REQ-FORMAT-244. Technique: partition, each class of
    /// escape. Oracle: specification, RFC 3986 section 2.1.
    #[test]
    fn an_escape_of_either_case_is_its_byte_and_every_other_byte_itself() {
        assert_eq!(read(b"").as_deref(), Ok(&b""[..]));
        assert_eq!(read(b"a b%20c").as_deref(), Ok(&b"a b c"[..]));
        assert_eq!(read(b"%c3%A9%Ff%00").as_deref(), Ok(&b"\xc3\xa9\xff\0"[..]));
        assert_eq!(read(b"%2525").as_deref(), Ok(&b"%25"[..]), "decoded once");
        assert_eq!(read(b"\xff").as_deref(), Ok(&b"\xff"[..]));
    }

    /// Verifies: REQ-FORMAT-244. Technique: partition, each malformed
    /// escape, and boundary, the escape cut at the end. Oracle:
    /// specification, RFC 3986 section 2.1.
    #[test]
    fn a_percent_without_two_hexadecimal_digits_is_refused_where_it_stands() {
        for (input, offset) in [
            (&b"%"[..], 0),
            (b"a%", 1),
            (b"ab%4", 2),
            (b"%zz", 0),
            (b"%4g", 0),
            (b"%g4", 0),
            (b"%+1", 0),
            (b"% 1", 0),
            (b"%%41", 0),
            (b"%41%", 3),
            (b"%\xc3\xa4", 0),
        ] {
            assert_eq!(read(input), Err(Error { offset }), "{input:?}");
        }
        assert_eq!(
            Error { offset: 7 }.to_string(),
            "the `%` at byte 7 is not followed by two hexadecimal digits"
        );
    }

    /// Verifies: REQ-FORMAT-244. Technique: boundary, the room made.
    /// Oracle: invariant, the buffer never grows after its first byte.
    #[test]
    fn decoding_into_a_buffer_makes_its_room_once_and_keeps_what_was_decoded() {
        let mut decoded = Vec::new();
        assert_eq!(read_into(b"user:p%40ss", &mut decoded), Ok(()));
        assert_eq!(decoded, b"user:p@ss");
        assert!(decoded.capacity() >= b"user:p%40ss".len());
        let mut cut = Vec::new();
        assert_eq!(read_into(b"ab%2", &mut cut), Err(Error { offset: 2 }));
        assert_eq!(cut, b"ab");
    }

    /// Verifies: REQ-FORMAT-245. Technique: exhaustive, every byte.
    /// Oracle: specification, RFC 3986 sections 2.1 to 2.3.
    #[test]
    fn every_byte_outside_the_set_is_escaped_in_upper_case() {
        for byte in 0..=u8::MAX {
            let written = write(&[byte], UNRESERVED);
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                assert_eq!(written, char::from(byte).to_string());
            } else {
                assert_eq!(written, format!("%{byte:02X}"));
            }
            assert_eq!(write(&[byte], Bare::NONE), format!("%{byte:02X}"));
        }
        assert_eq!(write(b"a/b c", UNRESERVED.with(b"/")), "a/b%20c");
        // Made at its length at once: never grown.
        let written = write(b"a b&c", UNRESERVED);
        assert_eq!((written.len(), written.capacity()), (9, 9));
    }

    /// Verifies: REQ-FORMAT-223. Technique: partition, each class of
    /// escape the strict reader refuses, and boundary, the escape cut at
    /// the end. Oracle: specification, Suricata 8's `url_decode`
    /// ("Transformations").
    #[test]
    fn the_lax_reader_decodes_what_it_can_and_keeps_the_rest_as_it_stands() {
        for (input, decoded) in [
            (&b""[..], &b""[..]),
            (b"a b%20c", b"a b c"),
            (b"%c3%A9%Ff%00", b"\xc3\xa9\xff\0"),
            (b"a+b++", b"a b  "),
            (b"%2B%25", b"+%"),
            (b"%2525", b"%25"),
            (b"%", b"%"),
            (b"ab%4", b"ab%4"),
            (b"%zz%", b"%zz%"),
            (b"%41+%4", b"A %4"),
            (b"%%41", b"%A"),
            (b"%+41", b"% 41"),
            (b"%u0041", b"%u0041"),
            (b"\xff%\xc3\xa4", b"\xff%\xc3\xa4"),
        ] {
            assert_eq!(read_laxly(input), decoded, "{input:?}");
        }
    }

    /// Verifies: REQ-FORMAT-245. Technique: exhaustive, every byte.
    /// Oracle: specification, the set's invariant, and RFC 3986 section
    /// 2.1 read back.
    #[test]
    fn every_ascii_byte_but_those_taken_out_is_bare_and_reads_back() {
        let set = Bare::ASCII.without(b"+");
        for byte in 0..=u8::MAX {
            let bare = byte.is_ascii() && byte != b'%' && byte != b'+';
            assert_eq!(set.contains(byte), bare, "{byte:#04x}");
            assert_eq!(
                read(write(&[byte], set).as_bytes()).as_deref(),
                Ok(&[byte][..])
            );
        }
        assert_eq!(write(b"a%+b \xff", set), "a%25%2Bb %FF");
        assert_eq!(read_laxly(write(b"a%+b", set).as_bytes()), b"a%+b");
    }

    /// Verifies: REQ-FORMAT-245. Technique: exhaustive, every byte.
    /// Oracle: specification, RFC 3986 sections 1.3, 2.2, 2.3 and 3.3.
    #[test]
    fn the_named_sets_are_rfc_3986_s() {
        let holds = |set: Bare| {
            (0..=u8::MAX)
                .filter(|byte| set.contains(*byte))
                .collect::<Vec<u8>>()
        };
        assert_eq!(
            holds(ALPHANUMERIC),
            b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        );
        assert_eq!(
            holds(UNRESERVED),
            b"-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~"
        );
        assert_eq!(
            holds(SEGMENT),
            b"!$&'()*+,-.0123456789:;=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~"
        );
        assert_eq!(holds(Bare::NONE), b"");
    }

    /// Verifies: REQ-FORMAT-245. Technique: partition, a `%` and a byte
    /// outside ASCII. Oracle: specification, the set's invariant.
    #[test]
    #[should_panic(expected = "a bare byte is ASCII and never `%`")]
    fn a_set_never_leaves_a_percent_bare() {
        let percent = *b"%";
        let _ = Bare::NONE.with(&percent);
    }

    /// Verifies: REQ-FORMAT-245. Technique: partition, a byte outside
    /// ASCII. Oracle: specification, the set's invariant.
    #[test]
    #[should_panic(expected = "a bare byte is ASCII and never `%`")]
    fn a_set_never_leaves_a_byte_outside_ascii_bare() {
        let high = [0x80];
        let _ = Bare::NONE.with(&high);
    }

    /// Verifies: REQ-FORMAT-245. Technique: partition, a byte outside
    /// ASCII taken out. Oracle: specification, the set's invariant.
    #[test]
    #[should_panic(expected = "a set holds ASCII alone")]
    fn a_byte_outside_ascii_is_never_taken_out_of_a_set() {
        let high = [0x80];
        let _ = Bare::ASCII.without(&high);
    }
}
