// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/widestring/src/lib.rs`; the crate path in its
//! example renamed to atomos's crate, its items documented and named by
//! atomos's rules, a byte's character taken from a table made at compile
//! time, an integer of 128 bits written whole, the backward decoder
//! keeping a character it read ahead, the unused `ToCString`,
//! `cstr2wcstring`, `charptr2wcstring` and `ANY_SENTINEL` cut, a C string
//! cut at an inner NUL made by the checked constructor, bytes read as text
//! by the standard library's chunks of valid UTF-8 (no `unsafe`), a decoded
//! text measured by atomos-terminal-text's width (each character's columns
//! summed: a control none, a flag four, where `unicode-width` counted a
//! control one and a flag two), and the `prelude` module
//! cut, its items named from the root (one public path).
//!
//! Support for wide strings: the Shell's text, a string of `char`s, in
//! which a byte that is no part of UTF-8 is kept as a character of a
//! private-use range so that it is written back as the byte it was.
//!
//! There are two wide string types that are commonly used:
//!   - `wstr`: a string slice without a nul terminator. Like `&str` but wide chars.
//!   - `WString`: an owning string without a nul terminator. Like `String` but wide chars.
//!
//! ```
//! use atomos_aosh_widestring::{L, WExt as _, bytes2wcstring, wcs2bytes};
//!
//! // Bytes that are no UTF-8 survive the way through the Shell's text.
//! let bytes = b"caf\xe9 \xff";
//! let text = bytes2wcstring(bytes);
//! assert_eq!(text.char_count(), 6);
//! assert_eq!(wcs2bytes(&text), bytes);
//! assert!(L!("hello world").starts_with("hello"));
//! ```

#![forbid(unsafe_code)]

pub mod word_char;

use std::{
    ffi::{CString, OsStr, OsString},
    iter,
    os::unix::ffi::{OsStrExt as _, OsStringExt as _},
    slice,
};

// The Shell's text is the `widestring` crate's UTF-32 string under the
// names fish gave it: every crate of the Shell names its text by these, so
// they are taken from here, where the Shell's own operations on them are.
pub use widestring::{Utf32Str as wstr, Utf32String as WString, utf32str as L, utfstr::CharsUtf32};

/// The highest ASCII character, the largest value of an octal escape.
pub const ASCII_MAX: char = '\u{7F}';

/// The highest character of 16 bits, the largest value of a `\u` escape.
pub const UCS2_MAX: char = '\u{FFFF}';

/// The highest character of one byte, the largest value of an `\x` and an
/// `\X` escape.
pub const BYTE_MAX: char = '\u{FF}';

/// The byte order mark of Unicode, which the Shell drops at the start of a
/// script.
pub const UTF8_BOM_WCHAR: char = '\u{FEFF}';

/// The character to use where the text has been truncated: an ellipsis.
pub const ELLIPSIS_CHAR: char = '\u{2026}';

/// The first character of the private-use range the Shell encodes keys and
/// bytes in: 256 characters of special keys from here, then 256 of bytes.
///
/// These are in the Unicode private-use range. We really shouldn't use this
/// range but have little choice in the matter given how our lexer/parser
/// works. We can't use non-characters for these two ranges because there are
/// only 66 of them and we need at least 256 + 64.
///
/// If `sizeof(wchar_t)==4` we could avoid using private-use chars; however,
/// that would result in fish having different behaviour on machines with 16
/// versus 32 bit `wchar_t`. It's better that fish behave the same on both
/// types of systems.
///
/// Note: We don't use the highest 8 bit range (0xF800 - 0xF8FF) because we
/// know of at least one use of a code point in that range: the Apple symbol
/// (0xF8FF) on Mac OS X. See <http://www.unicode.org/faq/private_use.html>.
pub const SPECIAL_KEY_ENCODE_BASE: char = '\u{F500}';
/// The character a byte 0 that is no part of UTF-8 is kept as; byte `b` is
/// kept as this character plus `b`.
pub const ENCODE_DIRECT_BASE: char = char_offset(SPECIAL_KEY_ENCODE_BASE, 256);
/// The first character past the encoded bytes.
pub const ENCODE_DIRECT_END: char = char_offset(ENCODE_DIRECT_BASE, 256);

/// The first of the Unicode non-characters the Shell uses inside itself:
/// they give us 32 "characters" for internal use that we can guarantee
/// should not appear in our input stream (see
/// <http://www.unicode.org/faq/private_use.html>).
pub const RESERVED_CHAR_BASE: char = '\u{FDD0}';
/// The first character past the non-characters the Shell uses.
pub const RESERVED_CHAR_END: char = '\u{FDF0}';
/// The first of the 16 reserved characters of expansion (the first half of
/// the non-characters, so that the places that use them never conflict).
pub const EXPAND_RESERVED_BASE: char = RESERVED_CHAR_BASE;
/// The first character past the reserved characters of expansion.
pub const EXPAND_RESERVED_END: char = char_offset(EXPAND_RESERVED_BASE, 16);
/// The first of the 16 reserved characters of wildcards.
pub const WILDCARD_RESERVED_BASE: char = EXPAND_RESERVED_END;
/// The first character past the reserved characters of wildcards.
pub const WILDCARD_RESERVED_END: char = char_offset(WILDCARD_RESERVED_BASE, 16);
// Make sure the ranges defined above don't exceed the range for non-characters.
const _: () = assert!(WILDCARD_RESERVED_END <= RESERVED_CHAR_END);

/// Character representing any character except '/' (slash).
pub const ANY_CHAR: char = char_offset(WILDCARD_RESERVED_BASE, 0);
/// Character representing any character string not containing '/' (slash).
pub const ANY_STRING: char = char_offset(WILDCARD_RESERVED_BASE, 1);
/// Character representing any character string.
pub const ANY_STRING_RECURSIVE: char = char_offset(WILDCARD_RESERVED_BASE, 2);

/// Character representing a home directory.
pub const HOME_DIRECTORY: char = char_offset(EXPAND_RESERVED_BASE, 0);
/// Character representing process expansion for %self.
pub const PROCESS_EXPAND_SELF: char = char_offset(EXPAND_RESERVED_BASE, 1);
/// Character representing variable expansion.
pub const VARIABLE_EXPAND: char = char_offset(EXPAND_RESERVED_BASE, 2);
/// Character representing variable expansion into a single element.
pub const VARIABLE_EXPAND_SINGLE: char = char_offset(EXPAND_RESERVED_BASE, 3);
/// Character representing the start of a bracket expansion.
pub const BRACE_BEGIN: char = char_offset(EXPAND_RESERVED_BASE, 4);
/// Character representing the end of a bracket expansion.
pub const BRACE_END: char = char_offset(EXPAND_RESERVED_BASE, 5);
/// Character representing separation between two bracket elements.
pub const BRACE_SEP: char = char_offset(EXPAND_RESERVED_BASE, 6);
/// Character that takes the place of any whitespace within non-quoted text in braces
pub const BRACE_SPACE: char = char_offset(EXPAND_RESERVED_BASE, 7);
/// Separate subtokens in a token with this character.
pub const INTERNAL_SEPARATOR: char = char_offset(EXPAND_RESERVED_BASE, 8);
/// Character representing an empty variable expansion. Only used transitively while expanding
/// variables.
pub const VARIABLE_EXPAND_EMPTY: char = char_offset(EXPAND_RESERVED_BASE, 9);
/// Character representing the start of a slice.
pub const SLICE_BEGIN: char = char_offset(EXPAND_RESERVED_BASE, 10);
/// Character representing the end of a slice.
pub const SLICE_END: char = char_offset(EXPAND_RESERVED_BASE, 11);

const _: () = assert!(
    EXPAND_RESERVED_END as u32 > SLICE_END as u32,
    "Characters used in expansions must stay within private use area"
);

/// The string represented by [`PROCESS_EXPAND_SELF`].
pub const PROCESS_EXPAND_SELF_STR: &wstr = L!("%self");

/// Return true if the character is in a range reserved for fish's private use.
///
/// NOTE: This is used when tokenizing the input. It is also used when reading input, before
/// tokenization, to replace such chars with `REPLACEMENT_WCHAR` if they're not part of a quoted
/// string. We don't want external input to be able to feed reserved characters into our
/// lexer/parser or code evaluator.
//
// TODO: Actually implement the replacement as documented above.
#[must_use]
pub fn fish_reserved_codepoint(c: char) -> bool {
    (c >= RESERVED_CHAR_BASE && c < RESERVED_CHAR_END)
        || (c >= SPECIAL_KEY_ENCODE_BASE && c < ENCODE_DIRECT_END)
}

/// Encode a literal byte in a UTF-32 character. This is required for e.g. the echo builtin, whose
/// escape sequences can be used to construct raw byte sequences which are then interpreted as e.g.
/// UTF-8 by the terminal. If we were to interpret each of those bytes as a codepoint and encode it
/// as a UTF-32 character, printing them would result in several characters instead of one UTF-8
/// character.
///
/// See fish-shell issue 1894.
#[must_use]
pub fn encode_byte_to_char(byte: u8) -> char {
    ENCODED_BYTES[usize::from(byte)]
}

/// The character each byte is kept as, from [`ENCODE_DIRECT_BASE`] on: made
/// at compile time, so that a byte's character is a look-up that cannot
/// fail.
const ENCODED_BYTES: [char; 256] = {
    let mut characters = ['\0'; 256];
    let mut at = 0;
    let mut offset = 0;
    while at < characters.len() {
        characters[at] = char_offset(ENCODE_DIRECT_BASE, offset);
        at += 1;
        offset += 1;
    }
    characters
};

/// Returns a newly allocated multibyte character string equivalent of the specified wide character
/// string.
///
/// This function decodes illegal character sequences in a reversible way using the private use
/// area.
#[must_use]
pub fn wcs2bytes(input: impl IntoCharIter) -> Vec<u8> {
    let mut result = vec![];
    wcs2bytes_appending(&mut result, input);
    result
}

/// The bytes of `input`, as [`wcs2bytes`] writes them, as an operating
/// system's string: a path or an environment variable's value.
#[must_use]
pub fn wcs2osstring(input: &wstr) -> OsString {
    if input.is_empty() {
        return OsString::new();
    }

    let mut result = vec![];
    wcs2bytes_appending(&mut result, input);
    OsString::from_vec(result)
}

/// Same as [`wcs2bytes`]. Meant to be used when we need a zero-terminated string to feed legacy APIs.
/// Note: if `input` contains any interior NUL bytes, the result will be truncated at the first!
#[must_use]
pub fn wcs2zstring(input: &wstr) -> CString {
    if input.is_empty() {
        return CString::default();
    }

    let mut vec = Vec::with_capacity(input.len() + 1);
    str2bytes_callback(input, |bytes| {
        vec.extend_from_slice(bytes);
        true
    });
    vec.push(b'\0');

    match CString::from_vec_with_nul(vec) {
        Ok(cstr) => cstr,
        Err(error) => {
            // `input` contained a NUL in the middle; we can retrieve `vec`,
            // though, and keep it up to its first NUL. The checked
            // constructor then cannot fail: the bytes end at their one NUL.
            let mut vec = error.into_bytes();
            vec.truncate(
                vec.iter()
                    .position(|c| *c == b'\0')
                    .map_or(vec.len(), |nul| nul + 1),
            );
            CString::from_vec_with_nul(vec).unwrap_or_default()
        }
    }
}

/// Like [`wcs2bytes`], but appends to `output` instead of returning a new string.
pub fn wcs2bytes_appending(output: &mut Vec<u8>, input: impl IntoCharIter) {
    str2bytes_callback(input, |bytes| {
        output.extend_from_slice(bytes);
        true
    });
}

/// Implementation of [`wcs2bytes`] that accepts a callback.
/// The first argument can be either a `&str` or `&wstr`.
/// This invokes `func` with byte slices containing the UTF-8 encoding of the characters in the
/// input, doing one invocation per character.
/// If `func` returns false, it stops; otherwise it continues.
/// Return false if the callback returned false, otherwise true.
pub fn str2bytes_callback(input: impl IntoCharIter, mut func: impl FnMut(&[u8]) -> bool) -> bool {
    // A `char` represents an Unicode scalar value, which takes up at most 4 bytes when encoded in UTF-8.
    let mut converted = [0_u8; 4];

    for c in input.chars() {
        let bytes = if let Some(byte) = decode_byte_from_char(c) {
            converted[0] = byte;
            &converted[..=0]
        } else {
            c.encode_utf8(&mut converted).as_bytes()
        };
        if !func(bytes) {
            return false;
        }
    }
    true
}

/// Decode a literal byte from a UTF-32 character: the byte a character of
/// [`ENCODE_DIRECT_BASE`]'s range keeps, none for any other character.
#[must_use]
pub fn decode_byte_from_char(c: char) -> Option<u8> {
    u32::from(c)
        .checked_sub(u32::from(ENCODE_DIRECT_BASE))
        .and_then(|offset| u8::try_from(offset).ok())
}

/// The decoding of a text whose private-use characters keep bytes and
/// characters of the private-use range itself, for its width.
mod decoder {
    use std::{char::REPLACEMENT_CHARACTER, ops::Range};

    use widestring::utfstr::CharsUtf32;

    use crate::{ENCODE_DIRECT_BASE, ENCODE_DIRECT_END, char_offset, wstr};
    use buffer::Buffer;

    /// The characters read ahead in one direction and not yet returned.
    mod buffer {
        // The size required for a PUA-encoded character from our special PUA range - 1,
        // since that is the maximum number characters our look-ahead needs to check.
        const MAX_SIZE: usize = 2;
        /// At most [`MAX_SIZE`] characters read ahead, in an array: no
        /// allocation.
        #[derive(Debug)]
        pub(super) struct Buffer {
            buffer: [char; MAX_SIZE],
            length: usize,
        }

        impl Buffer {
            /// A buffer that holds nothing.
            pub(super) fn empty() -> Self {
                Self {
                    buffer: ['\0'; MAX_SIZE],
                    length: 0,
                }
            }

            /// Keeps `c` last.
            pub(super) fn push(&mut self, c: char) {
                self.buffer[self.length] = c;
                self.length += 1;
            }

            /// Takes the character kept last, if any.
            pub(super) fn pop(&mut self) -> Option<char> {
                if self.length == 0 {
                    return None;
                }
                self.length -= 1;
                Some(self.buffer[self.length])
            }

            /// Takes the character kept first, if any.
            pub(super) fn pop_front(&mut self) -> Option<char> {
                if self.length == 0 {
                    return None;
                }
                self.buffer.rotate_left(1);
                self.length -= 1;
                Some(self.buffer[MAX_SIZE - 1])
            }
        }
    }

    const PUA_ENCODE_RANGE: Range<char> = ENCODE_DIRECT_BASE..ENCODE_DIRECT_END;
    const ENCODED_PUA_CHAR_FIRST_CHAR: char = char_offset(ENCODE_DIRECT_BASE, 0xef);
    // The second UTF-8 byte of a character in our special PUA range is in the range
    // 0x98..0x9c.
    const ENCODED_PUA_CHAR_SECOND_CHAR_RANGE: Range<char> =
        char_offset(ENCODE_DIRECT_BASE, 0x98)..char_offset(ENCODE_DIRECT_BASE, 0x9c);

    /// This serves as the data container for building a double-ended iterator which decodes our
    /// PUA-encoded chars into a char iterator where each encoded non-UTF-8 byte is replaced by the
    /// replacement character, and each encoded PUA codepoint is turned back into a single char
    /// whose value is the original PUA codepoint.
    ///
    /// The latter part makes the decoding logic somewhat complicated, because encoded PUA chars
    /// take up 3 chars in our encoding. Therefore, in some cases, we need to take more than 1 char
    /// from the `encoded_chars` iterator before we know whether to decode 3 chars together into a
    /// single char, or whether the chars should be replaced by the replacement char individually.
    /// In cases where we took more than 1 char and then notice that individual replacement is
    /// warranted, we return a replacement char for the first char we took from the iterator, and
    /// cache the 1 or 2 other chars we read in `buffer_front` or `buffer_back`, depending on the
    /// reading direction. Buffers store elements in such an order that getting the next character
    /// requires `pop` when using the buffer associated with the current reading direction, and
    /// `pop_front` when using the other buffer. This is done to optimize the common case of
    /// iterating in a single direction.
    ///
    /// The buffers have to be considered before taking more chars from `encoded_chars`.
    /// If the iterator is only read in one direction, the buffer for the other direction will not
    /// be used. But because it's possible that the iterator is read from both ends, it can happen
    /// that when `encoded_chars` runs out, the buffer for the opposite reading direction is
    /// non-empty. In the [`Self::next`] and [`Self::next_back`] implementations, this logic is
    /// encapsulated into closures for getting the next char from the appropriate source.
    /// At most 2 chars will ever be stored in a buffer, so they are implemented using a fixed-size
    /// array, requiring no heap allocations.
    ///
    /// Note that in most cases, we can avoid using the buffers, and simply forward the char
    /// obtained from `encoded_chars`. Only chars in [`PUA_ENCODE_RANGE`] can possibly encode PUA
    /// chars, so if we read any other char, we know that it's not part of such an encoding and can
    /// return it directly. If we read in the forward direction, we can also exploit knowledge about
    /// the possible values of our PUA encoding. Specifically, the first char in such an encoding
    /// will always be [`ENCODED_PUA_CHAR_FIRST_CHAR`], and the second char will be in the range
    /// [`ENCODED_PUA_CHAR_SECOND_CHAR_RANGE`].
    #[derive(Debug)]
    pub(super) struct Decoder<'a> {
        encoded_chars: CharsUtf32<'a>,
        buffer_front: Buffer,
        buffer_back: Buffer,
    }

    impl<'a> Decoder<'a> {
        /// The decoder of `encoded_str`, from both its ends.
        pub(super) fn new(encoded_str: &'a wstr) -> Self {
            Self {
                encoded_chars: encoded_str.chars(),
                buffer_front: Buffer::empty(),
                buffer_back: Buffer::empty(),
            }
        }
    }

    fn try_pua_decoding(encoding: &[char; 3]) -> Option<char> {
        let mut bytes = [0u8; 3];
        for (index, &c) in encoding.iter().enumerate() {
            bytes[index] = super::decode_byte_from_char(c)?;
        }
        // Three bytes of valid UTF-8 hold at least one character.
        let first_decoded_char = std::str::from_utf8(&bytes).ok()?.chars().next()?;
        // Only a codepoint of the PUA encoding range is kept as its three bytes, and these all
        // take 3 bytes in UTF-8: a first parsed codepoint in the range consumed exactly the 3.
        // Kept bytes that spell any other character were kept apart (two texts decoded one by
        // one and joined) and stay bytes: fish asserted the range here, and its backward reading,
        // which checks no first and second byte, panicked on them.
        PUA_ENCODE_RANGE
            .contains(&first_decoded_char)
            .then_some(first_decoded_char)
    }

    fn replace_if_pua_encoded(c: char) -> char {
        if PUA_ENCODE_RANGE.contains(&c) {
            REPLACEMENT_CHARACTER
        } else {
            c
        }
    }

    impl Iterator for Decoder<'_> {
        type Item = char;

        fn next(&mut self) -> Option<Self::Item> {
            let mut get_next_char = || {
                self.buffer_front
                    .pop()
                    .or_else(|| self.encoded_chars.next())
                    .or_else(|| self.buffer_back.pop_front())
            };
            let c_0 = get_next_char()?;
            if c_0 != ENCODED_PUA_CHAR_FIRST_CHAR {
                return Some(replace_if_pua_encoded(c_0));
            }
            if let Some(c_1) = get_next_char() {
                if ENCODED_PUA_CHAR_SECOND_CHAR_RANGE.contains(&c_1)
                    && let Some(c_2) = get_next_char()
                {
                    if let Some(decoded_pua_char) = try_pua_decoding(&[c_0, c_1, c_2]) {
                        return Some(decoded_pua_char);
                    }
                    self.buffer_front.push(c_2);
                }
                self.buffer_front.push(c_1);
            }
            // If decoding 3 consecutive PUA chars into the encoded PUA char fails, `c_0` should be
            // returned. `c_0` is `ENCODED_PUA_CHAR_FIRST_CHAR` if we reach this point, so return
            // the `REPLACEMENT_CHARACTER` in these cases.
            Some(REPLACEMENT_CHARACTER)
        }
    }

    impl DoubleEndedIterator for Decoder<'_> {
        fn next_back(&mut self) -> Option<Self::Item> {
            let mut get_next_char = || {
                self.buffer_back
                    .pop()
                    .or_else(|| self.encoded_chars.next_back())
                    .or_else(|| self.buffer_front.pop_front())
            };
            let c_2 = get_next_char()?;
            if !PUA_ENCODE_RANGE.contains(&c_2) {
                return Some(c_2);
            }
            if let Some(c_1) = get_next_char() {
                if PUA_ENCODE_RANGE.contains(&c_1)
                    && let Some(c_0) = get_next_char()
                {
                    if let Some(decoded_pua_char) = try_pua_decoding(&[c_0, c_1, c_2]) {
                        return Some(decoded_pua_char);
                    }
                    self.buffer_back.push(c_0);
                }
                // Kept for the next call whatever it is, as `next` keeps its
                // look-ahead: fish dropped a `c_1` outside the range here.
                self.buffer_back.push(c_1);
            }
            // If decoding 3 consecutive PUA chars into the encoded PUA char fails, `c_2` should be
            // returned. `c_2` is in `PUA_ENCODE_RANGE` if we reach this point, so return the
            // `REPLACEMENT_CHARACTER` in these cases.
            Some(REPLACEMENT_CHARACTER)
        }
    }
}

/// The characters of `encoded_str` as [`decoded_width`] measures them, from
/// both ends: an encoded byte read as the replacement character, an encoded
/// private-use character as itself. Only exists for tests (the Shell's
/// common module's): exported because the encoding functionality is not
/// available in this crate. Do not use for non-testing purposes.
pub fn decode_with_replacement(encoded_str: &wstr) -> impl DoubleEndedIterator<Item = char> {
    decoder::Decoder::new(encoded_str)
}

/// The columns a terminal gives `encoded_str`: decoded by restoring encoded
/// private-use characters and reading each encoded byte that is no UTF-8 as
/// the replacement character U+FFFD, then measured by atomos's one width
/// ([`atomos_terminal_text::width`]).
#[must_use]
pub fn decoded_width(encoded_str: &wstr) -> usize {
    let decoded: String = decoder::Decoder::new(encoded_str).collect();
    atomos_terminal_text::width(&decoded)
}

/// The character `offset` places after `base`, in a constant's definition.
///
/// # Panics
///
/// Where the sum is no character (a surrogate or past the last code point);
/// the constants that call it are evaluated at compile time, so that such a
/// sum fails the build.
#[must_use]
pub const fn char_offset(base: char, offset: u32) -> char {
    match char::from_u32(base as u32 + offset) {
        Some(c) => c,
        None => panic!("not a valid char"),
    }
}

/// Encodes the bytes in `input` into a [`WString`], encoding non-UTF-8 bytes into private-use-area
/// code-points. Bytes which would be parsed into our reserved PUA range are encoded individually,
/// to allow for correct round-tripping.
#[must_use]
pub fn bytes2wcstring(input: &[u8]) -> WString {
    fn append_escaped_str(output: &mut WString, input: &str) {
        for (i, c) in input.char_indices() {
            if fish_reserved_codepoint(c) {
                for byte in &input.as_bytes()[i..i + c.len_utf8()] {
                    output.push(encode_byte_to_char(*byte));
                }
            } else {
                output.push(c);
            }
        }
    }

    if input.is_empty() {
        return WString::new();
    }

    let mut result = WString::with_capacity(input.len());
    // Each chunk is the longest stretch of valid UTF-8, then the bytes of
    // one sequence that is none (at most 3; at the end of the input, the
    // start of a sequence it cuts off), which are kept one by one.
    for chunk in input.utf8_chunks() {
        append_escaped_str(&mut result, chunk.valid());
        for byte in chunk.invalid() {
            result.push(encode_byte_to_char(*byte));
        }
    }
    result
}

/// Use this rather than [`WString::from_str`] when the input could contain PUA bytes we use to
/// encode non-UTF-8 bytes. Otherwise, when decoding the resulting [`WString`], the PUA bytes in
/// the input would be converted to non-UTF-8 bytes.
#[must_use]
pub fn str2wcstring<S: AsRef<str>>(input: S) -> WString {
    bytes2wcstring(input.as_ref().as_bytes())
}

/// The Shell's text of an operating system's string -- a path, an
/// argument, an environment variable's value -- its bytes kept as
/// [`bytes2wcstring`] keeps them.
#[must_use]
pub fn osstr2wcstring<O: AsRef<OsStr>>(input: O) -> WString {
    bytes2wcstring(input.as_ref().as_bytes())
}

/// Finds `needle` in a `haystack` and returns the index of the first matching element, if any.
///
/// # Examples
///
/// ```
/// use atomos_aosh_widestring::subslice_position;
/// let haystack = b"ABC ABCDAB ABCDABCDABDE";
///
/// assert_eq!(subslice_position(haystack, b"ABCDABD"), Some(15));
/// assert_eq!(subslice_position(haystack, b"ABCDE"), None);
/// ```
#[must_use]
pub fn subslice_position<T: PartialEq>(
    haystack: impl AsRef<[T]>,
    needle: impl AsRef<[T]>,
) -> Option<usize> {
    let needle = needle.as_ref();
    if needle.is_empty() {
        return Some(0);
    }
    let haystack = haystack.as_ref();
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Helpers to convert things to widestring.
/// This is like `std::string::ToString`.
pub trait ToWString {
    /// The Shell's text of the value: a path's bytes kept as
    /// [`bytes2wcstring`] keeps them, a number in decimal.
    fn to_wstring(&self) -> WString;
}

impl ToWString for std::path::Path {
    fn to_wstring(&self) -> WString {
        bytes2wcstring(self.as_os_str().as_encoded_bytes())
    }
}

/// The decimal digits of `value`, after a minus where `negative`.
#[inline]
fn to_wstring_impl(mut value: u64, negative: bool) -> WString {
    // 20 digits max in u64: 18446744073709551616.
    let mut digits = [b'0'; 24];
    let mut count = 0;
    while value > 0 {
        // The low byte of a value below ten is the whole value.
        digits[count] = b'0' + (value % 10).to_le_bytes()[0];
        value /= 10;
        count += 1;
    }
    let count = count.max(1);
    let mut result = WString::with_capacity(count + usize::from(negative));
    if negative {
        result.push('-');
    }
    for &digit in digits[..count].iter().rev() {
        result.push(char::from(digit));
    }
    result
}

/// Implement `to_wstring()` for signed types, each of which an `i64` holds.
macro_rules! impl_to_wstring_signed {
    ($($t:ty), *) => {
        $(
        impl ToWString for $t {
            fn to_wstring(&self) -> WString {
                let value = i64::from(*self);
                to_wstring_impl(value.unsigned_abs(), value < 0)
            }
        }
    )*
    };
}
impl_to_wstring_signed!(i8, i16, i32, i64);

impl ToWString for isize {
    fn to_wstring(&self) -> WString {
        // A pointer is 64 bits wide on every target the Shell is built
        // for, so an `isize` is an `i64` there.
        let value = *self as i64;
        to_wstring_impl(value.unsigned_abs(), value < 0)
    }
}

/// Implement `to_wstring()` for unsigned types, each of which a `u64` holds.
macro_rules! impl_to_wstring_unsigned {
    ($($t:ty), *) => {
        $(
            impl ToWString for $t {
                fn to_wstring(&self) -> WString {
                    to_wstring_impl(u64::from(*self), false)
                }
            }
        )*
    };
}

impl_to_wstring_unsigned!(u8, u16, u32, u64);

impl ToWString for usize {
    fn to_wstring(&self) -> WString {
        // A pointer is 64 bits wide on every target the Shell is built
        // for, so a `usize` is a `u64` there.
        to_wstring_impl(*self as u64, false)
    }
}

impl ToWString for u128 {
    fn to_wstring(&self) -> WString {
        // Beyond 64 bits the standard library's digits are taken: fish cut
        // such a value to its low 64 bits.
        u64::try_from(*self).map_or_else(
            |_| WString::from_str(&self.to_string()),
            |value| to_wstring_impl(value, false),
        )
    }
}

/// A trait for a thing that can produce a double-ended, cloneable
/// iterator of chars.
/// Common implementations include `char`, `&str`, `&wstr`, `&WString`.
pub trait IntoCharIter {
    /// The iterator of the characters.
    type Iter: DoubleEndedIterator<Item = char> + Clone;
    /// The characters, from either end.
    fn chars(self) -> Self::Iter;
    /// Appends the characters to `out` at once, where they lie in memory as
    /// a slice of `char`s, and answers whether it did; a type whose
    /// characters must be decoded answers false and is appended character
    /// by character.
    fn extend_wstring(&self, _out: &mut WString) -> bool {
        false
    }
}

impl IntoCharIter for char {
    type Iter = std::iter::Once<char>;
    fn chars(self) -> Self::Iter {
        std::iter::once(self)
    }
}

impl<'a> IntoCharIter for &'a str {
    type Iter = std::str::Chars<'a>;
    fn chars(self) -> Self::Iter {
        str::chars(self)
    }
}

impl<'a> IntoCharIter for &'a String {
    type Iter = std::str::Chars<'a>;
    fn chars(self) -> Self::Iter {
        str::chars(self)
    }
}

impl<'a> IntoCharIter for &'a [char] {
    type Iter = iter::Copied<slice::Iter<'a, char>>;

    fn chars(self) -> Self::Iter {
        self.iter().copied()
    }
    fn extend_wstring(&self, out: &mut WString) -> bool {
        out.push_utfstr(wstr::from_char_slice(self));
        true
    }
}

impl<'a> IntoCharIter for &'a wstr {
    type Iter = CharsUtf32<'a>;
    fn chars(self) -> Self::Iter {
        wstr::chars(self)
    }
    fn extend_wstring(&self, out: &mut WString) -> bool {
        self.as_char_slice().extend_wstring(out)
    }
}

impl<'a> IntoCharIter for &'a WString {
    type Iter = CharsUtf32<'a>;
    fn chars(self) -> Self::Iter {
        wstr::chars(self)
    }
    fn extend_wstring(&self, out: &mut WString) -> bool {
        self.as_char_slice().extend_wstring(out)
    }
}

// Also support `str.chars()` itself.
impl IntoCharIter for std::str::Chars<'_> {
    type Iter = Self;
    fn chars(self) -> Self::Iter {
        self
    }
}

// Also support `wstr.chars()` itself.
impl IntoCharIter for CharsUtf32<'_> {
    type Iter = Self;
    fn chars(self) -> Self::Iter {
        self
    }
}

impl<'a: 'b, 'b> IntoCharIter for &'b std::borrow::Cow<'a, str> {
    type Iter = std::str::Chars<'b>;
    fn chars(self) -> Self::Iter {
        str::chars(self)
    }
}

impl<'a: 'b, 'b> IntoCharIter for &'b std::borrow::Cow<'a, wstr> {
    type Iter = CharsUtf32<'b>;
    fn chars(self) -> Self::Iter {
        wstr::chars(self)
    }
    fn extend_wstring(&self, out: &mut WString) -> bool {
        self.as_char_slice().extend_wstring(out)
    }
}

impl<A: DoubleEndedIterator<Item = char> + Clone, B: DoubleEndedIterator<Item = char> + Clone>
    IntoCharIter for std::iter::Chain<A, B>
{
    type Iter = std::iter::Chain<A, B>;
    fn chars(self) -> Self::Iter {
        self
    }
}

/// Return true if `prefix` is a prefix of `contents`.
fn iter_prefixes_iter<Prefix, Contents>(prefix: Prefix, mut contents: Contents) -> bool
where
    Prefix: Iterator,
    Contents: Iterator,
    Prefix::Item: PartialEq<Contents::Item>,
{
    for c1 in prefix {
        match contents.next() {
            Some(c2) if c1 == c2 => {}
            _ => return false,
        }
    }
    true
}

/// Iterator type for splitting a wide string on a char.
#[derive(Debug)]
pub struct WStrCharSplitIter<'a> {
    split: char,
    chars: Option<&'a [char]>,
}

impl<'a> Iterator for WStrCharSplitIter<'a> {
    type Item = &'a wstr;

    fn next(&mut self) -> Option<Self::Item> {
        let chars = self.chars?;
        if let Some(at) = chars.iter().position(|c| *c == self.split) {
            let (prefix, rest) = chars.split_at(at);
            self.chars = Some(&rest[1..]);
            Some(wstr::from_char_slice(prefix))
        } else {
            self.chars = None;
            Some(wstr::from_char_slice(chars))
        }
    }
}

/// Convenience functions for `WString` and `wstr`.
pub trait WExt {
    /// Access the chars of a `WString` or `wstr`.
    fn as_char_slice(&self) -> &[char];

    /// Return a char slice from a *char index*.
    /// This is different from Rust string slicing, which takes a byte index.
    fn slice_from(&self, start: usize) -> &wstr {
        let chars = self.as_char_slice();
        wstr::from_char_slice(&chars[start..])
    }

    /// Return a char slice up to a *char index*.
    /// This is different from Rust string slicing, which takes a byte index.
    fn slice_to(&self, end: usize) -> &wstr {
        let chars = self.as_char_slice();
        wstr::from_char_slice(&chars[..end])
    }

    /// Return the number of chars.
    /// This is different from Rust string len, which returns the number of bytes.
    fn char_count(&self) -> usize {
        self.as_char_slice().len()
    }

    /// Return the char at an index.
    /// If the index is equal to the length, return '\0'.
    /// If the index exceeds the length, then panic.
    fn char_at(&self, index: usize) -> char {
        let chars = self.as_char_slice();
        if index == chars.len() {
            '\0'
        } else {
            chars[index]
        }
    }

    /// Return the char at an index.
    /// If the index is equal to the length, return '\0'.
    /// If the index exceeds the length, return None.
    fn try_char_at(&self, index: usize) -> Option<char> {
        let chars = self.as_char_slice();
        match index {
            _ if index == chars.len() => Some('\0'),
            _ if index > chars.len() => None,
            _ => Some(chars[index]),
        }
    }

    /// Return an iterator over substrings, split by a given char.
    /// The split char is not included in the substrings.
    fn split(&self, c: char) -> WStrCharSplitIter<'_> {
        WStrCharSplitIter {
            split: c,
            chars: Some(self.as_char_slice()),
        }
    }

    /// The text before the *char index* `pos` and the text from it on.
    fn split_once(&self, pos: usize) -> (&wstr, &wstr) {
        (self.slice_to(pos), self.slice_from(pos))
    }

    /// Returns the index of the first match against the provided substring or `None`.
    fn find(&self, search: impl AsRef<[char]>) -> Option<usize> {
        subslice_position(self.as_char_slice(), search.as_ref())
    }

    /// Replaces all matches of a pattern with another string.
    fn replace(&self, from: impl AsRef<[char]>, to: &wstr) -> WString {
        let from = from.as_ref();
        let mut s = self.as_char_slice().to_vec();
        let mut offset = 0;
        while let Some(relpos) = subslice_position(&s[offset..], from) {
            offset += relpos;
            s.splice(offset..(offset + from.len()), to.chars());
            offset += to.len();
        }
        WString::from_chars(s)
    }

    /// Return the index of the first occurrence of the given char, or None.
    fn find_char(&self, c: char) -> Option<usize> {
        self.as_char_slice().iter().position(|&x| x == c)
    }

    /// Whether `c` is one of the chars.
    fn contains(&self, c: char) -> bool {
        self.as_char_slice().contains(&c)
    }

    /// Return whether we start with a given Prefix.
    /// The Prefix can be a `char`, a `&str`, a `&wstr`, or a `&WString`.
    fn starts_with<Prefix: IntoCharIter>(&self, prefix: Prefix) -> bool {
        iter_prefixes_iter(prefix.chars(), self.as_char_slice().iter().copied())
    }

    /// The text after `prefix`, where it starts with `prefix`; none
    /// otherwise.
    fn strip_prefix<Prefix: IntoCharIter>(&self, prefix: Prefix) -> Option<&wstr> {
        let iter = prefix.chars();
        let prefix_len = iter.clone().count();
        iter_prefixes_iter(iter, self.as_char_slice().iter().copied())
            .then(|| self.slice_from(prefix_len))
    }

    /// Return whether we end with a given Suffix.
    /// The Suffix can be a `char`, a `&str`, a `&wstr`, or a `&WString`.
    fn ends_with<Suffix: IntoCharIter>(&self, suffix: Suffix) -> bool {
        iter_prefixes_iter(
            suffix.chars().rev(),
            self.as_char_slice().iter().copied().rev(),
        )
    }

    /// The text without the `pat` chars it starts and ends with.
    fn trim_matches(&self, pat: char) -> &wstr {
        let slice = self.as_char_slice();
        let leading_count = slice.chars().take_while(|&c| c == pat).count();
        let trailing_count = slice.chars().rev().take_while(|&c| c == pat).count();
        if leading_count == slice.len() {
            return L!("");
        }
        let slice = self.slice_from(leading_count);
        slice.slice_to(slice.len() - trailing_count)
    }
}

impl WExt for WString {
    fn as_char_slice(&self) -> &[char] {
        self.as_utfstr().as_char_slice()
    }
}

impl WExt for wstr {
    fn as_char_slice(&self) -> &[char] {
        wstr::as_char_slice(self)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    use atomos_aosh_util::{RngExt as _, SmallRng, property};

    use super::{
        ENCODE_DIRECT_BASE, ENCODE_DIRECT_END, EXPAND_RESERVED_BASE, IntoCharIter, L,
        RESERVED_CHAR_BASE, SPECIAL_KEY_ENCODE_BASE, ToWString, WExt, WString, bytes2wcstring,
        char_offset, decode_byte_from_char, decode_with_replacement, decoded_width,
        encode_byte_to_char, fish_reserved_codepoint, osstr2wcstring, str2bytes_callback,
        str2wcstring, subslice_position, wcs2bytes, wcs2osstring, wcs2zstring, wstr,
    };

    /// Verifies: REQ-SHELL-457. Technique: boundary values (0, 1, the
    /// extremes of each width) and a sequence of powers of -3. Oracle:
    /// specification (the standard library's decimal `Display`).
    #[test]
    fn an_integer_is_written_as_its_decimal_digits_and_sign() {
        assert_eq!(0_u64.to_wstring(), "0");
        assert_eq!(1_u64.to_wstring(), "1");
        assert_eq!(0_i64.to_wstring(), "0");
        assert_eq!(1_i64.to_wstring(), "1");
        assert_eq!((-1_i64).to_wstring(), "-1");
        assert_eq!((-5_i64).to_wstring(), "-5");
        let mut value: i64 = 1;
        loop {
            assert_eq!(value.to_wstring(), value.to_string());
            let Some(next) = value.checked_mul(-3) else {
                break;
            };
            value = next;
        }
        assert_eq!(u64::MAX.to_wstring(), "18446744073709551615");
        assert_eq!(i64::MIN.to_wstring(), "-9223372036854775808");
        assert_eq!(i64::MAX.to_wstring(), "9223372036854775807");
        assert_eq!(i8::MIN.to_wstring(), "-128");
        assert_eq!(i16::MIN.to_wstring(), "-32768");
        assert_eq!(i32::MIN.to_wstring(), "-2147483648");
        assert_eq!(isize::MIN.to_wstring(), isize::MIN.to_string());
        assert_eq!(u8::MAX.to_wstring(), "255");
        assert_eq!(u16::MAX.to_wstring(), "65535");
        assert_eq!(u32::MAX.to_wstring(), "4294967295");
        assert_eq!(usize::MAX.to_wstring(), usize::MAX.to_string());
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary values (at and past the
    /// largest value of 64 bits). Oracle: specification (the standard
    /// library's decimal `Display` of a `u128`).
    #[test]
    fn an_integer_of_128_bits_is_written_whole() {
        assert_eq!(7_u128.to_wstring(), "7");
        assert_eq!(u128::from(u64::MAX).to_wstring(), "18446744073709551615");
        assert_eq!(
            (u128::from(u64::MAX) + 1).to_wstring(),
            "18446744073709551616"
        );
        assert_eq!(u128::MAX.to_wstring(), u128::MAX.to_string());
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (first, middle, absent,
    /// empty text). Oracle: invariant (the index of the first equal char).
    #[test]
    fn a_char_is_found_at_its_first_index() {
        assert_eq!(Some(0), L!("abc").find_char('a'));
        assert_eq!(Some(1), L!("abc").find_char('b'));
        assert_eq!(None, L!("abc").find_char('X'));
        assert_eq!(None, L!("").find_char('X'));
        assert!(L!("abc").contains('c') && !L!("abc").contains('d'));
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (each kind of prefix:
    /// empty, a char, a `str`, a `wstr`, the whole text, a longer one).
    /// Oracle: invariant (a prefix is the text's first chars).
    #[test]
    fn a_text_starts_with_each_of_its_prefixes_of_any_kind() {
        assert!(L!("").starts_with(L!("")));
        assert!(L!("abc").starts_with(L!("")));
        assert!(L!("abc").starts_with('a'));
        assert!(L!("abc").starts_with("ab"));
        assert!(L!("abc").starts_with(L!("ab")));
        assert!(L!("abc").starts_with(L!("abc")));
        assert!(!L!("abc").starts_with(L!("abcd")));
        assert!(!L!("abc").starts_with('b'));
        assert_eq!(L!("abc").strip_prefix("ab"), Some(L!("c")));
        assert_eq!(L!("abc").strip_prefix(&WString::from_str("b")), None);
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (each kind of suffix).
    /// Oracle: invariant (a suffix is the text's last chars).
    #[test]
    fn a_text_ends_with_each_of_its_suffixes_of_any_kind() {
        assert!(L!("").ends_with(L!("")));
        assert!(L!("abc").ends_with(L!("")));
        assert!(L!("abc").ends_with('c'));
        assert!(L!("abc").ends_with("bc"));
        assert!(L!("abc").ends_with(L!("bc")));
        assert!(L!("abc").ends_with(L!("abc")));
        assert!(!L!("abc").ends_with(L!("zabc")));
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (no separator, inner,
    /// leading, repeated and trailing ones). Oracle: invariant (the pieces
    /// joined by the separator give the text back; an empty piece stands
    /// between two separators).
    #[test]
    fn a_text_splits_on_a_char_into_every_piece_between() {
        fn split(text: &wstr, separator: char) -> Vec<&wstr> {
            text.split(separator).collect()
        }
        assert_eq!(split(L!(""), 'b'), &[""]);
        assert_eq!(split(L!("abc"), 'b'), &["a", "c"]);
        assert_eq!(split(L!("xxb"), 'x'), &["", "", "b"]);
        assert_eq!(split(L!("bxxxb"), 'x'), &["b", "", "", "b"]);
        assert_eq!(split(L!(""), 'x'), &[""]);
        assert_eq!(split(L!("foo,bar,baz"), ','), &["foo", "bar", "baz"]);
        assert_eq!(split(L!("foobar"), ','), &["foobar"]);
        assert_eq!(split(L!("1,2,3,4,5"), ','), &["1", "2", "3", "4", "5"]);
        assert_eq!(split(L!("1,2,3,4,5,"), ','), &["1", "2", "3", "4", "5", ""]);
        assert_eq!(
            split(L!("Hello\nworld\nRust"), '\n'),
            &["Hello", "world", "Rust"]
        );
        assert_eq!(L!("abcd").split_once(1), (L!("a"), L!("bcd")));
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (a needle at the
    /// start, inside, at the end, absent, longer than the text, of another
    /// case). Oracle: invariant (the first index where the needle's chars
    /// stand).
    #[test]
    fn a_needle_is_found_at_the_first_index_where_its_chars_stand() {
        let haystack = L!("hello world");
        assert_eq!(haystack.find(L!("hello")), Some(0));
        assert_eq!(haystack.find(L!("ello")), Some(1));
        assert_eq!(haystack.find(L!("world")), Some(6));
        assert_eq!(haystack.find(L!("worldz")), None);
        // A needle longer than the haystack.
        assert_eq!(L!("world").find(L!("hello world")), None);
        assert_eq!(L!("wOrld").find(L!("hello world")), None);
        assert_eq!(subslice_position(b"abc", b""), Some(0));
        assert_eq!(
            subslice_position(b"ABC ABCDAB ABCDABCDABDE", b"ABCDABD"),
            Some(15)
        );
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (a char at both ends,
    /// at one, only that char, none). Oracle: invariant (what remains has
    /// the char at neither end).
    #[test]
    fn a_char_is_trimmed_from_both_ends_alone() {
        assert_eq!(L!("|foo|").trim_matches('|'), L!("foo"));
        assert_eq!(L!("<foo|").trim_matches('|'), L!("<foo"));
        assert_eq!(L!("|foo>").trim_matches('|'), L!("foo>"));
        assert_eq!(L!("|||").trim_matches('|'), L!(""));
        assert_eq!(L!("foo").trim_matches('|'), L!("foo"));
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary values (the last index,
    /// the length, past it). Oracle: specification (the methods' documents:
    /// NUL at the length, nothing or a panic past it).
    #[test]
    fn a_char_index_reads_nul_at_the_end_and_nothing_past_it() {
        let text = L!("ab");
        assert_eq!(text.char_at(1), 'b');
        assert_eq!(text.char_at(2), '\0');
        assert_eq!(text.try_char_at(1), Some('b'));
        assert_eq!(text.try_char_at(2), Some('\0'));
        assert_eq!(text.try_char_at(3), None);
        assert_eq!(text.char_count(), 2);
        assert_eq!(text.slice_from(1), L!("b"));
        assert_eq!(text.slice_to(1), L!("a"));
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (a match at the start,
    /// several, none, a replacement longer than the match). Oracle:
    /// invariant (no match is left, and the text between the matches
    /// stays).
    #[test]
    fn every_match_is_replaced_and_nothing_between() {
        assert_eq!(L!("aXbXc").replace(L!("X"), L!("--")), "a--b--c");
        assert_eq!(L!("XX").replace(L!("X"), L!("XY")), "XYXY");
        assert_eq!(L!("abc").replace(L!("z"), L!("y")), "abc");
    }

    /// Verifies: REQ-SHELL-457. Technique: partition (each kind of text the
    /// trait takes). Oracle: invariant (every kind yields the same chars;
    /// a kind laid out as chars is appended at once).
    #[test]
    fn every_kind_of_text_yields_its_chars_from_both_ends() {
        let text = String::from("ab");
        let wide = WString::from_str("ab");
        let borrowed: std::borrow::Cow<'_, wstr> = std::borrow::Cow::Borrowed(L!("ab"));
        let narrow: std::borrow::Cow<'_, str> = std::borrow::Cow::Borrowed("ab");
        let expected = vec!['a', 'b'];
        assert_eq!('a'.chars().collect::<Vec<_>>(), vec!['a']);
        assert_eq!("ab".chars().collect::<Vec<_>>(), expected);
        assert_eq!(IntoCharIter::chars(&text).collect::<Vec<_>>(), expected);
        assert_eq!(
            IntoCharIter::chars(&wide).rev().collect::<Vec<_>>(),
            vec!['b', 'a']
        );
        assert_eq!(IntoCharIter::chars(&borrowed).collect::<Vec<_>>(), expected);
        assert_eq!(IntoCharIter::chars(&narrow).collect::<Vec<_>>(), expected);
        assert_eq!(
            IntoCharIter::chars(['a', 'b'].as_slice()).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            IntoCharIter::chars("a".chars().chain("b".chars())).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            IntoCharIter::chars(L!("ab").chars()).collect::<Vec<_>>(),
            expected
        );
        let mut out = WString::new();
        assert!(L!("ab").extend_wstring(&mut out));
        assert!((&wide).extend_wstring(&mut out));
        assert!((&borrowed).extend_wstring(&mut out));
        assert!(!"ab".extend_wstring(&mut out));
        assert_eq!(out, "ababab");
    }

    /// Verifies: REQ-SHELL-330. Technique: exhaustive over the 256 bytes.
    /// Oracle: invariant (each byte is kept as its own character of the
    /// private-use range and read back as itself; no other character is a
    /// byte).
    #[test]
    fn every_byte_is_kept_as_its_own_character_and_read_back() {
        for byte in 0..=u8::MAX {
            let kept = encode_byte_to_char(byte);
            assert!((ENCODE_DIRECT_BASE..ENCODE_DIRECT_END).contains(&kept));
            assert_eq!(decode_byte_from_char(kept), Some(byte));
            assert!(fish_reserved_codepoint(kept));
        }
        assert_eq!(decode_byte_from_char('a'), None);
        assert_eq!(decode_byte_from_char(ENCODE_DIRECT_END), None);
    }

    /// Verifies: REQ-SHELL-330. Technique: partition (valid UTF-8, a
    /// byte that is none, a cut-off sequence at the end, a character of the
    /// Shell's reserved ranges, empty input). Oracle: invariant (the bytes
    /// written back are the bytes read).
    #[test]
    fn bytes_read_into_text_are_written_back_as_the_same_bytes() {
        let inputs: [&[u8]; 6] = [
            b"",
            b"plain",
            b"caf\xe9 au lait",
            b"cut \xe2\x82",
            // U+F600, a character the Shell keeps bytes in, read from input.
            b"\xef\x98\x80",
            // U+FDD0, a non-character the Shell reserves.
            b"\xef\xb7\x90 and more",
        ];
        for input in inputs {
            let text = bytes2wcstring(input);
            assert_eq!(wcs2bytes(&text), input);
            let os = wcs2osstring(&text);
            assert_eq!(os.as_bytes(), input);
            assert_eq!(osstr2wcstring(OsStr::from_bytes(input)), text);
        }
        // A reserved character read from input is kept as its bytes, never as
        // itself.
        let reserved = bytes2wcstring(b"\xef\xb7\x90");
        assert_eq!(reserved.char_count(), 3);
        assert!(!reserved.contains(RESERVED_CHAR_BASE));
        assert_eq!(str2wcstring("plain"), "plain");
    }

    /// Verifies: REQ-SHELL-330. Technique: partition (empty, plain, a NUL
    /// inside, a kept byte). Oracle: specification (a C string ends at its
    /// first NUL; the method's document: truncated at the first).
    #[test]
    fn a_c_string_of_text_ends_at_its_first_nul() {
        assert_eq!(wcs2zstring(L!("")).as_bytes(), b"");
        assert_eq!(wcs2zstring(L!("abc")).as_bytes(), b"abc");
        assert_eq!(wcs2zstring(L!("ab\0cd\0")).as_bytes(), b"ab");
        let kept = bytes2wcstring(b"a\xff");
        assert_eq!(wcs2zstring(&kept).as_bytes(), b"a\xff");
    }

    /// Verifies: REQ-SHELL-145. Technique: partition (plain text, a kept
    /// byte, a kept private-use character, a cut-off encoding, read from
    /// either end). Oracle: specification (a byte that is no UTF-8 is drawn
    /// as U+FFFD, one column; a private-use character as itself).
    #[test]
    fn a_kept_byte_counts_as_a_replacement_character_and_a_kept_character_as_itself() {
        let byte = bytes2wcstring(b"a\xffb");
        assert_eq!(decoded_width(&byte), 3);
        // The decoded text is measured by atomos's one width: a wide
        // ideograph two, a combining mark none.
        assert_eq!(decoded_width(L!("\u{4e00}e\u{301}")), 3);
        assert_eq!(
            decode_with_replacement(&byte).collect::<String>(),
            "a\u{fffd}b"
        );
        // U+F600 read from input is kept as its three bytes, and decoded back
        // to itself from both ends.
        let private = bytes2wcstring(b"\xef\x98\x80");
        assert_eq!(private.char_count(), 3);
        assert_eq!(
            decode_with_replacement(&private).collect::<String>(),
            "\u{f600}"
        );
        assert_eq!(
            decode_with_replacement(&private).rev().collect::<String>(),
            "\u{f600}"
        );
        // A first byte of the encoding followed by none that completes it.
        for cut in [
            &b"\xef\x98"[..],
            b"\xef",
            b"\xefz",
            b"\xef\x98z",
            b"z\x98\x80",
        ] {
            let text = bytes2wcstring(cut);
            let forward: Vec<char> = decode_with_replacement(&text).collect();
            let mut backward: Vec<char> = decode_with_replacement(&text).rev().collect();
            backward.reverse();
            assert_eq!(forward, backward, "{cut:?}");
            assert_eq!(forward.len(), text.char_count(), "{cut:?}");
        }
        // The kept bytes of a character outside the range, from two texts joined, stay bytes
        // from either end.
        let joined: WString = bytes2wcstring(b"\xe2")
            .chars()
            .chain(bytes2wcstring(b"\x82\xac").chars())
            .collect();
        assert_eq!(
            bytes2wcstring(b"\xe2\x82\xac").chars().collect::<String>(),
            "\u{20ac}"
        );
        for read in [
            decode_with_replacement(&joined).collect::<Vec<char>>(),
            decode_with_replacement(&joined).rev().collect(),
        ] {
            assert_eq!(read, [char::REPLACEMENT_CHARACTER; 3]);
        }
        // Read from both ends at once: what one end read ahead the other gets.
        let mut both = decode_with_replacement(&private);
        assert_eq!(both.next(), Some('\u{f600}'));
        assert_eq!(both.next_back(), None);
    }

    /// Verifies: REQ-SHELL-330. Technique: boundary values (the ranges'
    /// first and last characters). Oracle: invariant (the Shell's reserved
    /// ranges: the non-characters it uses and the keys' and bytes' private
    /// use).
    #[test]
    fn only_the_shells_ranges_are_reserved() {
        assert!(fish_reserved_codepoint(RESERVED_CHAR_BASE));
        assert!(fish_reserved_codepoint(EXPAND_RESERVED_BASE));
        assert!(fish_reserved_codepoint(SPECIAL_KEY_ENCODE_BASE));
        assert!(!fish_reserved_codepoint(char_offset(
            SPECIAL_KEY_ENCODE_BASE,
            512
        )));
        assert!(!fish_reserved_codepoint('\u{FDCF}'));
        assert!(!fish_reserved_codepoint('a'));
    }

    /// A character the decoder may meet: plain text, a kept byte of any value
    /// (most often the three bytes of a private-use character's UTF-8 and
    /// the bytes around them), a private-use character of the Shell's own
    /// range, or one of the Shell's reserved characters.
    fn drawn_character(random: &mut SmallRng) -> char {
        let kept = |byte: u8| encode_byte_to_char(byte);
        match random.random_range(0..8) {
            0 => char::from(random.random_range(b' '..=b'~')),
            1 => kept(0xef),
            2 => kept(random.random_range(0x98..=0x9c)),
            3 => kept(random.random_range(0x80..=0xbf)),
            4 => kept(random.random()),
            5 => char_offset(SPECIAL_KEY_ENCODE_BASE, random.random_range(0..256)),
            6 => char_offset(RESERVED_CHAR_BASE, random.random_range(0..32)),
            _ => char::from_u32(random.random_range(0x80..0xd800)).unwrap_or('?'),
        }
    }

    /// A text of up to 12 characters, each [`drawn_character`].
    fn drawn_text(random: &mut SmallRng) -> WString {
        let length = random.random_range(0..=12);
        (0..length).map(|_| drawn_character(random)).collect()
    }

    /// Verifies: REQ-SHELL-145. Technique: property (texts of kept bytes,
    /// private-use and reserved characters in any order). Oracle: relation
    /// (the decoder reads the same characters from either end).
    #[test]
    fn the_decoder_reads_every_text_the_same_from_either_end() {
        property(
            "the_decoder_reads_every_text_the_same_from_either_end",
            drawn_text,
            |text| {
                let forward: Vec<char> = decode_with_replacement(text).collect();
                let mut backward: Vec<char> = decode_with_replacement(text).rev().collect();
                backward.reverse();
                agreeing("forward and backward", &forward, &backward)
            },
        );
    }

    /// Verifies: REQ-SHELL-330. Technique: property (byte strings of up to
    /// 16 bytes, most of them no UTF-8). Oracle: relation (bytes read into
    /// text are written back as the same bytes).
    #[test]
    fn every_byte_string_read_into_text_is_written_back_whole() {
        property(
            "every_byte_string_read_into_text_is_written_back_whole",
            |random| {
                let length = random.random_range(0..=16);
                (0..length)
                    .map(|_| match random.random_range(0..4) {
                        0 => 0xef,
                        1 => random.random_range(0x80..=0xbf),
                        _ => random.random(),
                    })
                    .collect::<Vec<u8>>()
            },
            |bytes| {
                let written = wcs2bytes(&bytes2wcstring(bytes));
                agreeing("written back and read", &written, bytes)
            },
        );
    }

    /// Whether the two readings `left` and `right` of one value agree: the
    /// property tests' verdict, which names both where they differ.
    fn agreeing<T: PartialEq + std::fmt::Debug>(
        what: &str,
        left: &T,
        right: &T,
    ) -> Result<(), String> {
        if left == right {
            Ok(())
        } else {
            Err(format!("{what} differ: {left:?} and {right:?}"))
        }
    }

    /// Verifies: REQ-SHELL-334. Technique: partition (two readings equal
    /// and apart). Oracle: the lead's ruling 3 of 2026-12-29 (a refused case
    /// says what it found).
    #[test]
    fn a_property_verdict_names_both_readings_where_they_differ() {
        assert_eq!(agreeing("both", &1, &1), Ok(()));
        assert_eq!(
            agreeing("both", &1, &2),
            Err("both differ: 1 and 2".to_owned())
        );
    }

    /// Verifies: REQ-SHELL-330. Technique: partition (a callback that stops
    /// at the first character, one that takes all). Oracle: specification
    /// (the callback's contract: a `false` ends the walk, which answers
    /// `false`).
    #[test]
    fn the_byte_walk_ends_where_its_callback_says_stop() {
        let mut seen = Vec::new();
        let finished = str2bytes_callback(L!("ab"), |bytes| {
            seen.extend_from_slice(bytes);
            false
        });
        assert!(!finished);
        assert_eq!(seen, b"a");
        assert!(str2bytes_callback("ab", |_| true));
        // The text's own character iterator is a text to walk too.
        assert_eq!(wcs2bytes(L!("ab").chars()), b"ab");
        assert_eq!(wcs2bytes("ab".chars()), b"ab");
    }

    /// Verifies: REQ-SHELL-145. Technique: state transition (read from the
    /// back first, then from the front). Oracle: relation (what one end read
    /// ahead and kept, the other end reads: each kept byte once).
    #[test]
    fn what_the_back_read_ahead_the_front_reads_next() {
        let text = bytes2wcstring(b"\xef\x98");
        let mut both = decode_with_replacement(&text);
        assert_eq!(both.next_back(), Some(char::REPLACEMENT_CHARACTER));
        assert_eq!(both.next(), Some(char::REPLACEMENT_CHARACTER));
        assert_eq!(both.next(), None);
        assert_eq!(both.next_back(), None);
    }

    /// Verifies: REQ-SHELL-330. Technique: boundary (the last character
    /// below the surrogates and one past it). Oracle: specification (Rust's
    /// `char`: a surrogate is no character).
    #[test]
    #[should_panic(expected = "not a valid char")]
    fn an_offset_into_the_surrogates_is_refused() {
        let base = std::hint::black_box('\u{d7fe}');
        assert_eq!(char_offset(base, 1), '\u{d7ff}');
        let _ = char_offset(base, 2);
    }

    /// Verifies: REQ-SHELL-330. Technique: partition (a path of text and
    /// one of a byte that is no UTF-8). Oracle: relation (a path's text keeps
    /// its bytes as [`bytes2wcstring`] keeps them).
    #[test]
    fn a_paths_text_keeps_its_bytes() {
        let path = std::path::Path::new(OsStr::from_bytes(b"/tmp/caf\xff"));
        assert_eq!(path.to_wstring(), bytes2wcstring(b"/tmp/caf\xff"));
        assert_eq!(wcs2bytes(&path.to_wstring()), b"/tmp/caf\xff");
    }
}
