// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! One block of RFC 7468's textual encoding -- its label and the bytes it
//! carries -- through OpenSSL's generic `PEM_write_bio` and `PEM_read_bio`:
//! for a structure OpenSSL has no type of, such as RFC 10073's composite
//! public key, whose `SubjectPublicKeyInfo` OpenSSL 3.5 cannot read as a
//! key. A structure OpenSSL has a type of is written and read by that
//! type's own functions (`PEM_write_bio_PUBKEY`, `PEM_read_bio_X509`).
//!
//! A block is read only as the label its caller expects: a block of
//! another label, or one with header lines, is refused before atomos
//! copies a byte it decoded, and OpenSSL's buffer of the decoded bytes is
//! wiped (`OPENSSL_cleanse`) before it is freed, whatever they were. The
//! text itself is the caller's, and OpenSSL's buffer of its lines is freed
//! unwiped: a caller that may be handed a secret by mistake keeps its text
//! where it is wiped.

use core::ffi::{c_char, c_uchar, c_void};
use std::ffi::{CStr, c_long};
use std::ptr;

use crate::cvt;
use crate::error::{ErrorStack, Refusal};
use crate::raw::bio::{MemBio, MemBioSlice};
use crate::raw::sys as ffi;
use crate::raw::util;

atomos_error::error! {
    /// Why a text gave no block of the label asked for.
    #[derive(Debug, Clone)]
    pub enum Undecoded {
        /// No block OpenSSL reads: no first line, no last line of the same
        /// label, or base64 OpenSSL does not read.
        #[error("no PEM block")]
        Unread(#[source] ErrorStack),
        /// A block of another label, whose bytes were not read.
        #[error("a PEM block labelled {label:?}, not the label asked for")]
        Label {
            /// Its label.
            label: String,
        },
        /// A block with RFC 1421's header lines (`Proc-Type`, `DEK-Info`),
        /// which no block RFC 7468 describes has; its bytes were not read.
        #[error("a PEM block with header lines")]
        Header,
    }
}

/// The label, the header and the bytes `PEM_read_bio` allocates for its
/// caller: the bytes wiped, then all three freed with `OPENSSL_free`, when
/// they go.
struct Allocated {
    label: *mut c_char,
    header: *mut c_char,
    data: *mut c_uchar,
    length: usize,
}

impl Allocated {
    /// `data`'s `length` bytes overwritten with zeros, by the call the
    /// compiler does not remove.
    fn wipe(&mut self) {
        if !self.data.is_null() {
            // SAFETY: OS-6: `data` holds `length` bytes OpenSSL allocated
            // for this owner, live until `drop` frees them.
            unsafe { ffi::OPENSSL_cleanse(self.data.cast(), self.length) };
        }
    }

    /// The bytes, borrowed for as long as this owner lives.
    fn bytes(&self) -> &[u8] {
        if self.data.is_null() {
            return &[];
        }
        // SAFETY: OS-6: OpenSSL holds `length` bytes at `data`, which live
        // until `drop` frees them.
        unsafe { util::from_raw_parts(self.data.cast_const(), self.length) }
    }
}

impl Drop for Allocated {
    fn drop(&mut self) {
        self.wipe();
        for buffer in [
            self.label.cast::<c_void>(),
            self.header.cast(),
            self.data.cast(),
        ] {
            // SAFETY: OS-5: each buffer is one `PEM_read_bio` allocated for
            // this owner alone, or null, which `OPENSSL_free` takes; each is
            // freed once, here, and nothing of it is read after.
            unsafe { ffi::OPENSSL_free(buffer) };
        }
    }
}

/// The text of a C string OpenSSL allocated, copied: empty where the
/// pointer is null, which `PEM_read_bio` never answers with success but a
/// caller is not to read as a string.
///
/// # Safety
///
/// `text` is null, or a string ending in a NUL that lives for the call
/// (OS-7).
// SAFETY: OS-7: the caller's contract.
unsafe fn copied(text: *const c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: OS-7: the caller's contract, for a pointer that is not null.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// `PEM_write_bio()` (`openssl/pem.h`): `bytes` as one block labelled
/// `label`, with no header lines: the first line `-----BEGIN <label>-----`,
/// the base64 in lines of 64 characters, the last line
/// `-----END <label>-----`, each line ended by a line feed.
///
/// # Errors
///
/// Where OpenSSL cannot write it, or `bytes` are none: `PEM_write_bio`
/// answers the base64 it wrote, so that none written is no answer it can be
/// told from a failure by.
#[doc(alias = "PEM_write_bio")]
pub fn encode(label: &CStr, bytes: &[u8]) -> Result<String, ErrorStack> {
    if bytes.is_empty() {
        return Err(ErrorStack::refused(Refusal::Malformed(
            "a PEM block of no bytes",
        )));
    }
    // A slice holds at most `isize::MAX` bytes, which a C `long` counts on
    // the 64-bit Linux atomos runs on (LP64): the conversion loses nothing.
    #[expect(
        clippy::cast_possible_wrap,
        reason = "a slice's length is at most isize::MAX, a C long's range on LP64"
    )]
    let length = bytes.len() as c_long;
    let bio = MemBio::new()?;
    // SAFETY: OS-3: the BIO is live, owned above. OS-7: the label and the
    // empty header are C strings. OS-6: OpenSSL reads `length` bytes, the
    // slice's own length; it answers the bytes it wrote, or 0 for none.
    cvt(unsafe {
        ffi::PEM_write_bio(
            bio.as_ptr(),
            label.as_ptr(),
            c"".as_ptr(),
            bytes.as_ptr(),
            length,
        )
    })?;
    // OpenSSL writes the label it was given, base64's alphabet and line
    // feeds; a label that is not UTF-8 is a caller's, and said as it reads.
    Ok(String::from_utf8_lossy(bio.bytes()).into_owned())
}

/// The first block of `text`, as OpenSSL reads it and allocates it.
fn read(text: &[u8]) -> Result<Allocated, ErrorStack> {
    let bio = MemBioSlice::new(text)?;
    let mut label: *mut c_char = ptr::null_mut();
    let mut header: *mut c_char = ptr::null_mut();
    let mut data: *mut c_uchar = ptr::null_mut();
    let mut length: c_long = 0;
    // SAFETY: OS-3: the BIO is live, over `text`, for the call. OS-6:
    // OpenSSL sets each place to null first, then writes a pointer and a
    // length into it, allocating what they point to for the caller; on a
    // failure it frees what it allocated and sets the places to null again.
    let read = cvt(unsafe {
        ffi::PEM_read_bio(
            bio.as_ptr(),
            &raw mut label,
            &raw mut header,
            &raw mut data,
            &raw mut length,
        )
    });
    let allocated = Allocated {
        label,
        header,
        data,
        // A length OpenSSL answers is never negative; were it, nothing is
        // read or wiped.
        length: usize::try_from(length).unwrap_or(0),
    };
    read?;
    Ok(allocated)
}

/// `PEM_read_bio()` (`openssl/pem.h`): the bytes of the first block of
/// `text`, which is to be labelled `label` and have no header lines: lines
/// before it are skipped, as OpenSSL skips them, and what follows it is not
/// read.
///
/// # Errors
///
/// [`Undecoded::Unread`] where `text` holds no block OpenSSL reads,
/// [`Undecoded::Label`] for a block of another label and
/// [`Undecoded::Header`] for one with header lines; of these two, no byte
/// is copied.
#[doc(alias = "PEM_read_bio")]
pub fn decode(text: &[u8], label: &CStr) -> Result<Vec<u8>, Undecoded> {
    let allocated = read(text).map_err(Undecoded::Unread)?;
    // SAFETY: OS-7: OpenSSL ends the label it allocated in a NUL
    // (pem_lib.c copies it with its terminator); it lives until `allocated`
    // goes, after it is read.
    let read_label = unsafe { copied(allocated.label) };
    // SAFETY: OS-7: OpenSSL ends the header it allocated in a NUL, as the
    // label; it lives until `allocated` goes, after it is read.
    let header = unsafe { copied(allocated.header) };
    if read_label.as_bytes() != label.to_bytes() {
        return Err(Undecoded::Label { label: read_label });
    }
    if !header.is_empty() {
        return Err(Undecoded::Header);
    }
    Ok(allocated.bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::{Allocated, Undecoded, copied, decode, encode, read};
    use crate::error::Refusal;

    /// Verifies: OS-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_c_string_is_copied_and_no_string_is_the_empty_one() {
        // SAFETY: OS-7: a literal ending in its NUL.
        let text = unsafe { copied(c"PUBLIC KEY".as_ptr()) };
        // SAFETY: OS-7: null, which `copied` reads as no string.
        let none = unsafe { copied(std::ptr::null()) };
        assert_eq!(text, "PUBLIC KEY");
        assert_eq!(none, "");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_is_written_in_lines_of_64_and_read_back() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(c"PUBLIC KEY", &bytes).expect("written");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN PUBLIC KEY-----"));
        assert_eq!(lines.last(), Some(&"-----END PUBLIC KEY-----"));
        // 256 bytes are 344 characters of base64: five lines of 64, one of
        // 24, each ended by a line feed, and no header lines.
        let lengths: Vec<usize> = lines[1..lines.len() - 1]
            .iter()
            .map(|line| line.len())
            .collect();
        assert_eq!(lengths, [64, 64, 64, 64, 64, 24]);
        assert!(text.ends_with("-----\n"));
        assert_eq!(decode(text.as_bytes(), c"PUBLIC KEY").expect("read"), bytes);
    }

    /// Verifies: REQ-CRYPTO-268. Technique: syntax. Oracle: specification.
    #[test]
    fn a_block_is_read_with_the_text_around_it_skipped() {
        // RFC 7468 section 5.2's lax reading: text before and after the
        // block, and lines of other lengths, are taken.
        let text = b"a comment\n-----BEGIN CERTIFICATE REQUEST-----\nAAEC\nAwQF\n-----END CERTIFICATE REQUEST-----\ntrailing\n";
        assert_eq!(
            decode(text, c"CERTIFICATE REQUEST").expect("read"),
            [0, 1, 2, 3, 4, 5]
        );
    }

    /// Verifies: REQ-CRYPTO-275, REQ-CRYPTO-268. Technique: partition. Oracle: specification.
    #[test]
    fn a_block_of_another_label_or_with_header_lines_is_refused() {
        let private = b"-----BEGIN PRIVATE KEY-----\nAAEC\n-----END PRIVATE KEY-----\n";
        let refused = decode(private, c"PUBLIC KEY").expect_err("refused");
        assert!(
            matches!(&refused, Undecoded::Label { label } if label == "PRIVATE KEY"),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "a PEM block labelled \"PRIVATE KEY\", not the label asked for"
        );
        let headed = b"-----BEGIN THING-----\nProc-Type: 4,CRL\n\nAAEC\n-----END THING-----\n";
        let refused = decode(headed, c"THING").expect_err("refused");
        assert!(matches!(refused, Undecoded::Header), "{refused:?}");
        assert_eq!(refused.to_string(), "a PEM block with header lines");
    }

    /// Verifies: REQ-CRYPTO-274, OS-6. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_bytes_openssl_allocated_are_wiped_before_they_are_freed() {
        // What `drop` does before it frees: the bytes OpenSSL decoded are
        // zeros afterwards, read while they are still this owner's.
        let text = b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n";
        let mut allocated = read(text).expect("read");
        assert_eq!(allocated.bytes(), [1, 2, 3]);
        allocated.wipe();
        assert_eq!(allocated.bytes(), [0, 0, 0]);
    }

    /// Verifies: OS-5, OS-6. Technique: boundary. Oracle: invariant.
    #[test]
    fn an_owner_of_nothing_holds_no_bytes_and_wipes_and_frees_nothing() {
        // What a failed read leaves: every pointer null. Its bytes are none,
        // its wipe touches nothing, and its drop frees only nulls.
        let mut nothing = Allocated {
            label: std::ptr::null_mut(),
            header: std::ptr::null_mut(),
            data: std::ptr::null_mut(),
            length: 0,
        };
        assert_eq!(nothing.bytes(), b"");
        nothing.wipe();
        assert_eq!(nothing.bytes(), b"");
        drop(nothing);
    }

    /// Verifies: REQ-CRYPTO-275, REQ-CRYPTO-268. Technique: syntax. Oracle: specification.
    #[test]
    fn no_block_another_last_line_or_no_base64_is_refused() {
        for text in [
            &b""[..],
            b"no block at all\n",
            b"-----BEGIN THING-----\nAAEC\n",
            b"-----BEGIN THING-----\nAAEC\n-----END OTHER-----\n",
            b"-----BEGIN THING-----\n!!!!\n-----END THING-----\n",
        ] {
            let refused = decode(text, c"THING").expect_err("refused");
            assert!(
                matches!(refused, Undecoded::Unread(_)),
                "{}",
                String::from_utf8_lossy(text)
            );
            assert_eq!(refused.to_string(), "no PEM block");
            assert!(std::error::Error::source(&refused).is_some());
        }
    }

    /// Verifies: REQ-CRYPTO-275, REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn no_bytes_are_no_block_to_write() {
        let refused = encode(c"THING", b"").expect_err("refused");
        assert!(matches!(refused.refusal(), Some(Refusal::Malformed(_))));
        // One byte is a block of one line of four characters.
        let text = encode(c"THING", b"\0").expect("written");
        assert_eq!(text, "-----BEGIN THING-----\nAA==\n-----END THING-----\n");
        assert_eq!(decode(text.as_bytes(), c"THING").expect("read"), b"\0");
    }
}
