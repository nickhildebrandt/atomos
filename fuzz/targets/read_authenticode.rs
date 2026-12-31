// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SIGN-200, REQ-SIGN-52, REQ-SIGN-53. Technique: property. Oracle: invariant, relation.
//!
//! A signed image as the installer's signature check reads it (`atomos
//! install`, `Vouching::vouches_for`, of a file named on its command line):
//! `atomos_image::authenticode::signed`, the image read apart into what its
//! signature covers and the `SignedData` its certificate table holds, on
//! the headers the one PE reader reads (`read`); and an image read for
//! signing, `unsigned`. Whatever the bytes say -- a certificate table past
//! the end, inside the headers or off its quadword, a `WIN_CERTIFICATE`
//! longer than its table, padding that is not zeros, bytes after the
//! certificate, sections past the file or begun inside the headers (whose
//! checksum signing rewrites) -- each reading ends in an answer or
//! in an error, never in a panic; a signature read apart, laid into the
//! image it covers again, is the same file but for its checksum and reads
//! back as itself over the same bytes; and an image read for signing,
//! signed, reads back with its signature.
//!
//! Checksums: none: the optional header's `CheckSum` is read as a
//! number, never checked, and the signature's digest is not reckoned
//! when the image is read apart.

use atomos_boot_disk::pe;
use atomos_image::authenticode;

/// What a signature covers, in order and joined.
fn covered<'a>(ranges: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    ranges.flatten().copied().collect()
}

/// One run: the input read as a signed image, and as one to sign.
fn exercise(data: &[u8]) {
    let headers = pe::read(data);
    match authenticode::signed(data) {
        Ok((unsigned, signature)) => {
            let Ok(read) = &headers else {
                panic!("signed, and its headers refused");
            };
            assert!(signature.len() + 8 <= data.len());
            let before = covered(unsigned.covered());
            let again = unsigned.signed(signature).expect("no larger than it was");
            // Every byte accounted for: signed again, the same file but for
            // its checksum, which no signature covers.
            let checksum = read.optional_header.at + pe::CHECKSUM;
            assert_eq!(again.len(), data.len());
            assert_eq!(again[..checksum], data[..checksum]);
            assert_eq!(again[checksum + 4..], data[checksum + 4..]);
            let (apart, found) = authenticode::signed(&again).expect("signed again");
            assert_eq!(found, signature);
            assert_eq!(covered(apart.covered()), before);
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
    match authenticode::unsigned(data.to_vec()) {
        Ok(unsigned) => {
            assert!(headers.is_ok(), "signable, and its headers refused");
            let before = covered(unsigned.covered());
            let signed = unsigned.signed(b"a SignedData").expect("small");
            let (apart, found) = authenticode::signed(&signed).expect("signed");
            assert_eq!(found, b"a SignedData");
            assert_eq!(covered(apart.covered()), before);
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
