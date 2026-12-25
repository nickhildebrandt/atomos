// SPDX-License-Identifier: Apache-2.0

//! A key revocation list, as OpenSSH's `PROTOCOL.krl` writes it down:
//!
//! ```text
//! uint64  0x5353484b524c0a00     "SSHKRL\n\0"
//! uint32  1                      the format's version
//! uint64  krl_version
//! uint64  generated_date
//! uint64  flags                  none
//! string  reserved
//! string  comment
//! byte    2                      a section of keys revoked by the key itself
//! string  section                a string for each key's blob
//! ```
//!
//! A key revoked by its blob is revoked with every certificate of it:
//! OpenSSH holds a certificate to the list by the key it certifies as well
//! (`krl.c`, `ssh_krl_check_key`, which drops the certificate first). So
//! the list names keys, never serials: a machine's host key revoked is the
//! machine refused, whichever certificate it shows.

use atomos_cryptography::ssh::wire::{Bounded, Writer};

use super::Error;
use crate::administrator::PublicKey;

/// The list's first eight bytes.
const MAGIC: u64 = 0x5353_484b_524c_0a00;

/// The version of the format.
const FORMAT: u32 = 1;

/// The section of keys revoked by their blob (`KRL_SECTION_EXPLICIT_KEY`).
const EXPLICIT_KEY: u8 = 2;

/// The list revoking each of `revoked`, said by `comment`: each key once,
/// in the order of its blob, so that one set of keys is one list, byte for
/// byte, whatever order it was given in -- and an image that carries it is
/// built again the same. Its version is the number of keys it revokes and
/// its date none: nothing in OpenSSH compares either, and a date would make
/// two builds of one image differ.
///
/// # Errors
///
/// [`Error::TooLong`] where the comment, or the keys together, are longer
/// than SSH's wire encoding holds.
pub fn revocation_list(revoked: &[PublicKey], comment: &str) -> Result<Vec<u8>, Error> {
    let mut blobs: Vec<Vec<u8>> = revoked.iter().map(PublicKey::blob).collect();
    blobs.sort();
    blobs.dedup();
    let mut out = Vec::with_capacity(64 + blobs.len() * 55);
    let mut writer = Writer::new(&mut out);
    writer
        .uint64(MAGIC)
        .uint32(FORMAT)
        // A count of a usize, which no target of Rust's makes wider than a
        // u64: the conversion cannot lose a bit.
        .uint64(blobs.len() as u64)
        .uint64(0)
        .uint64(0)
        .string(b"")
        .string(Bounded::new("comment", comment.as_bytes())?);
    if !blobs.is_empty() {
        let mut section = Vec::with_capacity(blobs.len() * 55);
        for blob in &blobs {
            Writer::new(&mut section).string(Bounded::new("revoked key", blob)?);
        }
        writer
            .byte(EXPLICIT_KEY)
            .string(Bounded::new("section of revoked keys", &section)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::revocation_list;
    use crate::ssh::HostAuthority;

    fn a_key() -> crate::administrator::PublicKey {
        HostAuthority::made()
            .and_then(|key| key.public())
            .expect("a key")
    }

    /// Verifies: REQ-VAULT-224. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_list_is_the_header_alone() {
        let list = revocation_list(&[], "office").expect("a list");
        let mut expected = b"SSHKRL\n\0".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&[0; 8]);
        expected.extend_from_slice(&[0; 8]);
        expected.extend_from_slice(&[0; 8]);
        expected.extend_from_slice(&[0; 4]);
        expected.extend_from_slice(&[0, 0, 0, 6]);
        expected.extend_from_slice(b"office");
        assert_eq!(list, expected);
    }

    /// Verifies: REQ-VAULT-224. Technique: partition. Oracle: specification.
    #[test]
    fn each_key_is_listed_once_by_its_blob_in_one_order_whatever_the_order_given() {
        let (first, second) = (a_key(), a_key());
        let list =
            revocation_list(&[first.clone(), second.clone(), first.clone()], "").expect("a list");
        assert_eq!(
            list,
            revocation_list(&[second.clone(), first.clone()], "").expect("a list"),
            "one set of keys is one list"
        );
        let header = 8 + 4 + 8 + 8 + 8 + 4 + 4;
        assert_eq!(&list[20..28], &[0, 0, 0, 0, 0, 0, 0, 0], "no date");
        assert_eq!(&list[12..20], &2u64.to_be_bytes(), "two keys");
        assert_eq!(list[header], 2, "the section of explicit keys");
        let mut blobs = [first.blob(), second.blob()];
        blobs.sort();
        let mut section = Vec::new();
        for blob in &blobs {
            section.extend_from_slice(&u32::try_from(blob.len()).expect("short").to_be_bytes());
            section.extend_from_slice(blob);
        }
        assert_eq!(
            &list[header + 1..header + 5],
            &u32::try_from(section.len()).expect("short").to_be_bytes()
        );
        assert_eq!(&list[header + 5..], &section[..]);
    }
}
