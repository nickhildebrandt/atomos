// SPDX-License-Identifier: Apache-2.0

//! The firmware's signature databases (UEFI 2.10, section 32.4.1): `PK`,
//! `KEK`, `db` and `dbx` each hold a run of `EFI_SIGNATURE_LIST`s, one
//! after the other -- the type of the list's signatures, a GUID; the list's
//! size; the size of its header; the size of each signature; the header;
//! then the signatures, each its owner's GUID and its data. A list of
//! [`X509`] holds a certificate in DER a signature.
//!
//! What `atomos install --beside` reads, before it writes a boot entry into
//! the firmware of the machine it runs on (decision 0061): `db`, the
//! certificates whose keys the firmware believes under Secure Boot, which
//! hold the project's db certificate or start nothing atomos signed. A list
//! read is written back as the very bytes it was read from ([`bytes`]).

use crate::gpt::Guid;

/// The variable the database of allowed signatures is kept in.
pub const DATABASE: &str = "db";

/// `EFI_IMAGE_SECURITY_DATABASE_GUID`, the vendor of `db` and `dbx`, as
/// efivarfs writes it after a variable's name.
pub const DATABASE_VENDOR: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// `EFI_IMAGE_SECURITY_DATABASE_GUID` as a variable's data store and an
/// event log hold it: [`DATABASE_VENDOR`]'s GUID.
pub const IMAGE_SECURITY_DATABASE: Guid = Guid::stored([
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
]);

/// `EFI_GLOBAL_VARIABLE`, the vendor of `PK` and `KEK`, of `SecureBoot`
/// and of the boot order, as a variable's data store and an event log hold
/// it: [`crate::boot_order::VENDOR`]'s GUID.
pub const GLOBAL_VARIABLE: Guid = Guid::stored([
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
]);

/// `EFI_CERT_X509_GUID`: a list of certificates, each one X.509 in DER.
pub const X509: Guid = Guid::stored([
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
]);

/// `EFI_CERT_SHA256_GUID`: a list of SHA-256 digests, each an image's
/// Authenticode digest -- what `dbx` revokes a single image by, and what a
/// firmware's event log measures an image as (TCG PC Client Platform
/// Firmware Profile 1.06, section 3.3.3.1).
pub const SHA256: Guid = Guid::stored([
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
]);

/// How many bytes a list's fixed fields take: its type, and its three
/// sizes.
const FIXED: usize = 28;

/// How many bytes a signature's owner takes, before its data.
const OWNER: usize = 16;

/// One `EFI_SIGNATURE_LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// The type of its signatures: [`X509`], or a hash's.
    pub kind: Guid,
    /// The header its type gives it, as it was read: none for [`X509`].
    pub header: Vec<u8>,
    /// How many bytes each signature takes, its owner's among them.
    pub size: usize,
    /// Its signatures, each its owner and its data, each [`Self::size`]
    /// bytes.
    pub signatures: Vec<Signature>,
}

/// One signature of a [`List`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Who enrolled it.
    pub owner: Guid,
    /// The signature: for [`X509`], the certificate.
    pub data: Vec<u8>,
}

/// Why bytes are no run of signature lists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes are not signature lists as UEFI lays them out.
    #[error("not a UEFI signature database: at byte {at}, {what}")]
    Malformed {
        /// Where, from its start.
        at: usize,
        /// What is wrong there.
        what: &'static str,
    },
}

/// The signature lists `input` holds, first to last.
///
/// # Errors
///
/// [`Error::Malformed`] where a list is cut short, its sizes do not add up
/// to whole signatures of an owner and some data, or it runs past the end.
pub fn read(input: &[u8]) -> Result<Vec<List>, Error> {
    let malformed = |at: usize, what: &'static str| Error::Malformed { at, what };
    let mut lists = Vec::new();
    let mut at = 0;
    while at < input.len() {
        let fixed = input
            .get(at..at + FIXED)
            .ok_or(malformed(at, "a list is cut short of its sizes"))?;
        let size = |from: usize| {
            let mut field = [0u8; 4];
            field.copy_from_slice(&fixed[from..from + 4]);
            usize::try_from(u32::from_le_bytes(field)).unwrap_or(usize::MAX)
        };
        let mut kind = [0u8; 16];
        kind.copy_from_slice(&fixed[..16]);
        let (whole, header, each) = (size(16), size(20), size(24));
        let list = input
            .get(at..at.saturating_add(whole))
            .filter(|_| whole >= FIXED)
            .ok_or(malformed(at + 16, "a list's size runs past the end"))?;
        let signatures = list
            .get(FIXED..)
            .and_then(|after| after.get(header..))
            .ok_or(malformed(at + 20, "a list's header runs past the list"))?;
        if each < OWNER {
            return Err(malformed(at + 24, "a signature is smaller than its owner"));
        }
        if signatures.len() % each != 0 {
            return Err(malformed(
                at + 24,
                "a list's signatures are not whole signatures of their size",
            ));
        }
        lists.push(List {
            kind: Guid::stored(kind),
            header: list[FIXED..FIXED + header].to_vec(),
            size: each,
            signatures: signatures
                .chunks_exact(each)
                .map(|signature| {
                    let mut owner = [0u8; OWNER];
                    owner.copy_from_slice(&signature[..OWNER]);
                    Signature {
                        owner: Guid::stored(owner),
                        data: signature[OWNER..].to_vec(),
                    }
                })
                .collect(),
        });
        at += whole;
    }
    Ok(lists)
}

/// `lists` as a database variable holds them, each signature's size the
/// list's [`List::size`] -- as every list read has its signatures.
#[must_use]
pub fn bytes(lists: &[List]) -> Vec<u8> {
    let mut out = Vec::new();
    for list in lists {
        let each = list.size;
        let whole = FIXED + list.header.len() + each * list.signatures.len();
        let field = |size: usize| u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes();
        out.extend(list.kind.bytes());
        out.extend(field(whole));
        out.extend(field(list.header.len()));
        out.extend(field(each));
        out.extend(&list.header);
        for signature in &list.signatures {
            out.extend(signature.owner.bytes());
            out.extend(&signature.data);
        }
    }
    out
}

/// Every certificate `lists` hold, in DER: the data of each signature of
/// every list of [`X509`].
pub fn certificates(lists: &[List]) -> impl Iterator<Item = &[u8]> {
    lists
        .iter()
        .filter(|list| list.kind == X509)
        .flat_map(|list| list.signatures.iter().map(|signature| &signature.data[..]))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DATABASE_VENDOR, Error, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, Signature,
        X509, bytes, certificates, read,
    };
    use crate::boot_order;
    use crate::gpt::Guid;

    #[test]
    fn the_vendors_are_the_guids_efivarfs_writes() {
        // Oracle: UEFI 2.10, sections 3.3 and 32.6.1, the GUIDs as written,
        // which efivarfs puts after a variable's name.
        assert_eq!(IMAGE_SECURITY_DATABASE.written(), DATABASE_VENDOR);
        assert_eq!(GLOBAL_VARIABLE.written(), boot_order::VENDOR);
    }

    /// A db as firmware holds one: a certificate's list, then a list of two
    /// hashes.
    fn a_database() -> Vec<u8> {
        let mut db = X509.bytes().to_vec();
        db.extend((28u32 + 16 + 5).to_le_bytes());
        db.extend(0u32.to_le_bytes());
        db.extend((16u32 + 5).to_le_bytes());
        db.extend([7; 16]);
        db.extend(b"cert!");
        db.extend(SHA256.bytes());
        db.extend((28u32 + 2 * 48).to_le_bytes());
        db.extend(0u32.to_le_bytes());
        db.extend(48u32.to_le_bytes());
        db.extend([8; 16]);
        db.extend([1; 32]);
        db.extend([9; 16]);
        db.extend([2; 32]);
        db
    }

    /// Verifies: REQ-SIGN-74, REQ-SIGN-65. Technique: partition. Oracle: specification (UEFI
    /// 2.10's `EFI_SIGNATURE_LIST`).
    #[test]
    fn a_database_is_read_list_by_list_and_written_back_as_it_was() {
        let db = a_database();
        let lists = read(&db).expect("a database");
        assert_eq!(lists.len(), 2);
        assert_eq!(lists[0].kind, X509);
        assert_eq!(
            (lists[0].size, &lists[0].signatures[..]),
            (
                21,
                &[Signature {
                    owner: Guid::stored([7; 16]),
                    data: b"cert!".to_vec()
                }][..]
            )
        );
        assert_eq!(lists[1].signatures.len(), 2);
        assert_eq!(
            certificates(&lists).collect::<Vec<_>>(),
            [&b"cert!"[..]],
            "a hash is no certificate"
        );
        assert_eq!(bytes(&lists), db);
        assert_eq!(read(b""), Ok(Vec::new()), "an empty database");
    }

    /// Verifies: REQ-SIGN-74. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn what_is_no_database_is_refused_saying_where() {
        let db = a_database();
        let refused = |bytes: &[u8]| match read(bytes) {
            Err(Error::Malformed { at, what }) => (at, what),
            Ok(lists) => panic!("read: {lists:?}"),
        };
        assert_eq!(refused(&db[..20]), (0, "a list is cut short of its sizes"));
        assert_eq!(refused(&db[..40]), (16, "a list's size runs past the end"));
        let mut small = db.clone();
        small[16..20].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(refused(&small), (16, "a list's size runs past the end"));
        let mut header = db.clone();
        header[20..24].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(refused(&header), (20, "a list's header runs past the list"));
        let mut tiny = db.clone();
        tiny[24..28].copy_from_slice(&15u32.to_le_bytes());
        assert_eq!(
            refused(&tiny),
            (24, "a signature is smaller than its owner")
        );
        let mut ragged = db;
        ragged[24..28].copy_from_slice(&20u32.to_le_bytes());
        assert_eq!(
            refused(&ragged),
            (
                24,
                "a list's signatures are not whole signatures of their size"
            )
        );
        assert!(
            Error::Malformed {
                at: 3,
                what: "a list is cut short of its sizes"
            }
            .to_string()
            .starts_with("not a UEFI signature database: at byte 3")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SIGN-74. Technique: property. Oracle: relation (a round trip).
        #[test]
        fn lists_written_are_read_back_as_they_were(
            lists in proptest::collection::vec(
                (
                    any::<[u8; 16]>(),
                    proptest::collection::vec(any::<u8>(), 0..8),
                    0usize..40,
                    proptest::collection::vec(any::<[u8; 16]>(), 0..4),
                ),
                0..4,
            ),
        ) {
            let lists: Vec<List> = lists
                .into_iter()
                .map(|(kind, header, size, owners)| List {
                    kind: Guid::stored(kind),
                    header,
                    size: 16 + size,
                    signatures: owners
                        .into_iter()
                        .enumerate()
                        .map(|(n, owner)| Signature {
                            owner: Guid::stored(owner),
                            data: vec![u8::try_from(n).unwrap_or(0); size],
                        })
                        .collect(),
                })
                .collect();
            let written = bytes(&lists);
            prop_assert_eq!(read(&written).expect("what was written reads"), lists);
        }

        /// Verifies: REQ-SIGN-74. Technique: property. Oracle: relation (a round trip).
        #[test]
        fn whatever_is_read_is_written_back_as_it_was(input in proptest::collection::vec(any::<u8>(), 0..160)) {
            if let Ok(lists) = read(&input) {
                prop_assert_eq!(bytes(&lists), input);
            }
        }
    }
}
