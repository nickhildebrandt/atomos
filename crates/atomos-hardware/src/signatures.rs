// SPDX-License-Identifier: Apache-2.0

//! The Secure Boot signature databases as the firmware keeps them -- the
//! variables `PK`, `KEK`, `db` and `dbx`, each a run of signature lists
//! (UEFI 2.10, 32.4.1, `EFI_SIGNATURE_LIST`) -- and which of Microsoft's
//! certificate authorities they hold, by generation.
//!
//! Microsoft's certificates of 2011 expire in 2026 (the KEK CA and the
//! third-party UEFI CA in June, the Windows Production PCA in October);
//! those of 2023 replace them. atomos boots under the project's own keys,
//! so the expiry stops no atomos machine, but it matters to one that boots
//! another system beside it and to the option ROMs a card's firmware
//! brings, and a fleet's view says which machines carry which generation
//! (fleet-management-complete §4.10). Each authority is known by the
//! SHA-256 of its certificate, never by the name it gives itself, which
//! anybody can write into a certificate of their own.
//!
//! [`read`] takes any bytes, and the fuzz target `read_hardware_parts`
//! holds it to that.

use atomos_uuid::Uuid;

/// One signature of a list: its kind, the GUID of its owner, and its data
/// -- a certificate in DER, or a SHA-256 digest of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    /// What it is.
    pub kind: Kind,
    /// The GUID of the agent that added it, as the firmware stores it.
    pub owner: [u8; 16],
    /// Its data.
    pub data: &'a [u8],
}

/// What kind of signature a list holds, by the GUID of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `EFI_CERT_X509_GUID`: a certificate in DER.
    Certificate,
    /// `EFI_CERT_SHA256_GUID`: the SHA-256 digest of an image.
    Digest,
    /// Any other type -- a digest of a certificate's to-be-signed part, an
    /// RSA key -- by its GUID as the firmware stores it.
    Other([u8; 16]),
}

/// `EFI_CERT_X509_GUID`, `a5c059a1-94e4-4aa7-87b5-ab155c2bf072`, as it is
/// stored: its first three fields little-endian, by the one UUID's
/// conversion.
pub(crate) const CERTIFICATE: [u8; 16] = Uuid::from_bytes([
    0xa5, 0xc0, 0x59, 0xa1, 0x94, 0xe4, 0x4a, 0xa7, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
])
.gpt_bytes();

/// `EFI_CERT_SHA256_GUID`, `c1c41626-504c-4092-aca9-41f936934328`, as it is
/// stored.
pub(crate) const DIGEST: [u8; 16] = Uuid::from_bytes([
    0xc1, 0xc4, 0x16, 0x26, 0x50, 0x4c, 0x40, 0x92, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
])
.gpt_bytes();

/// A list's header: its type, its size, its header's size and each
/// signature's size.
const HEADER: usize = 28;

/// A signature's owner, before its data.
const OWNER: usize = 16;

/// Why a variable's data is no run of signature lists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A list at this offset is shorter than its header, longer than what
    /// is left, or not whole signatures of its signature's size after its
    /// own header -- or a list of digests whose signatures are not a
    /// SHA-256 digest each.
    #[error("the signature list at byte {at} does not hold whole signatures within the variable")]
    List {
        /// Where it starts.
        at: usize,
    },
}

/// The signatures of `data`, a signature database's variable without its
/// four bytes of attributes, in the order they are stored.
///
/// # Errors
///
/// [`Error::List`] for the first list that is not whole.
pub fn read(data: &[u8]) -> Result<Vec<Signature<'_>>, Error> {
    let mut signatures = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let refused = Error::List { at };
        let list = &data[at..];
        let field = |offset: usize| {
            list.get(offset..offset + 4)
                .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                .and_then(|value| usize::try_from(value).ok())
        };
        let (Some(size), Some(header), Some(each)) = (field(16), field(20), field(24)) else {
            return Err(refused);
        };
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&list[..16]);
        let kind = match guid {
            CERTIFICATE => Kind::Certificate,
            DIGEST => Kind::Digest,
            other => Kind::Other(other),
        };
        let body = HEADER
            .checked_add(header)
            .and_then(|start| list.get(start..size))
            .filter(|_| each > OWNER)
            .filter(|body| body.len() % each == 0)
            .filter(|_| kind != Kind::Digest || (each == OWNER + 32 && header == 0))
            .ok_or(refused)?;
        for signature in body.chunks_exact(each) {
            let (owner, signed) = signature.split_at(OWNER);
            let mut agent = [0u8; 16];
            agent.copy_from_slice(owner);
            signatures.push(Signature {
                kind,
                owner: agent,
                data: signed,
            });
        }
        at += size;
    }
    Ok(signatures)
}

/// One of Microsoft's Secure Boot certificate authorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authority {
    /// The name it is issued to, its subject's common name.
    pub name: &'static str,
    /// Its generation: the year of the authorities it belongs with.
    pub generation: u16,
    /// The SHA-256 of its certificate, in lowercase hexadecimal.
    pub fingerprint: &'static str,
}

/// Microsoft's Secure Boot certificate authorities, each by the SHA-256 of
/// its certificate as Microsoft publishes it in
/// `microsoft/secureboot_objects` (`PreSignedObjects/KEK/Certificates` and
/// `PreSignedObjects/DB/Certificates`, read 2026-12-23). The three of 2011
/// are also the ones Debian's OVMF enrols (`OVMF_VARS_4M.ms.fd` of
/// `ovmf` 2025.02-8+deb13u1), and the KEK CA of 2011, the KEK 2K CA of
/// 2023, the UEFI CA of 2011 and the UEFI CA of 2023 the ones an Azure
/// virtual machine's firmware holds (the build VM, read the same day).
pub const MICROSOFT: [Authority; 7] = [
    Authority {
        name: "Microsoft Corporation KEK CA 2011",
        generation: 2011,
        fingerprint: "a1117f516a32cefcba3f2d1ace10a87972fd6bbe8fe0d0b996e09e65d802a503",
    },
    Authority {
        name: "Microsoft Windows Production PCA 2011",
        generation: 2011,
        fingerprint: "e8e95f0733a55e8bad7be0a1413ee23c51fcea64b3c8fa6a786935fddcc71961",
    },
    Authority {
        name: "Microsoft Corporation UEFI CA 2011",
        generation: 2011,
        fingerprint: "48e99b991f57fc52f76149599bff0a58c47154229b9f8d603ac40d3500248507",
    },
    Authority {
        name: "Microsoft Corporation KEK 2K CA 2023",
        generation: 2023,
        fingerprint: "3cd3f0309edae228767a976dd40d9f4affc4fbd5218f2e8cc3c9dd97e8ac6f9d",
    },
    Authority {
        name: "Windows UEFI CA 2023",
        generation: 2023,
        fingerprint: "076f1fea90ac29155ebf77c17682f75f1fdd1be196da302dc8461e350a9ae330",
    },
    Authority {
        name: "Microsoft UEFI CA 2023",
        generation: 2023,
        fingerprint: "f6124e34125bee3fe6d79a574eaa7b91c0e7bd9d929c1a321178efd611dad901",
    },
    Authority {
        name: "Microsoft Option ROM UEFI CA 2023",
        generation: 2023,
        fingerprint: "e5be3e64c6e66a281457ecdece0d6d0787577aad2a3a0144262c10c14ba8d8f1",
    },
];

/// The authority of Microsoft's whose certificate's SHA-256 is
/// `fingerprint`, in lowercase hexadecimal; none for any other.
#[must_use]
pub fn microsoft(fingerprint: &str) -> Option<&'static Authority> {
    MICROSOFT
        .iter()
        .find(|authority| authority.fingerprint == fingerprint)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{CERTIFICATE, DIGEST, Error, Kind, MICROSOFT, Signature, microsoft, read};

    /// A signature list of `kind`, its header `header` bytes, each of
    /// `signatures` with an owner of `owner`.
    pub(crate) fn list(kind: [u8; 16], header: usize, signatures: &[&[u8]], owner: u8) -> Vec<u8> {
        let each = 16 + signatures.first().map_or(1, |data| data.len());
        let size = 28 + header + each * signatures.len();
        let mut bytes = kind.to_vec();
        for value in [size, header, each] {
            bytes.extend_from_slice(&u32::try_from(value).expect("small").to_le_bytes());
        }
        bytes.resize(28 + header, 0xee);
        for data in signatures {
            bytes.extend_from_slice(&[owner; 16]);
            bytes.extend_from_slice(data);
        }
        bytes
    }

    /// Requirement: M17.3 -- the signature databases' entries are read
    /// list by list. Technique: equivalence partitioning over the list
    /// kinds (certificates, digests, another type with a header of its
    /// own), several lists in one variable. Oracle: UEFI 2.10, 32.4.1.
    #[test]
    fn a_variable_s_lists_are_read_signature_by_signature() {
        let certificate: &[u8] = b"\x30\x82\x00\x02ab";
        let mut data = list(CERTIFICATE, 0, &[certificate], 1);
        data.extend(list(DIGEST, 0, &[&[7; 32], &[8; 32]], 2));
        let other = [9; 16];
        data.extend(list(other, 4, &[b"key"], 3));
        assert_eq!(
            read(&data),
            Ok(vec![
                Signature {
                    kind: Kind::Certificate,
                    owner: [1; 16],
                    data: certificate,
                },
                Signature {
                    kind: Kind::Digest,
                    owner: [2; 16],
                    data: &[7; 32],
                },
                Signature {
                    kind: Kind::Digest,
                    owner: [2; 16],
                    data: &[8; 32],
                },
                Signature {
                    kind: Kind::Other(other),
                    owner: [3; 16],
                    data: b"key",
                },
            ])
        );
        assert_eq!(read(&[]), Ok(Vec::new()));
    }

    /// Requirement: §7 -- what is no whole list is refused at the list.
    /// Technique: boundary values of each size field. Oracle: UEFI 2.10,
    /// 32.4.1: the list's size covers its header and whole signatures, a
    /// SHA-256 signature is its owner and 32 bytes.
    #[test]
    fn a_list_that_is_not_whole_is_refused_where_it_starts() {
        let good = list(CERTIFICATE, 0, &[b"abc"], 1);
        let at = |data: &[u8]| match read(data) {
            Err(Error::List { at }) => at,
            Ok(read) => panic!("{read:?}"),
        };
        assert_eq!(at(&good[..27]), 0);
        assert_eq!(at(&good[..good.len() - 1]), 0);
        let mut twice = good.clone();
        twice.extend_from_slice(&good[..good.len() - 1]);
        assert_eq!(at(&twice), good.len());
        let set = |offset: usize, value: u32| {
            let mut bytes = good.clone();
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            bytes
        };
        // A size past the end, a size short of whole signatures, a header
        // past the list, a signature no longer than its owner.
        assert_eq!(at(&set(16, 1000)), 0);
        assert_eq!(at(&set(16, 30)), 0);
        assert_eq!(at(&set(20, 1000)), 0);
        assert_eq!(at(&set(24, 16)), 0);
        assert_eq!(at(&set(20, u32::MAX)), 0);
        // Digests of another length.
        assert_eq!(at(&list(DIGEST, 0, &[&[1; 20]], 1)), 0);
        assert_eq!(at(&list(DIGEST, 4, &[&[1; 32]], 1)), 0);
        assert_eq!(
            Error::List { at: 28 }.to_string(),
            "the signature list at byte 28 does not hold whole signatures within the variable"
        );
    }

    /// Requirement: M17.3 -- which generation of Microsoft's authorities a
    /// database holds, known by fingerprint. Technique: every entry of the
    /// table, and one name that is not. Oracle: the certificates as
    /// Microsoft publishes them (the table's sources).
    #[test]
    fn microsoft_s_authorities_are_known_by_their_fingerprints_alone() {
        for authority in MICROSOFT {
            assert_eq!(microsoft(authority.fingerprint), Some(&authority));
            assert_eq!(authority.fingerprint.len(), 64);
            assert!(authority.name.ends_with(&authority.generation.to_string()));
        }
        assert_eq!(
            MICROSOFT
                .iter()
                .filter(|authority| authority.generation == 2023)
                .count(),
            4
        );
        assert_eq!(microsoft(&"0".repeat(64)), None);
    }
}
