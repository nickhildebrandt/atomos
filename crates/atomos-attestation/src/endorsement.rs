// SPDX-License-Identifier: Apache-2.0

//! The endorsement key as the TCG's EK Credential Profile for TPM Family
//! 2.0 (version 2.5; "the profile" below) defines it: the templates a TPM
//! makes it from -- a primary of the endorsement hierarchy, made again from
//! the TPM's seed at each use, so that the template alone says which key it
//! is -- and the NV indices its maker's certificate is kept at.
//!
//! **The templates** (the profile's annex B): the low range's L-1 (RSA 2048)
//! and L-2 (ECC P-256), whose policy is `PolicyA` -- `TPM2_PolicySecret` of the
//! endorsement hierarchy -- and whose `userWithAuth` is clear, and the high
//! range's H-3 (ECC P-384), H-6 (RSA 3072) and H-7 (RSA 4096), whose policy is
//! `PolicyB` and whose `userWithAuth` is set, so that `TPM2_ActivateCredential`
//! takes the empty password (measured on the test laptop's P-384 key, the
//! device identity's measurements, M18.4). Not here: H-1 and H-2, whose
//! `PolicyB` of SHA-256 no source at hand gives, H-4 (P-521) and H-5 (SM2),
//! curves atomos does not read.
//!
//! **The low range's nonce and template.** A maker may keep, beside an L-1
//! or L-2 certificate, a template to use instead of the profile's and a
//! nonce to place in the unique field (the profile's §2.2.1.5); a key made
//! without them where they are kept is another key than the one
//! certified ([`Template::with_nonce`]).

use atomos_cryptography::digest::Sha2;

use crate::marshal::{Malformed, Reader};
use crate::public::{CFB, Kdf, Parameters, Public, Scheme, Symmetric};

/// The attributes of every template: `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, `adminWithPolicy`, `restricted`, `decrypt`.
const ATTRIBUTES: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 16) | (1 << 17);

/// `userWithAuth`, which the high range's templates set.
const USER_WITH_AUTH: u32 = 1 << 6;

/// `PolicyA` of SHA-256: `TPM2_PolicySecret` of `TPM_RH_ENDORSEMENT` (the
/// profile's B.3.3).
const POLICY_A_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// `PolicyB` of SHA-384 (the profile's B.4.3.2).
const POLICY_B_SHA384: [u8; 48] = [
    0xb2, 0x6e, 0x7d, 0x28, 0xd1, 0x1a, 0x50, 0xbc, 0x53, 0xd8, 0x82, 0xbc, 0xf5, 0xfd, 0x3a, 0x1a,
    0x07, 0x41, 0x48, 0xbb, 0x35, 0xd3, 0xb4, 0xe4, 0xcb, 0x1c, 0x0a, 0xd9, 0xbd, 0xe4, 0x19, 0xca,
    0xcb, 0x47, 0xba, 0x09, 0x69, 0x96, 0x46, 0x15, 0x0f, 0x9f, 0xc0, 0x00, 0xf3, 0xf8, 0x0e, 0x12,
];

/// `TPM_ECC_NIST_P256`.
const P256: u16 = 0x0003;
/// `TPM_ECC_NIST_P384`.
const P384: u16 = 0x0004;

/// An endorsement key's template of the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Template {
    /// L-1: RSA 2048, SHA-256, AES-128.
    Rsa2048,
    /// L-2: ECC P-256, SHA-256, AES-128.
    EccP256,
    /// H-3: ECC P-384, SHA-384, AES-256.
    EccP384,
    /// H-6: RSA 3072, SHA-384, AES-256.
    Rsa3072,
    /// H-7: RSA 4096, SHA-384, AES-256.
    Rsa4096,
}

impl Template {
    /// Every template, the ECC ones first -- the order atomos takes an
    /// endorsement key in where a TPM has several (the device identity, as
    /// proposed for M18.4: the certified ECC key, P-384 before
    /// P-256; RSA only where it has no certified ECC key).
    pub const ALL: [Self; 5] = [
        Self::EccP384,
        Self::EccP256,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
    ];

    /// Its name in the profile.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Rsa2048 => "L-1",
            Self::EccP256 => "L-2",
            Self::EccP384 => "H-3",
            Self::Rsa3072 => "H-6",
            Self::Rsa4096 => "H-7",
        }
    }

    /// The NV index its certificate is kept at (the profile's table 2 and
    /// table 3).
    #[must_use]
    pub const fn certificate_index(self) -> u32 {
        match self {
            Self::Rsa2048 => 0x01c0_0002,
            Self::EccP256 => 0x01c0_000a,
            Self::EccP384 => 0x01c0_0016,
            Self::Rsa3072 => 0x01c0_001c,
            Self::Rsa4096 => 0x01c0_001e,
        }
    }

    /// The NV indices of the low range's nonce and template, where it is of
    /// the low range.
    #[must_use]
    pub const fn nonce_and_template_indices(self) -> Option<(u32, u32)> {
        match self {
            Self::Rsa2048 => Some((0x01c0_0003, 0x01c0_0004)),
            Self::EccP256 => Some((0x01c0_000b, 0x01c0_000c)),
            _ => None,
        }
    }

    /// Whether its `userWithAuth` is set, so that the USER role -- the one
    /// `TPM2_ActivateCredential` asks of an endorsement key -- takes the
    /// empty password; where not, `PolicyA`'s session alone.
    #[must_use]
    pub const fn user_with_auth(self) -> bool {
        matches!(self, Self::EccP384 | Self::Rsa3072 | Self::Rsa4096)
    }

    /// The public area the profile gives it, marshalled as a `TPMT_PUBLIC`:
    /// the template handed to `TPM2_CreatePrimary`, which reads back as
    /// [`Self::public`].
    #[must_use]
    pub fn marshalled(self) -> Vec<u8> {
        self.public().written()
    }

    /// The public area the profile gives it.
    #[must_use]
    pub fn public(self) -> Public {
        let (name_hash, policy, aes) = match self {
            Self::Rsa2048 | Self::EccP256 => (Sha2::Sha256, POLICY_A_SHA256.to_vec(), 128),
            Self::EccP384 | Self::Rsa3072 | Self::Rsa4096 => {
                (Sha2::Sha384, POLICY_B_SHA384.to_vec(), 256)
            }
        };
        let symmetric = Symmetric::Aes {
            bits: aes,
            mode: CFB,
        };
        let parameters = match self {
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => Parameters::Rsa {
                symmetric,
                scheme: Scheme::Null,
                bits: match self {
                    Self::Rsa2048 => 2048,
                    Self::Rsa3072 => 3072,
                    _ => 4096,
                },
                exponent: 0,
                // The low range's unique field is noughts as long as the
                // modulus, the high range's empty (the profile's B.3.3, B.4.4).
                modulus: if self == Self::Rsa2048 {
                    vec![0; 256]
                } else {
                    Vec::new()
                },
            },
            Self::EccP256 | Self::EccP384 => {
                let length = if self == Self::EccP256 { 32 } else { 0 };
                Parameters::Ecc {
                    symmetric,
                    scheme: Scheme::Null,
                    curve: if self == Self::EccP256 { P256 } else { P384 },
                    kdf: Kdf::Null,
                    x: vec![0; length],
                    y: vec![0; length],
                }
            }
        };
        Public {
            name_hash,
            attributes: if self.user_with_auth() {
                ATTRIBUTES | USER_WITH_AUTH
            } else {
                ATTRIBUTES
            },
            policy,
            parameters,
        }
    }

    /// `template` with the low range's `nonce` placed in its unique field
    /// (the profile's §2.2.1.5.1): an RSA key's modulus the nonce followed
    /// by noughts to 256 bytes, an ECC key's `x` the nonce followed by
    /// noughts to 32 bytes and its `y` 32 noughts. A nonce longer than the
    /// field leaves the template as it was: the profile allows none.
    #[must_use]
    pub fn with_nonce(template: &Public, nonce: &[u8]) -> Public {
        let filled = |length: usize| {
            let mut field = nonce.to_vec();
            field.resize(length, 0);
            field
        };
        let mut out = template.clone();
        match &mut out.parameters {
            Parameters::Rsa { modulus, .. } if nonce.len() <= 256 => *modulus = filled(256),
            Parameters::Ecc { x, y, .. } if nonce.len() <= 32 => {
                *x = filled(32);
                *y = vec![0; 32];
            }
            _ => {}
        }
        out
    }

    /// The template `public` was made from: the one whose area it is, but
    /// for the unique field, which a key fills with its public key and a
    /// template leaves empty or noughts. None for a key of no template
    /// read here.
    #[must_use]
    pub fn of(public: &Public) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|template| differences(public, &template.public()).is_empty())
    }

    /// The template whose certificate is kept at the NV index `index`.
    #[must_use]
    pub fn at(index: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|template| template.certificate_index() == index)
    }
}

/// What of `key`'s public area is not `template`'s, by the names of
/// `TPMT_PUBLIC`'s fields (TPM 2.0 Part 2, §12.2.4): `nameAlg`,
/// `objectAttributes`, `authPolicy`, `parameters` -- but for the unique
/// field, which a key made from a template fills with its public key and
/// the template leaves empty, noughts or a nonce (TPM 2.0 Part 3, §24.1:
/// `TPM2_CreatePrimary` answers the template's area, its unique field
/// filled). Empty where `key` is of `template`.
#[must_use]
pub fn differences(key: &Public, template: &Public) -> Vec<&'static str> {
    let blank = |area: &Public| {
        let mut parameters = area.parameters.clone();
        match &mut parameters {
            Parameters::Rsa { modulus, .. } => modulus.clear(),
            Parameters::Ecc { x, y, .. } => {
                x.clear();
                y.clear();
            }
            Parameters::KeyedHash { unique, .. } | Parameters::SymmetricCipher { unique, .. } => {
                unique.clear();
            }
        }
        parameters
    };
    [
        ("nameAlg", key.name_hash == template.name_hash),
        ("objectAttributes", key.attributes == template.attributes),
        ("authPolicy", key.policy == template.policy),
        ("parameters", blank(key) == blank(template)),
    ]
    .into_iter()
    .filter_map(|(field, same)| (!same).then_some(field))
    .collect()
}

/// The certificate an endorsement key's NV index holds: the DER of one
/// X.509 certificate at its start, and whatever padding a maker left after
/// it, read only as far as the certificate's own length says (ITU-T X.690,
/// §8.1.3: a SEQUENCE, its length in the short or the long form of at
/// most four bytes).
///
/// # Errors
///
/// [`Malformed`] where the bytes do not begin with a SEQUENCE they hold
/// whole.
pub fn certificate(stored: &[u8]) -> Result<&[u8], Malformed> {
    let mut reader = Reader::new("EK certificate", stored);
    let tag = reader.u8("its tag")?;
    if tag != 0x30 {
        return Err(reader.fault(format!("its tag {tag:#04x} is no SEQUENCE's")));
    }
    let first = reader.u8("its length")?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let octets = first & 0x7f;
        if octets == 0 || octets > 4 {
            return Err(reader.fault(format!("a length of {octets} octets")));
        }
        let mut length = 0_usize;
        for _ in 0..octets {
            length = (length << 8) | usize::from(reader.u8("its length")?);
        }
        (length, 2 + usize::from(octets))
    };
    let body = reader.take(length, "its contents")?;
    Ok(&stored[..header + body.len()])
}
