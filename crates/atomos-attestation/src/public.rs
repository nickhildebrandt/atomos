// SPDX-License-Identifier: Apache-2.0

//! A TPM object's public area (`TPMT_PUBLIC`, TPM 2.0 Part 2, §12.2.4), as
//! a TPM answers it in a `TPM2B_PUBLIC` and as a template is handed to one:
//! read strictly, written back as the bytes it was read from, and named as
//! the TPM names it (Part 1, §16: the name algorithm's identifier, then its
//! digest of the marshalled `TPMT_PUBLIC`).
//!
//! The one reader of the structure atomos has (the coordinator's ruling
//! coretech-r3): a verifier reads an attestation key's and an endorsement
//! key's public area here, `atomos-tpm` the areas the TPM answers, and a
//! template of the TCG's is written here ([`crate::endorsement`]). Every
//! field is kept as it was read, so that [`Public::marshalled`] gives the
//! bytes back and the Name of what was read is the TPM's; an area whose
//! bytes would not read back as it is has neither bytes nor a Name.
//!
//! **What is read.** The four types of object -- RSA, ECC, a keyed hash, a
//! symmetric cipher --; a name algorithm atomos can work a Name out by,
//! SHA-256, SHA-384 or SHA-512 (Part 2, §6.3), any other refused; a
//! symmetric definition of no algorithm or of AES in one of its five modes;
//! schemes and KDFs by their identifiers, each with the details its union
//! selects (Part 2, §11.2); every `TPM2B` within the largest the PC Client
//! profile gives it.

use atomos_cryptography::digest::{self, Sha2, TpmDigest};
use atomos_cryptography::public_key::{self, Curve};

use crate::marshal::{Malformed, Reader, Writer};

/// `TPM_ALG_RSA`.
pub const RSA: u16 = 0x0001;
/// `TPM_ALG_KEYEDHASH`.
pub const KEYED_HASH: u16 = 0x0008;
/// `TPM_ALG_ECC`.
pub const ECC: u16 = 0x0023;
/// `TPM_ALG_SYMCIPHER`.
pub const SYMMETRIC_CIPHER: u16 = 0x0025;
/// `TPM_ALG_NULL`.
pub const NULL: u16 = 0x0010;
/// `TPM_ALG_AES`.
pub const AES: u16 = 0x0006;
/// `TPM_ALG_CFB`, the mode a storage key's symmetric definition names.
pub const CFB: u16 = 0x0043;
/// `TPM_ALG_ECDSA`.
pub const ECDSA: u16 = 0x0018;
/// `TPM_ALG_RSAES`, the one asymmetric scheme without a digest.
const RSAES: u16 = 0x0015;
/// `TPM_ALG_ECDAA`, the one scheme with a count beside its digest.
const ECDAA: u16 = 0x001A;
/// `TPM_ALG_HMAC`, a keyed hash's signing scheme.
const HMAC: u16 = 0x0005;
/// `TPM_ALG_XOR`, a keyed hash's obfuscation scheme.
const XOR: u16 = 0x000A;

/// The asymmetric schemes of Part 2, §11.2.3.5, each a digest beside it
/// but RSAES's and ECDAA's: RSASSA, RSAES, RSAPSS, OAEP, ECDSA, ECDH,
/// ECDAA, SM2, ECSCHNORR, ECMQV.
const SCHEMES: [u16; 10] = [
    0x0014, RSAES, 0x0016, 0x0017, ECDSA, 0x0019, ECDAA, 0x001B, 0x001C, 0x001D,
];

/// The KDFs of Part 2, §11.2.3.2: MGF1, KDF1 of SP 800-56A, KDF2, KDF1
/// of SP 800-108.
const KDFS: [u16; 4] = [0x0007, 0x0020, 0x0021, 0x0022];

/// The modes of a symmetric block cipher (Part 2, §6.3): CTR, OFB, CBC,
/// CFB, ECB.
const MODES: [u16; 5] = [0x0040, 0x0041, 0x0042, CFB, 0x0044];

/// The digests of Part 2, §6.3 a scheme may name: SHA-1, SHA-256, SHA-384,
/// SHA-512, SM3-256, SHA3-256, SHA3-384, SHA3-512.
const DIGESTS: [u16; 8] = [
    0x0004, 0x000B, 0x000C, 0x000D, 0x0012, 0x0027, 0x0028, 0x0029,
];

/// The largest RSA modulus, in bytes: RSA-4096's (`MAX_RSA_KEY_BYTES`).
const LARGEST_MODULUS: usize = 512;

/// The largest ECC coordinate, in bytes: P-521's (`MAX_ECC_KEY_BYTES`).
const LARGEST_COORDINATE: usize = 66;

/// The largest digest, in bytes: SHA-512's (`sizeof(TPMU_HA)`).
pub const LARGEST_DIGEST: usize = 64;

/// The largest `TPMT_PUBLIC`, in bytes: an RSA-4096 key's area with every
/// field at its largest (`sizeof(TPMT_PUBLIC)` on the PC Client profile is
/// below it).
pub const LARGEST: usize = 1024;

/// The SHA-2 of the TCG's identifier `identifier`, where atomos computes
/// it: a name algorithm it works a Name out by, a bank of a firmware's
/// event log whose digests it holds.
pub(crate) fn sha2(identifier: u16) -> Option<Sha2> {
    match identifier {
        0x000B => Some(Sha2::Sha256),
        0x000C => Some(Sha2::Sha384),
        0x000D => Some(Sha2::Sha512),
        _ => None,
    }
}

/// The TCG's identifier of `hash`.
#[must_use]
pub fn hash_identifier(hash: Sha2) -> u16 {
    match hash {
        Sha2::Sha256 => 0x000B,
        Sha2::Sha384 => 0x000C,
        Sha2::Sha512 => 0x000D,
    }
}

/// A symmetric definition (`TPMT_SYM_DEF_OBJECT`, Part 2, §11.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symmetric {
    /// None: an object that is no storage key.
    Null,
    /// AES of `bits` in `mode`.
    Aes {
        /// The key's size in bits: 128, 192 or 256.
        bits: u16,
        /// The mode, by the TCG's identifier.
        mode: u16,
    },
}

/// An asymmetric scheme (`TPMT_RSA_SCHEME`, `TPMT_ECC_SCHEME`, Part 2,
/// §11.2.4 and §11.2.5.6), or a keyed hash's (`TPMT_KEYEDHASH_SCHEME`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// None.
    Null,
    /// A scheme of a digest: its identifier and the digest's.
    Hashed {
        /// The scheme, by the TCG's identifier.
        algorithm: u16,
        /// Its digest, by the TCG's identifier.
        hash: u16,
    },
    /// ECDAA: its digest and its count.
    Ecdaa {
        /// Its digest, by the TCG's identifier.
        hash: u16,
        /// Its count.
        count: u16,
    },
    /// RSAES, of no digest.
    RsaEs,
    /// A keyed hash's XOR obfuscation: its digest and KDF.
    Xor {
        /// Its digest, by the TCG's identifier.
        hash: u16,
        /// Its KDF, by the TCG's identifier.
        kdf: u16,
    },
}

/// A KDF (`TPMT_KDF_SCHEME`, Part 2, §11.2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// None.
    Null,
    /// A KDF of a digest.
    Hashed {
        /// The KDF, by the TCG's identifier.
        algorithm: u16,
        /// Its digest, by the TCG's identifier.
        hash: u16,
    },
}

/// What kind of object it is, with its parameters and its unique field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parameters {
    /// An RSA key (`TPMS_RSA_PARMS`, its modulus `TPM2B_PUBLIC_KEY_RSA`).
    Rsa {
        /// Its symmetric definition.
        symmetric: Symmetric,
        /// Its scheme.
        scheme: Scheme,
        /// Its modulus's size, in bits.
        bits: u16,
        /// Its exponent, nought for 65537.
        exponent: u32,
        /// Its modulus, big-endian; empty in a template.
        modulus: Vec<u8>,
    },
    /// An ECC key (`TPMS_ECC_PARMS`, its point `TPMS_ECC_POINT`).
    Ecc {
        /// Its symmetric definition.
        symmetric: Symmetric,
        /// Its scheme.
        scheme: Scheme,
        /// Its curve, by the TCG's identifier.
        curve: u16,
        /// Its KDF.
        kdf: Kdf,
        /// Its point's `x`, big-endian; empty or noughts in a template.
        x: Vec<u8>,
        /// Its point's `y`.
        y: Vec<u8>,
    },
    /// A keyed hash -- a sealed data object, an HMAC key -- and the digest
    /// that is its unique field.
    KeyedHash {
        /// Its scheme.
        scheme: Scheme,
        /// Its unique field.
        unique: Vec<u8>,
    },
    /// A symmetric cipher's key, and the digest that is its unique field.
    SymmetricCipher {
        /// Its symmetric definition.
        symmetric: Symmetric,
        /// Its unique field.
        unique: Vec<u8>,
    },
}

/// A public area (`TPMT_PUBLIC`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// Its name algorithm.
    pub name_hash: Sha2,
    /// Its `TPMA_OBJECT`.
    pub attributes: u32,
    /// Its `authPolicy`, empty for none.
    pub policy: Vec<u8>,
    /// What it is.
    pub parameters: Parameters,
}

/// The name of a structure read here.
const TPMT_PUBLIC: &str = "TPMT_PUBLIC";

impl Public {
    /// The public area of `bytes`, a `TPMT_PUBLIC` and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for bytes that are none, naming the first fault.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(TPMT_PUBLIC, bytes);
        if bytes.len() > LARGEST {
            return Err(reader.fault(format!("{} bytes, more than {LARGEST}", bytes.len())));
        }
        let public = read_public(&mut reader)?;
        reader.end()?;
        Ok(public)
    }

    /// The public area of `bytes`, a `TPM2B_PUBLIC`: its size, then a
    /// `TPMT_PUBLIC` of exactly that size, and nothing after it.
    ///
    /// # Errors
    ///
    /// As [`Self::read`]'s, and where the size is another.
    pub fn read_sized(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new("TPM2B_PUBLIC", bytes);
        let inner = reader.sized("its public area", LARGEST)?;
        reader.end()?;
        Self::read(inner)
    }

    /// Its bytes, as a `TPMT_PUBLIC`: the bytes [`Self::read`] reads back
    /// as this area, and no others. Its fields are public, so an area a
    /// caller builds may hold what no `TPMT_PUBLIC` says -- a policy longer
    /// than a digest, a scheme of another type's -- and its bytes are read
    /// back before they are handed out.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where its bytes are no area, naming the reader's first
    /// fault, or read back as another area.
    pub fn marshalled(&self) -> Result<Vec<u8>, Malformed> {
        let bytes = self.written();
        if Self::read(&bytes)? == *self {
            Ok(bytes)
        } else {
            Err(Malformed {
                structure: TPMT_PUBLIC,
                at: 0,
                fault: "its fields write bytes that read back as another area".to_owned(),
            })
        }
    }

    /// Its fields written as a `TPMT_PUBLIC`'s, as they are: for an area the
    /// crate makes itself, a template's, which reads back as written.
    pub(crate) fn written(&self) -> Vec<u8> {
        let mut out = Writer::default();
        let kind = match &self.parameters {
            Parameters::Rsa { .. } => RSA,
            Parameters::Ecc { .. } => ECC,
            Parameters::KeyedHash { .. } => KEYED_HASH,
            Parameters::SymmetricCipher { .. } => SYMMETRIC_CIPHER,
        };
        out.u16(kind)
            .u16(hash_identifier(self.name_hash))
            .u32(self.attributes)
            .sized(&self.policy);
        match &self.parameters {
            Parameters::Rsa {
                symmetric,
                scheme,
                bits,
                exponent,
                modulus,
            } => {
                write_symmetric(&mut out, *symmetric);
                write_scheme(&mut out, *scheme);
                out.u16(*bits).u32(*exponent).sized(modulus);
            }
            Parameters::Ecc {
                symmetric,
                scheme,
                curve,
                kdf,
                x,
                y,
            } => {
                write_symmetric(&mut out, *symmetric);
                write_scheme(&mut out, *scheme);
                out.u16(*curve);
                match kdf {
                    Kdf::Null => out.u16(NULL),
                    Kdf::Hashed { algorithm, hash } => out.u16(*algorithm).u16(*hash),
                };
                out.sized(x).sized(y);
            }
            Parameters::KeyedHash { scheme, unique } => {
                write_scheme(&mut out, *scheme);
                out.sized(unique);
            }
            Parameters::SymmetricCipher { symmetric, unique } => {
                write_symmetric(&mut out, *symmetric);
                out.sized(unique);
            }
        }
        out.finish()
    }

    /// Its bytes, as a `TPM2B_PUBLIC`.
    ///
    /// # Errors
    ///
    /// As [`Self::marshalled`]'s.
    pub fn marshalled_sized(&self) -> Result<Vec<u8>, Malformed> {
        self.marshalled().map(|bytes| crate::marshal::sized(&bytes))
    }

    /// Its Name: its name algorithm's identifier, then that algorithm's
    /// digest of [`Self::marshalled`] (Part 1, §16).
    ///
    /// # Errors
    ///
    /// As [`Self::marshalled`]'s: an area that is none has no Name.
    pub fn name(&self) -> Result<Vec<u8>, Malformed> {
        let marshalled = self.marshalled()?;
        let mut name = hash_identifier(self.name_hash).to_be_bytes().to_vec();
        name.extend_from_slice(&digest::tpm(self.name_hash, TpmDigest::Name, &marshalled));
        Ok(name)
    }

    /// Its curve and point, where it is an ECC key on a curve atomos reads
    /// (P-256, P-384).
    #[must_use]
    pub fn point(&self) -> Option<(Curve, &[u8], &[u8])> {
        match &self.parameters {
            Parameters::Ecc { curve, x, y, .. } => Curve::of(*curve).map(|c| (c, &x[..], &y[..])),
            _ => None,
        }
    }

    /// Its public key as a `SubjectPublicKeyInfo` in DER -- what a
    /// certificate holds and any verifier takes --, where it is an ECC key
    /// on P-256 or P-384 or an RSA key.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it is no such key, its point is none, or its
    /// modulus is not as long as its size says.
    pub fn subject_public_key_info(&self) -> Result<Vec<u8>, Malformed> {
        let unfit = |fault: String| Malformed {
            structure: TPMT_PUBLIC,
            at: 0,
            fault,
        };
        match &self.parameters {
            Parameters::Ecc { .. } => {
                let (curve, x, y) = self
                    .point()
                    .ok_or_else(|| unfit("its curve is none atomos reads".to_owned()))?;
                public_key::ecc_subject_public_key_info(curve, x, y)
                    .map_err(|why| unfit(format!("its point is no key on {curve} ({why})")))
            }
            Parameters::Rsa {
                bits,
                exponent,
                modulus,
                ..
            } => {
                // A key's modulus is as long as its size says: an empty one
                // is a template's, no key's.
                if modulus.len() != usize::from(*bits) / 8 {
                    return Err(unfit(format!(
                        "its modulus is {} bytes, not the {bits} bits it names",
                        modulus.len()
                    )));
                }
                let exponent = public_exponent(*exponent);
                atomos_cryptography::key::PublicKey::rsa(modulus, &exponent.to_be_bytes())
                    .and_then(|key| key.der())
                    .map_err(|why| unfit(format!("its modulus is no key ({why})")))
            }
            _ => Err(unfit("it is no asymmetric key".to_owned())),
        }
    }
}

/// An RSA key's public exponent as its area writes it, `exponent`: 65537
/// where it says nought (Part 2, §12.2.3.5), else itself.
pub(crate) fn public_exponent(exponent: u32) -> u32 {
    if exponent == 0 { 65_537 } else { exponent }
}

/// A `TPMT_PUBLIC`, read from `reader`.
fn read_public(reader: &mut Reader<'_>) -> Result<Public, Malformed> {
    let kind = reader.u16("its type")?;
    if ![RSA, ECC, KEYED_HASH, SYMMETRIC_CIPHER].contains(&kind) {
        return Err(reader.fault(format!("its type {kind:#06x} is no object's")));
    }
    let name_identifier = reader.u16("its name algorithm")?;
    let name_hash = sha2(name_identifier).ok_or_else(|| {
        reader.fault(format!(
            "its name algorithm {name_identifier:#06x} is none of SHA-256, SHA-384 and SHA-512"
        ))
    })?;
    let attributes = reader.u32("its attributes")?;
    let policy = reader.sized("its policy", LARGEST_DIGEST)?.to_vec();
    let parameters = match kind {
        RSA => {
            let symmetric = read_symmetric(reader)?;
            let scheme = read_scheme(reader, false)?;
            let bits = reader.u16("its key's size")?;
            let exponent = reader.u32("its exponent")?;
            let modulus = reader.sized("its modulus", LARGEST_MODULUS)?.to_vec();
            Parameters::Rsa {
                symmetric,
                scheme,
                bits,
                exponent,
                modulus,
            }
        }
        ECC => {
            let symmetric = read_symmetric(reader)?;
            let scheme = read_scheme(reader, false)?;
            let curve = reader.u16("its curve")?;
            let kdf = match reader.u16("its KDF")? {
                NULL => Kdf::Null,
                algorithm if KDFS.contains(&algorithm) => Kdf::Hashed {
                    algorithm,
                    hash: read_digest(reader, "its KDF's digest")?,
                },
                other => return Err(reader.fault(format!("its KDF {other:#06x} is none"))),
            };
            let x = reader.sized("its point's x", LARGEST_COORDINATE)?.to_vec();
            let y = reader.sized("its point's y", LARGEST_COORDINATE)?.to_vec();
            Parameters::Ecc {
                symmetric,
                scheme,
                curve,
                kdf,
                x,
                y,
            }
        }
        KEYED_HASH => {
            let scheme = read_scheme(reader, true)?;
            let unique = reader.sized("its unique digest", LARGEST_DIGEST)?.to_vec();
            Parameters::KeyedHash { scheme, unique }
        }
        // A symmetric cipher's key, the one type left.
        _ => {
            let symmetric = read_symmetric(reader)?;
            let unique = reader.sized("its unique digest", LARGEST_DIGEST)?.to_vec();
            Parameters::SymmetricCipher { symmetric, unique }
        }
    };
    Ok(Public {
        name_hash,
        attributes,
        policy,
        parameters,
    })
}

/// A digest's identifier, one of Part 2's.
fn read_digest(reader: &mut Reader<'_>, what: &str) -> Result<u16, Malformed> {
    let hash = reader.u16(what)?;
    if DIGESTS.contains(&hash) {
        Ok(hash)
    } else {
        Err(reader.fault(format!("{what} {hash:#06x} is no digest")))
    }
}

/// A `TPMT_SYM_DEF_OBJECT`.
fn read_symmetric(reader: &mut Reader<'_>) -> Result<Symmetric, Malformed> {
    match reader.u16("its symmetric algorithm")? {
        NULL => Ok(Symmetric::Null),
        AES => {
            let bits = reader.u16("its symmetric key's size")?;
            if ![128, 192, 256].contains(&bits) {
                return Err(reader.fault(format!("AES of {bits} bits is none")));
            }
            let mode = reader.u16("its symmetric mode")?;
            if !MODES.contains(&mode) {
                return Err(reader.fault(format!("the mode {mode:#06x} is none")));
            }
            Ok(Symmetric::Aes { bits, mode })
        }
        other => Err(reader.fault(format!("its symmetric algorithm {other:#06x} is not AES"))),
    }
}

/// An asymmetric scheme, or with `keyed` a keyed hash's.
fn read_scheme(reader: &mut Reader<'_>, keyed: bool) -> Result<Scheme, Malformed> {
    let algorithm = reader.u16("its scheme")?;
    match algorithm {
        NULL => Ok(Scheme::Null),
        HMAC if keyed => Ok(Scheme::Hashed {
            algorithm,
            hash: read_digest(reader, "its scheme's digest")?,
        }),
        XOR if keyed => {
            let hash = read_digest(reader, "its scheme's digest")?;
            let kdf = reader.u16("its scheme's KDF")?;
            if !KDFS.contains(&kdf) {
                return Err(reader.fault(format!("its scheme's KDF {kdf:#06x} is none")));
            }
            Ok(Scheme::Xor { hash, kdf })
        }
        RSAES if !keyed => Ok(Scheme::RsaEs),
        ECDAA if !keyed => {
            let hash = read_digest(reader, "its scheme's digest")?;
            let count = reader.u16("its scheme's count")?;
            Ok(Scheme::Ecdaa { hash, count })
        }
        _ if !keyed && SCHEMES.contains(&algorithm) => Ok(Scheme::Hashed {
            algorithm,
            hash: read_digest(reader, "its scheme's digest")?,
        }),
        other => Err(reader.fault(format!("its scheme {other:#06x} is none"))),
    }
}

/// `symmetric`, written.
fn write_symmetric(out: &mut Writer, symmetric: Symmetric) {
    match symmetric {
        Symmetric::Null => out.u16(NULL),
        Symmetric::Aes { bits, mode } => out.u16(AES).u16(bits).u16(mode),
    };
}

/// `scheme`, written.
fn write_scheme(out: &mut Writer, scheme: Scheme) {
    match scheme {
        Scheme::Null => out.u16(NULL),
        Scheme::Hashed { algorithm, hash } => out.u16(algorithm).u16(hash),
        Scheme::Ecdaa { hash, count } => out.u16(ECDAA).u16(hash).u16(count),
        Scheme::RsaEs => out.u16(RSAES),
        Scheme::Xor { hash, kdf } => out.u16(XOR).u16(hash).u16(kdf),
    };
}
