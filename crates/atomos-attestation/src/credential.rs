// SPDX-License-Identifier: Apache-2.0

//! A credential a verifier challenges a TPM with (TPM 2.0 Part 1, §24):
//! made without a TPM for an endorsement key's public area and an
//! attestation key's Name, as `TPM2_ActivateCredential` takes it -- the
//! `TPM2B_ID_OBJECT` and the `TPM2B_ENCRYPTED_SECRET` -- so that whoever
//! challenges a device, a certificate authority among them, needs no TPM
//! (the TCG's TPM 2.0 Keys for Device Identity and Attestation, §6.6). The
//! cryptography is `atomos-cryptography`'s
//! ([`atomos_cryptography::tpm_credential`]); what is here reads the
//! endorsement key and marshals the halves.
//!
//! Only the TPM that holds the endorsement key opens the credential, and it
//! does so only for an object it holds whose Name is the one the credential
//! was made for: the round trip proves the attestation key lives in that
//! TPM (the device identity, as proposed for M18.4). It is made for both
//! kinds of endorsement key the EK Credential Profile names: an ECC key on
//! P-256 or P-384, whose seed is agreed by an ephemeral key, and an RSA key
//! of 2048, 3072 or 4096 bits, whose seed is encrypted to it by RSA-OAEP.

use atomos_cryptography::tpm_credential::{
    self, EccEndorsement, EncryptedSeed, Endorsement, RsaEndorsement, Symmetric as Aes,
};

use crate::marshal::{Malformed, Writer};
use crate::public::{CFB, Parameters, Public, Symmetric, public_exponent};

/// A credential made, as `TPM2_ActivateCredential` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// `credentialBlob`: the `TPM2B_ID_OBJECT`.
    pub blob: Vec<u8>,
    /// `secret`: the `TPM2B_ENCRYPTED_SECRET` -- for an ECC endorsement key
    /// the ephemeral public point the seed was agreed by, nothing secret;
    /// for an RSA endorsement key the seed encrypted by RSA-OAEP, which its
    /// TPM alone decrypts.
    pub encrypted: Vec<u8>,
}

atomos_error::error! {
    /// Why a credential could not be made.
    #[derive(Debug)]
    pub enum Unmade {
        /// The endorsement key is no key a credential is made for here: no
        /// restricted decryption key, no asymmetric key, an ECC key on another
        /// curve than P-256 and P-384, an RSA key of another size than 2048,
        /// 3072 and 4096 bits or of another public exponent than 65537, a
        /// template whose modulus is no key's yet, or of a symmetric
        /// definition other than AES-128 or AES-256 in CFB mode.
        #[error("no credential is made for this endorsement key: {0}")]
        Endorsement(&'static str),
        /// The cryptography refused, in its words.
        #[error("the credential could not be made")]
        Refused(#[source] atomos_cryptography::Refused),
    }
}

/// `restricted` and `decrypt`: a storage key, as every endorsement key is.
const STORAGE: u32 = (1 << 16) | (1 << 17);

/// The public exponent of every RSA template of the EK Credential Profile.
const RSA_EXPONENT: u32 = 65_537;

/// `secret`, one to as many bytes as a digest of the endorsement key's
/// name algorithm, made a credential for the endorsement key `endorsement`
/// and the object of `name`.
///
/// # Errors
///
/// [`Unmade`] as it says.
pub fn make(endorsement: &Public, name: &[u8], secret: &[u8]) -> Result<Credential, Unmade> {
    if endorsement.attributes & STORAGE != STORAGE {
        return Err(Unmade::Endorsement("it is no restricted decryption key"));
    }
    let aes = match &endorsement.parameters {
        Parameters::Ecc { symmetric, .. } | Parameters::Rsa { symmetric, .. } => match symmetric {
            Symmetric::Aes { bits: 128, mode } if *mode == CFB => Aes::Aes128,
            Symmetric::Aes { bits: 256, mode } if *mode == CFB => Aes::Aes256,
            _ => {
                return Err(Unmade::Endorsement(
                    "its symmetric definition is neither AES-128 nor AES-256 in CFB mode",
                ));
            }
        },
        _ => return Err(Unmade::Endorsement("it is no asymmetric key")),
    };
    let key = if let Parameters::Rsa {
        bits,
        exponent,
        modulus,
        ..
    } = &endorsement.parameters
    {
        if !matches!(bits, 2048 | 3072 | 4096) {
            return Err(Unmade::Endorsement(
                "it is an RSA key of another size than 2048, 3072 and 4096 bits",
            ));
        }
        // A key's modulus is as long as its size and its top bit is set: a
        // template's is empty (the high range's) or noughts (L-1's).
        if modulus.len() != usize::from(*bits) / 8 || modulus.first().is_none_or(|top| *top < 0x80)
        {
            return Err(Unmade::Endorsement(
                "its modulus is not of the size it names: a template's, no key's",
            ));
        }
        let exponent = public_exponent(*exponent);
        if exponent != RSA_EXPONENT {
            return Err(Unmade::Endorsement(
                "it is an RSA key of another public exponent than 65537",
            ));
        }
        Endorsement::Rsa(RsaEndorsement { modulus, exponent })
    } else {
        let (curve, x, y) = endorsement.point().ok_or(Unmade::Endorsement(
            "it is an ECC key on a curve other than P-256 and P-384",
        ))?;
        Endorsement::Ecc(EccEndorsement { curve, x, y })
    };
    let protected = tpm_credential::protect(key, endorsement.name_hash, aes, name, secret)
        .map_err(Unmade::Refused)?;
    let blob = Writer::default()
        .sized(
            &Writer::default()
                .sized(&protected.integrity)
                .bytes(&protected.identity)
                .finish(),
        )
        .finish();
    // TPMU_ENCRYPTED_SECRET: an ECC key's TPMS_ECC_POINT, an RSA key's
    // OAEP ciphertext as it is (Part 2, §11.4.33).
    let encrypted = match protected.encrypted {
        EncryptedSeed::Point((x, y)) => Writer::default().sized(&x).sized(&y).finish(),
        EncryptedSeed::Oaep(ciphertext) => ciphertext,
    };
    Ok(Credential {
        blob,
        encrypted: crate::marshal::sized(&encrypted),
    })
}

/// What `blob` -- a `TPM2B_ID_OBJECT` -- and `encrypted` -- a
/// `TPM2B_ENCRYPTED_SECRET` -- hold, each within its size and nothing
/// after it: the two halves `TPM2_ActivateCredential` is handed, each
/// without its size. The TPM reads what is inside them.
///
/// # Errors
///
/// [`Malformed`] where either is no such `TPM2B`.
pub fn halves<'a>(blob: &'a [u8], encrypted: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), Malformed> {
    // TPM2B_ID_OBJECT holds at most a digest, its size and two blocks of
    // a TPM2B_DIGEST (sizeof(TPMS_ID_OBJECT)); TPM2B_ENCRYPTED_SECRET at most
    // an RSA-4096 modulus (sizeof(TPMU_ENCRYPTED_SECRET)).
    let mut reader = crate::marshal::Reader::new("TPM2B_ID_OBJECT", blob);
    let inner_blob = reader.sized("its credential", 2 + 64 + 2 + 64)?;
    reader.end()?;
    let mut reader = crate::marshal::Reader::new("TPM2B_ENCRYPTED_SECRET", encrypted);
    let inner_encrypted = reader.sized("its encrypted seed", 512)?;
    reader.end()?;
    Ok((inner_blob, inner_encrypted))
}
