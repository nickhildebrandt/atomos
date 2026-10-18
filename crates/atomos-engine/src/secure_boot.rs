// SPDX-License-Identifier: Apache-2.0

//! Signing a UKI for Secure Boot (Q-137): Authenticode, with the db key.
//!
//! The firmware hashes the image as Authenticode defines and believes the hash
//! a signature vouches for when the signature's certificate is in its db.
//! What it reads is a PKCS #7 `SignedData` in the image's certificate table:
//! the hash, wrapped in Microsoft's `SpcIndirectDataContent`; attributes
//! naming that content and its own hash; and an RSA signature over the
//! attributes, by the key whose certificate travels beside it. Which ranges of
//! the image are hashed, and where the table goes, is the image format's
//! ([`atomos_image::authenticode`]); this is the signature.
//!
//! What is decided here:
//!
//! - **RSA with SHA-256, PKCS #1 v1.5**, which every firmware verifies; the
//!   key is the operator's, handed in as PKCS #8.
//! - **No signing time**, nor any other attribute but the two the format
//!   needs: the same image signed twice is the same bytes (§13), and the
//!   firmware has no clock it trusts to compare a time with.
//! - **The certificate checked against the key** before anything is signed:
//!   a key and a certificate that are not each other's make a signature no
//!   firmware believes, discovered only at a boot that does not happen.

use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use sha2::{Digest as _, Sha256};
use yasna::models::ObjectIdentifier;
use yasna::{DERWriter, Tag};

const SIGNED_DATA: &[u64] = &[1, 2, 840, 113_549, 1, 7, 2];
const SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const RSA_ENCRYPTION: &[u64] = &[1, 2, 840, 113_549, 1, 1, 1];
const CONTENT_TYPE: &[u64] = &[1, 2, 840, 113_549, 1, 9, 3];
const MESSAGE_DIGEST: &[u64] = &[1, 2, 840, 113_549, 1, 9, 4];
/// `SPC_INDIRECT_DATA_OBJID`: what Authenticode signs.
const INDIRECT_DATA: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 2, 1, 4];
/// `SPC_PE_IMAGE_DATAOBJ`: that it is a PE image's hash.
const PE_IMAGE_DATA: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 2, 1, 15];

/// What could not be signed, or signed with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key or the certificate is not one.
    #[error("secure boot: {what}: {why}")]
    Unusable {
        /// Which of the two, and what of it.
        what: &'static str,
        /// What the reader said.
        why: String,
    },

    /// The key is not the certificate's.
    #[error(
        "secure boot: the db key is not the key of the db certificate beside it; a signature \
         made with it is one no firmware that trusts the certificate believes"
    )]
    Mismatched,

    /// The image could not be read or signed.
    #[error(transparent)]
    Image(#[from] atomos_image::authenticode::Error),
}

/// The db key and its certificate, ready to sign with.
pub struct Signer {
    key: RsaKeyPair,
    certificate: Vec<u8>,
    /// The certificate's issuer, as its DER says it.
    issuer: Vec<u8>,
    /// The certificate's serial number, as its DER says it.
    serial: Vec<u8>,
}

impl std::fmt::Debug for Signer {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signer")
            .field(
                "certificate",
                &format_args!("{} bytes", self.certificate.len()),
            )
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// The db key, as PKCS #8 in PEM, and its certificate, in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a key or certificate that is not one, and
    /// [`Error::Mismatched`] for a key that is not the certificate's.
    pub fn new(key: &str, certificate: &str) -> Result<Self, Error> {
        let key = pem(key, "PRIVATE KEY", "the db key")?;
        let key = RsaKeyPair::from_pkcs8(&key).map_err(|rejected| Error::Unusable {
            what: "the db key",
            why: format!("not an RSA key as PKCS #8: {rejected}"),
        })?;
        let certificate = pem(certificate, "CERTIFICATE", "the db certificate")?;
        let (serial, issuer, public) = read(&certificate).map_err(|error| Error::Unusable {
            what: "the db certificate",
            why: format!("not X.509 as DER: {error}"),
        })?;
        if public != key.public().as_ref() {
            return Err(Error::Mismatched);
        }
        Ok(Self {
            key,
            certificate,
            issuer,
            serial,
        })
    }

    /// `image`, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Image`] for an image the signature cannot be put in, and
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn sign(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        let unsigned = atomos_image::authenticode::unsigned(image)?;
        let mut hash = Sha256::new();
        for range in unsigned.covered() {
            hash.update(range);
        }
        let signature = self.signed_data(&hash.finalize().into())?;
        Ok(unsigned.signed(&signature)?)
    }

    /// The `SignedData` that vouches for an image of this hash.
    fn signed_data(&self, hash: &[u8; 32]) -> Result<Vec<u8>, Error> {
        // What is signed is `SpcIndirectDataContent`, and its hash -- in the
        // attributes -- is of its contents without its own header, as
        // Authenticode has it.
        let content = indirect_data(hash);
        let attributes = yasna::construct_der(|writer| {
            writer.write_set_of(|set| {
                set.next().write_sequence(|attribute| {
                    attribute.next().write_oid(&oid(CONTENT_TYPE));
                    attribute
                        .next()
                        .write_set(|values| values.next().write_oid(&oid(INDIRECT_DATA)));
                });
                set.next().write_sequence(|attribute| {
                    attribute.next().write_oid(&oid(MESSAGE_DIGEST));
                    attribute.next().write_set(|values| {
                        values.next().write_bytes(&Sha256::digest(&content));
                    });
                });
            });
        });
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                &attributes,
                &mut signature,
            )
            .map_err(|_| Error::Unusable {
                what: "the db key",
                why: "it could not sign".to_owned(),
            })?;
        // The attributes are signed as the SET they are, and carried as the
        // signer's [0] IMPLICIT: the same bytes, the first one a context tag.
        let mut carried = attributes;
        carried[0] = 0xA0;

        Ok(yasna::construct_der(|writer| {
            writer.write_sequence(|info| {
                info.next().write_oid(&oid(SIGNED_DATA));
                info.next().write_tagged(Tag::context(0), |signed| {
                    signed.write_sequence(|data| {
                        data.next().write_u8(1);
                        data.next()
                            .write_set_of(|digests| algorithm(digests.next(), SHA256));
                        data.next().write_sequence(|inner| {
                            inner.next().write_oid(&oid(INDIRECT_DATA));
                            inner.next().write_tagged(Tag::context(0), |explicit| {
                                explicit.write_sequence(|sequence| {
                                    sequence.next().write_der(&content);
                                });
                            });
                        });
                        data.next()
                            .write_tagged_implicit(Tag::context(0), |certificates| {
                                certificates.write_set_of(|set| {
                                    set.next().write_der(&self.certificate);
                                });
                            });
                        data.next().write_set_of(|signers| {
                            signers.next().write_sequence(|signer| {
                                signer.next().write_u8(1);
                                signer.next().write_sequence(|who| {
                                    who.next().write_der(&self.issuer);
                                    who.next().write_der(&self.serial);
                                });
                                algorithm(signer.next(), SHA256);
                                signer.next().write_der(&carried);
                                algorithm(signer.next(), RSA_ENCRYPTION);
                                signer.next().write_bytes(&signature);
                            });
                        });
                    });
                });
            });
        }))
    }
}

/// `SpcIndirectDataContent`'s contents -- without its own header: a PE
/// image's hash, as Authenticode says it.
fn indirect_data(hash: &[u8; 32]) -> Vec<u8> {
    let data = yasna::construct_der(|writer| {
        writer.write_sequence(|value| {
            value.next().write_oid(&oid(PE_IMAGE_DATA));
            // SpcPeImageData: no flags, and the file named the one way the
            // format still writes it.
            value.next().write_sequence(|image| {
                image.next().write_bitvec_bytes(&[], 0);
                image.next().write_tagged(Tag::context(0), |link| {
                    link.write_tagged(Tag::context(2), |file| {
                        file.write_tagged_implicit(Tag::context(0), |name| {
                            name.write_bmp_string("<<<Obsolete>>>");
                        });
                    });
                });
            });
        });
    });
    let digest = yasna::construct_der(|writer| {
        writer.write_sequence(|info| {
            algorithm(info.next(), SHA256);
            info.next().write_bytes(hash);
        });
    });
    [data, digest].concat()
}

/// An algorithm identifier with its parameters NULL, as both of these take.
fn algorithm(writer: DERWriter<'_>, which: &[u64]) {
    writer.write_sequence(|identifier| {
        identifier.next().write_oid(&oid(which));
        identifier.next().write_null();
    });
}

fn oid(arcs: &[u64]) -> ObjectIdentifier {
    ObjectIdentifier::from_slice(arcs)
}

/// The one block of `tag` in `text`.
fn pem(text: &str, tag: &str, what: &'static str) -> Result<Vec<u8>, Error> {
    let block = ::pem::parse(text).map_err(|error| Error::Unusable {
        what,
        why: format!("not PEM: {error}"),
    })?;
    if block.tag() != tag {
        return Err(Error::Unusable {
            what,
            why: format!("a {} block where a {tag} block belongs", block.tag()),
        });
    }
    Ok(block.into_contents())
}

/// A certificate's serial number and issuer, each as its DER is, and the
/// public key it certifies, as `ring` holds one.
#[allow(clippy::redundant_closure_for_method_calls)] // yasna's methods themselves are not general over its readers' lifetimes, and do not compile where these closures stand
fn read(certificate: &[u8]) -> yasna::ASN1Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let tbs = yasna::parse_der(certificate, |reader| {
        reader.read_sequence(|parts| {
            let tbs = parts.next().read_der()?;
            parts.next().read_der()?;
            parts.next().read_der()?;
            Ok(tbs)
        })
    })?;
    let (serial, issuer, key) = yasna::parse_der(&tbs, |reader| {
        reader.read_sequence(|fields| {
            fields.read_optional(|version| {
                version.read_tagged(Tag::context(0), |number| number.read_i64())
            })?;
            let serial = fields.next().read_der()?;
            fields.next().read_der()?;
            let issuer = fields.next().read_der()?;
            fields.next().read_der()?;
            fields.next().read_der()?;
            let key = fields.next().read_der()?;
            while fields.read_optional(|rest| rest.read_der())?.is_some() {}
            Ok((serial, issuer, key))
        })
    })?;
    let public = yasna::parse_der(&key, |reader| {
        reader.read_sequence(|info| {
            info.next().read_der()?;
            Ok(info.next().read_bitvec_bytes()?.0)
        })
    })?;
    Ok((serial, issuer, public))
}
