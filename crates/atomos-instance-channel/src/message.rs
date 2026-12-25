// SPDX-License-Identifier: Apache-2.0

//! The messages of the instance channel: each a typed value whose fields
//! are held to their bounds when it is made, written to the one frame it
//! has and read from it.

use crate::frame::{Body, Direction, Error, Kind, OutOfBounds, Writing};

/// The bound of a TPM structure carried whole -- a key's public area
/// (`TPMT_PUBLIC`), an attestation (`TPMS_ATTEST`), a signature
/// (`TPMT_SIGNATURE`): above the largest a TPM of 4096-bit RSA keys and
/// 64-byte digests writes, about 610 bytes for a public area (TPM 2.0
/// part 2, sections 12.2.4 and 11.2.4 with `MAX_RSA_KEY_BYTES` 512).
pub const TPM_STRUCTURE: usize = 1024;

/// The bound of a certificate: an endorsement key's (the TCG's EK
/// credential profile, an X.509 certificate in an NV index of the TPM) or
/// one the issuer gives.
pub const CERTIFICATE: usize = 4096;

/// The bound of `TPM2_MakeCredential`'s credential, a `TPM2B_ID_OBJECT`'s
/// bytes: `sizeof(TPMS_ID_OBJECT)`, two `TPM2B_DIGEST`s of at most 64 bytes
/// each with their sizes (TPM 2.0 part 2, section 12.4.2).
pub const CREDENTIAL: usize = 2 * (2 + 64);

/// The bound of `TPM2_MakeCredential`'s encrypted secret, a
/// `TPM2B_ENCRYPTED_SECRET`'s bytes: `sizeof(TPMU_ENCRYPTED_SECRET)`, an RSA
/// key's 512 bytes at most (TPM 2.0 part 2, section 11.4.3).
pub const ENCRYPTED_SECRET: usize = 512;

/// The bound of the secret `TPM2_ActivateCredential` gives back, a
/// `TPM2B_DIGEST`'s bytes: the largest digest, SHA-512's.
pub const CREDENTIAL_SECRET: usize = 64;

/// The bytes of a nonce the issuer chooses: SHA-256's length, which the
/// TPM takes as qualifying data (`TPM2B_DATA`).
pub const NONCE: usize = 32;

/// The most certificates an [`Issued`] carries: the instance key's and the
/// intermediates above it.
pub const LONGEST_CHAIN: usize = 4;

/// The bytes of a field of a frame: at least one, at most `LONGEST`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Octets<const LONGEST: usize>(Vec<u8>);

impl<const LONGEST: usize> Octets<LONGEST> {
    /// The field of `bytes`.
    ///
    /// # Errors
    ///
    /// [`OutOfBounds`] for no bytes, or more than `LONGEST`.
    pub fn new(bytes: Vec<u8>) -> Result<Self, OutOfBounds> {
        if bytes.is_empty() || bytes.len() > LONGEST {
            return Err(OutOfBounds {
                length: bytes.len(),
                longest: LONGEST,
            });
        }
        Ok(Self(bytes))
    }

    /// The field read from `body`, named `field` where it is refused.
    fn read(body: &mut Body<'_>, field: &'static str) -> Result<Self, Error> {
        body.octets(field, LONGEST).map(Self)
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The instance's first request: who it is, as its vTPM says.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Enrolment {
    /// The endorsement key's certificate, as `swtpm` wrote it into the
    /// vTPM's NV index (DER).
    pub endorsement_certificate: Octets<CERTIFICATE>,
    /// The attestation key's public area (`TPMT_PUBLIC`), as the TPM wrote
    /// it.
    pub attestation_key: Octets<TPM_STRUCTURE>,
}

/// The instance's second request: what it proves with the bound
/// attestation key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Proof {
    /// The secret `TPM2_ActivateCredential` gave back.
    pub credential_secret: Octets<CREDENTIAL_SECRET>,
    /// The instance key's public area (`TPMT_PUBLIC`).
    pub instance_key: Octets<TPM_STRUCTURE>,
    /// `TPM2_Certify`'s attestation of the instance key (`TPMS_ATTEST`),
    /// over the certification nonce.
    pub certification: Octets<TPM_STRUCTURE>,
    /// The attestation key's signature of it (`TPMT_SIGNATURE`).
    pub certification_signature: Octets<TPM_STRUCTURE>,
    /// `TPM2_Quote`'s attestation of PCR 7 and 11 (`TPMS_ATTEST`), over the
    /// quote nonce.
    pub quote: Octets<TPM_STRUCTURE>,
    /// The attestation key's signature of it (`TPMT_SIGNATURE`).
    pub quote_signature: Octets<TPM_STRUCTURE>,
}

/// What an instance asks of its node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Request {
    /// The first request.
    Enrolment(Enrolment),
    /// The second.
    Proof(Proof),
}

impl Request {
    /// The request's kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Enrolment(_) => Kind::Enrolment,
            Self::Proof(_) => Kind::Proof,
        }
    }

    /// The one frame of the request.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        match self {
            Self::Enrolment(enrolment) => Writing::of(Kind::Enrolment)
                .octets(enrolment.endorsement_certificate.bytes())
                .octets(enrolment.attestation_key.bytes())
                .frame(),
            Self::Proof(proof) => Writing::of(Kind::Proof)
                .octets(proof.credential_secret.bytes())
                .octets(proof.instance_key.bytes())
                .octets(proof.certification.bytes())
                .octets(proof.certification_signature.bytes())
                .octets(proof.quote.bytes())
                .octets(proof.quote_signature.bytes())
                .frame(),
        }
    }

    /// The request whose whole frame is `input`.
    ///
    /// # Errors
    ///
    /// The [`Error`] that names what is not a request's frame.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let (kind, mut body) = Body::of(input, Direction::Request)?;
        let request = match kind {
            Kind::Enrolment => Self::Enrolment(Enrolment {
                endorsement_certificate: Octets::read(&mut body, "endorsement certificate")?,
                attestation_key: Octets::read(&mut body, "attestation key")?,
            }),
            // The one other kind of a request: `Body::of` refuses those of
            // another way, and the frames' test of the kinds of each way
            // fails for a kind added to this one.
            _ => Self::Proof(Proof {
                credential_secret: Octets::read(&mut body, "credential secret")?,
                instance_key: Octets::read(&mut body, "instance key")?,
                certification: Octets::read(&mut body, "certification")?,
                certification_signature: Octets::read(&mut body, "certification signature")?,
                quote: Octets::read(&mut body, "quote")?,
                quote_signature: Octets::read(&mut body, "quote signature")?,
            }),
        };
        body.finished()?;
        Ok(request)
    }
}

/// The issuer's challenge to an enrolment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Challenge {
    /// `TPM2_MakeCredential`'s credential (`TPM2B_ID_OBJECT`'s bytes).
    pub credential: Octets<CREDENTIAL>,
    /// Its encrypted secret (`TPM2B_ENCRYPTED_SECRET`'s bytes).
    pub encrypted_secret: Octets<ENCRYPTED_SECRET>,
    /// The qualifying data of `TPM2_Certify`.
    pub certification_nonce: [u8; NONCE],
    /// The qualifying data of `TPM2_Quote`.
    pub quote_nonce: [u8; NONCE],
}

/// The instance key's certificates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Issued {
    certificates: Vec<Octets<CERTIFICATE>>,
}

impl Issued {
    /// The answer of `certificates`, the instance key's first.
    ///
    /// # Errors
    ///
    /// [`OutOfBounds`] for none, or more than [`LONGEST_CHAIN`].
    pub fn new(certificates: Vec<Octets<CERTIFICATE>>) -> Result<Self, OutOfBounds> {
        if certificates.is_empty() || certificates.len() > LONGEST_CHAIN {
            return Err(OutOfBounds {
                length: certificates.len(),
                longest: LONGEST_CHAIN,
            });
        }
        Ok(Self { certificates })
    }

    /// The certificates, the instance key's first.
    #[must_use]
    pub fn certificates(&self) -> &[Octets<CERTIFICATE>] {
        &self.certificates
    }
}

/// Why the issuer refused, one check each: the issuer's checks of research
/// stateless-ha section 4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A request the issuer could not read, or not the one it waited for.
    Malformed,
    /// The context ID is no instance running on this node.
    UnknownInstance,
    /// The endorsement key's certificate does not chain to the node's CA.
    EndorsementCertificate,
    /// The attestation key is not restricted, signing, `fixedTPM` and
    /// `fixedParent`.
    AttestationKey,
    /// The secret given back is not the challenge's.
    CredentialActivation,
    /// The instance key's certification does not hold.
    Certification,
    /// The quote does not hold, or its PCRs are not the image's.
    Quote,
    /// The image is below its workload's version floor.
    VersionFloor,
    /// The signed configuration places no such workload on this node.
    Admission,
}

impl Reason {
    /// Every reason, in the order of their numbers.
    pub const ALL: [Self; 9] = [
        Self::Malformed,
        Self::UnknownInstance,
        Self::EndorsementCertificate,
        Self::AttestationKey,
        Self::CredentialActivation,
        Self::Certification,
        Self::Quote,
        Self::VersionFloor,
        Self::Admission,
    ];

    /// The reason's number on the wire.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Malformed => 1,
            Self::UnknownInstance => 2,
            Self::EndorsementCertificate => 3,
            Self::AttestationKey => 4,
            Self::CredentialActivation => 5,
            Self::Certification => 6,
            Self::Quote => 7,
            Self::VersionFloor => 8,
            Self::Admission => 9,
        }
    }

    /// The reason of a number, where it is one.
    #[must_use]
    pub fn of(number: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reason| reason.number() == number)
    }

    /// The word the issuer's interface writes the reason with, its type
    /// `Reason`'s value ([`crate::issuer`]).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownInstance => "unknown_instance",
            Self::EndorsementCertificate => "endorsement_certificate",
            Self::AttestationKey => "attestation_key",
            Self::CredentialActivation => "credential_activation",
            Self::Certification => "certification",
            Self::Quote => "quote",
            Self::VersionFloor => "version_floor",
            Self::Admission => "admission",
        }
    }

    /// The reason of a word, where it is one.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.word() == word)
    }
}

/// The issuer's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Refusal {
    /// The check that failed.
    pub reason: Reason,
}

/// What the issuer answers an instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Answer {
    /// The answer to an enrolment.
    Challenge(Challenge),
    /// The answer to a proof that holds.
    Issued(Issued),
    /// The answer to a request the issuer refuses.
    Refusal(Refusal),
}

impl Answer {
    /// The answer's kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Challenge(_) => Kind::Challenge,
            Self::Issued(_) => Kind::Issued,
            Self::Refusal(_) => Kind::Refusal,
        }
    }

    /// The one frame of the answer.
    #[must_use]
    pub fn encoded(&self) -> Vec<u8> {
        match self {
            Self::Challenge(challenge) => Writing::of(Kind::Challenge)
                .octets(challenge.credential.bytes())
                .octets(challenge.encrypted_secret.bytes())
                .raw(&challenge.certification_nonce)
                .raw(&challenge.quote_nonce)
                .frame(),
            Self::Issued(issued) => {
                // At most LONGEST_CHAIN, which `Issued::new` holds to.
                let count = u8::try_from(issued.certificates.len()).unwrap_or(u8::MAX);
                issued
                    .certificates
                    .iter()
                    .fold(
                        Writing::of(Kind::Issued).raw(&[count]),
                        |writing, certificate| writing.octets(certificate.bytes()),
                    )
                    .frame()
            }
            Self::Refusal(refusal) => Writing::of(Kind::Refusal)
                .raw(&[refusal.reason.number()])
                .frame(),
        }
    }

    /// The answer whose whole frame is `input`.
    ///
    /// # Errors
    ///
    /// The [`Error`] that names what is not an answer's frame.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let (kind, mut body) = Body::of(input, Direction::Answer)?;
        let answer = match kind {
            Kind::Challenge => Self::Challenge(Challenge {
                credential: Octets::read(&mut body, "credential")?,
                encrypted_secret: Octets::read(&mut body, "encrypted secret")?,
                certification_nonce: body.nonce()?,
                quote_nonce: body.nonce()?,
            }),
            Kind::Issued => {
                let count = body.byte()?;
                if count == 0 || usize::from(count) > LONGEST_CHAIN {
                    return Err(Error::Count { count });
                }
                let certificates = (0..count)
                    .map(|_| Octets::read(&mut body, "certificate"))
                    .collect::<Result<_, _>>()?;
                Self::Issued(Issued { certificates })
            }
            // The one other kind of an answer, as with a request's.
            _ => {
                let number = body.byte()?;
                let reason = Reason::of(number).ok_or(Error::Reason { number })?;
                Self::Refusal(Refusal { reason })
            }
        };
        body.finished()?;
        Ok(answer)
    }
}
