// SPDX-License-Identifier: Apache-2.0

//! The TPM's endorsement key and its maker's certificate (TCG EK
//! Credential Profile; `atomos_attestation::endorsement` holds its
//! templates): what a device names its TPM by, and what a verifier encrypts
//! a credential to (the device identity, as proposed for M18.4).
//!
//! **Certificates.** Each template's certificate is read from its NV index
//! where the maker wrote one, the DER cut from the index's padding and read
//! as an X.509 certificate. An index whose bytes are no certificate is read
//! past and kept with its reason ([`Endorsement::unreadable`]), which the
//! caller says as a warning, one line each ([`Unreadable`]'s text) --
//! detect and warn: one unreadable index hides neither another nor any
//! certificate, and every certificate read is held to its key anyway.
//! None is not an error: a TPM with no readable certificate at all -- none
//! kept, or every one unreadable -- is said to be uncertified
//! ([`Endorsement::certified`]), and Q-484 refuses such a device's
//! admission unless its key is pinned or the administrator acknowledges it;
//! that judgement is the caller's.
//!
//! **The key.** One writer per handle (study systemdfirst, addendum E of
//! this block's brief): systemd's `systemd-tpm2-setup` persists an
//! endorsement key at `0x81010001` ([`KEPT`]) from v262 on, and atomos
//! persists none of its own. Where a key is kept there and its public key
//! is a certificate's, it is the endorsement key. Otherwise the key is
//! made from the certificate's template -- the low range's template and
//! nonce applied where the maker kept them -- and let go of after each
//! use, and is the endorsement key where its public key is the
//! certificate's; a certificate whose key the TPM does not make from its
//! template is refused, naming it. The certified ECC key is taken first,
//! P-384 before P-256, then RSA ([`Template::ALL`]). Without a
//! certificate, the key kept at [`KEPT`] where it is the very key the TPM
//! makes from one of the templates read here -- of the endorsement seed, so
//! that no key of another hierarchy kept at the handle, which the owner's
//! `TPM2_Clear` would end, is taken for the TPM's identity --, else the
//! profile's L-2 key, every PC Client TPM's.

use atomos_attestation::endorsement::{Template, certificate};
use atomos_attestation::public::Public;
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::tpm::{Endorsement as Place, EndorsementRole, Tpm};

use crate::Error;
use crate::parent::StorageParent;

/// The persistent handle systemd keeps the endorsement key at (systemd
/// v262's `TPM2_EK_HANDLE`, the TCG's provisioning guidance's first
/// endorsement key handle).
pub const KEPT: u32 = 0x8101_0001;

/// `userWithAuth` (TPM 2.0 Part 2, §8.3).
const USER_WITH_AUTH: u32 = 1 << 6;

/// A maker's certificate of an endorsement key, as its NV index held it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementCertificate {
    /// The template whose index it was read at.
    pub template: Template,
    /// The certificate, DER, without the index's padding.
    pub der: Vec<u8>,
    /// The public key it certifies, as a `SubjectPublicKeyInfo` in DER.
    pub key: Vec<u8>,
}

/// An endorsement certificate index whose bytes are no certificate: a
/// warning its caller says, its text one line naming the index and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The index.
    pub index: u32,
    /// What its bytes are instead.
    pub why: NoCertificate,
}

impl std::fmt::Display for Unreadable {
    /// The warning: the index, that it was read past, and why.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the endorsement certificate index {:#010x} holds no certificate and was read past: {}",
            self.index, self.why
        )
    }
}

/// Why an index's bytes are no endorsement key's certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoCertificate {
    /// They do not begin with a DER SEQUENCE they hold whole, which the
    /// index's padding is cut from.
    #[error(transparent)]
    Cut(#[from] atomos_attestation::Malformed),
    /// The DER is no X.509 certificate of a key OpenSSL reads.
    #[error("no X.509 certificate of a key OpenSSL reads: {0}")]
    Unread(String),
}

/// The endorsement key, and how the TPM reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndorsementKey {
    /// The template it is made from.
    template: Template,
    /// Its public area.
    public: Public,
    /// Kept at [`KEPT`], or made each time from the marshalled template.
    kept: bool,
    /// The template it is made from, marshalled, its nonce applied.
    made_from: Vec<u8>,
}

impl EndorsementKey {
    /// Where the binding finds it.
    pub(crate) fn place(&self) -> Place<'_> {
        if self.kept {
            Place::Kept(KEPT)
        } else {
            Place::Made(&self.made_from)
        }
    }

    /// How its USER role is authorised: by the empty password where its
    /// `userWithAuth` is set, by `PolicyA` where not.
    pub(crate) fn role(&self) -> EndorsementRole {
        if self.public.attributes & USER_WITH_AUTH == 0 {
            EndorsementRole::PolicySecret
        } else {
            EndorsementRole::Password
        }
    }

    /// The template it is made from.
    #[must_use]
    pub fn template(&self) -> Template {
        self.template
    }

    /// Its public area: what a verifier makes a credential for.
    #[must_use]
    pub fn public(&self) -> &Public {
        &self.public
    }

    /// Whether it is the one systemd keeps at [`KEPT`].
    #[must_use]
    pub fn kept(&self) -> bool {
        self.kept
    }
}

/// What the TPM says of its endorsement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endorsement {
    /// Every certificate its maker kept, in [`Template::ALL`]'s order.
    pub certificates: Vec<EndorsementCertificate>,
    /// Every index of a template whose bytes are no certificate, in
    /// [`Template::ALL`]'s order: for the caller to say, each as a warning.
    pub unreadable: Vec<Unreadable>,
    /// The endorsement key.
    pub key: EndorsementKey,
    /// Whether a certificate is the key's.
    pub certified: bool,
    /// What the TPM's stack warned of while the endorsement was read -- an
    /// NV index read 512 bytes at a time where the TPM did not say how much
    /// it reads at once (`atomos_cryptography::tpm::Tpm::nv_contents`) --,
    /// each once: for the caller to say, each as a warning.
    pub warnings: Vec<String>,
}

/// Every certificate the TPM keeps at the profile's indices, and every
/// index whose bytes are none, each in [`Template::ALL`]'s order.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer.
pub fn certificates(
    tpm: &mut Tpm,
    parent: &StorageParent,
) -> Result<(Vec<EndorsementCertificate>, Vec<Unreadable>), Error> {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for template in Template::ALL {
        let index = template.certificate_index();
        let Some(stored) = tpm.nv_contents(parent.handle(), index)? else {
            continue;
        };
        match read_certificate(&stored) {
            Ok((der, key)) => found.push(EndorsementCertificate { template, der, key }),
            Err(why) => unreadable.push(Unreadable { index, why }),
        }
    }
    Ok((found, unreadable))
}

/// The certificate an index's bytes `stored` hold, cut from its padding,
/// and the public key it certifies.
///
/// # Errors
///
/// [`NoCertificate`] where the bytes are none.
fn read_certificate(stored: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NoCertificate> {
    let der = certificate(stored)?;
    let key = Certificate::read_der(der)
        .and_then(|read| read.public_key())
        .and_then(|key| key.der())
        .map_err(|why| NoCertificate::Unread(why.to_string()))?;
    Ok((der.to_vec(), key))
}

/// The template `template` is made from on this TPM: the profile's, or for
/// the low range the one its maker kept, with the nonce its maker kept
/// placed in it.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer; [`Error::Structure`]
/// where a kept template is no `TPMT_PUBLIC`.
pub fn made_from(
    tpm: &mut Tpm,
    parent: &StorageParent,
    template: Template,
) -> Result<Public, Error> {
    let Some((nonce, kept)) = template.nonce_and_template_indices() else {
        return Ok(template.public());
    };
    let base = match tpm.nv_contents(parent.handle(), kept)? {
        Some(bytes) => Public::read(&bytes)?,
        None => template.public(),
    };
    Ok(match tpm.nv_contents(parent.handle(), nonce)? {
        Some(nonce) => Template::with_nonce(&base, &nonce),
        None => base,
    })
}

/// The TPM's endorsement, as the module says.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer or make a key;
/// [`Error::Uncertified`] where a certificate's key is neither kept at
/// [`KEPT`] nor made by the TPM from its template; [`Error::Structure`]
/// where the TPM answers no public area.
pub fn read(tpm: &mut Tpm, parent: &StorageParent) -> Result<Endorsement, Error> {
    let (certificates, unreadable) = certificates(tpm, parent)?;
    let kept = match tpm.public_area(KEPT) {
        Ok(bytes) => Some(Public::read_sized(&bytes)?),
        Err(atomos_cryptography::tpm::Error::Empty(_)) => None,
        Err(other) => return Err(other.into()),
    };
    let Some(first) = certificates.first() else {
        let key = uncertified(tpm, parent, kept)?;
        return Ok(Endorsement {
            certificates,
            unreadable,
            key,
            certified: false,
            warnings: warned(tpm),
        });
    };
    for found in &certificates {
        if let Some(public) = kept
            .as_ref()
            .filter(|public| public.subject_public_key_info().ok().as_ref() == Some(&found.key))
        {
            let key = EndorsementKey {
                template: found.template,
                public: public.clone(),
                kept: true,
                made_from: Vec::new(),
            };
            return Ok(Endorsement {
                certificates,
                unreadable,
                key,
                certified: true,
                warnings: warned(tpm),
            });
        }
        let key = made(tpm, parent, found.template)?;
        if key.public.subject_public_key_info()? == found.key {
            return Ok(Endorsement {
                certificates,
                unreadable,
                key,
                certified: true,
                warnings: warned(tpm),
            });
        }
    }
    Err(Error::Uncertified {
        index: first.template.certificate_index(),
        template: first.template.label(),
    })
}

/// What the TPM's stack warned of since it was last asked, each once, in
/// the order it first said it.
fn warned(tpm: &mut Tpm) -> Vec<String> {
    let mut said: Vec<String> = Vec::new();
    for warning in tpm.warnings() {
        if !said.contains(&warning) {
            said.push(warning);
        }
    }
    said
}

/// The endorsement key of a TPM without a certificate: the key kept at
/// [`KEPT`] where it is the one the TPM makes from its template -- the
/// endorsement seed's, not a key of another hierarchy kept there --, else
/// the L-2 key the TPM makes.
fn uncertified(
    tpm: &mut Tpm,
    parent: &StorageParent,
    kept: Option<Public>,
) -> Result<EndorsementKey, Error> {
    if let Some((public, template)) =
        kept.and_then(|public| Template::of(&public).map(|template| (public, template)))
    {
        let made = made(tpm, parent, template)?;
        if made.public == public {
            return Ok(EndorsementKey {
                kept: true,
                made_from: Vec::new(),
                ..made
            });
        }
    }
    made(tpm, parent, Template::EccP256)
}

/// The key of `template` as the TPM makes it from what it keeps.
fn made(
    tpm: &mut Tpm,
    parent: &StorageParent,
    template: Template,
) -> Result<EndorsementKey, Error> {
    let from = made_from(tpm, parent, template)?.marshalled()?;
    let public = Public::read_sized(&tpm.endorsement_public(parent.handle(), &from)?)?;
    Ok(EndorsementKey {
        template,
        public,
        kept: false,
        made_from: from,
    })
}

#[cfg(test)]
mod tests {
    use super::{NoCertificate, Unreadable};

    /// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification (the
    /// device identity, as proposed for M18.4: an unreadable index is said
    /// as a warning naming the index and its reason, detect and warn).
    #[test]
    fn an_unreadable_index_is_said_as_one_line_naming_it_and_why() {
        let unreadable = Unreadable {
            index: 0x01c0_001c,
            why: NoCertificate::Unread("no key".to_owned()),
        };
        assert_eq!(
            unreadable.to_string(),
            "the endorsement certificate index 0x01c0001c holds no certificate and was read past: \
             no X.509 certificate of a key OpenSSL reads: no key"
        );
    }
}
