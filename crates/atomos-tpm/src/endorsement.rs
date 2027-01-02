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
//! profile's L-2 key, every PC Client TPM's. A key the TPM makes is taken
//! only where its public area is the template's it was made from, but for
//! the unique field (TPM 2.0 Part 3, §24.1); one that is not is refused,
//! naming the template and each field that differs
//! ([`Error::NotOfTemplate`]).
//!
//! **Who wrote an index.** Each index read here -- a certificate's, and the
//! low range's template and nonce -- is its maker's, defined and written
//! under the platform's authorization as the TPM is made. The PC Client
//! Platform TPM Profile 1.07, §4.6.3.1, items 2 to 9, says what a maker's
//! certificate index is; atomos holds the template and nonce indices,
//! which it leaves open, to the same. An index is refused, naming it and
//! each fault ([`Error::WritableIndex`], [`REFUSED`]), where its
//! `TPMA_NV` (TPM 2.0 Part 2, §13.4) says that another than its maker
//! defined it or writes it: `TPMA_NV_OWNERWRITE` or `TPMA_NV_AUTHWRITE`
//! set, `TPMA_NV_PLATFORMCREATE` clear, a type other than
//! `TPM_NT_ORDINARY` -- or that it was never written, `TPMA_NV_WRITTEN`
//! clear. `TPMA_NV_PPWRITE` clear and `TPMA_NV_POLICYWRITE` set are no
//! faults: the profile only recommends them so, and an index of
//! `TPMA_NV_PLATFORMCREATE` was defined by no owner, so its policy is its
//! maker's. The profile's other requirements of the bits --
//! `TPMA_NV_GLOBALLOCK`, `TPMA_NV_CLEAR_STCLEAR`, `TPMA_NV_ORDERLY` and
//! `TPMA_NV_READ_STCLEAR` clear, `TPMA_NV_AUTHREAD`, `TPMA_NV_OWNERREAD`
//! and `TPMA_NV_NO_DA` set ([`DEPARTURES`]) -- bear not on who writes it:
//! an index that differs there is read, and the difference handed to the
//! caller, which says it once at debug level ([`Endorsement::departures`]).
//! `TPMA_NV_WRITEDEFINE` may be either. A nonce kept without its template
//! is refused ([`Error::NonceWithoutTemplate`]): the EK Credential Profile
//! 2.7, §2.2.2.6, forbids the pair.
//!
//! The attributes judged are those of the area the index's Name is the
//! digest of (TPM 2.0 Part 1, §16), and its bytes are read in a session
//! whose HMAC covers that Name (§19.6): the TPM refuses a read of any index
//! but the one judged. An index of `TPMA_NV_PLATFORMCREATE` is taken away by
//! the platform alone (TPM 2.0 Part 3, §31.4).
//!
//! Whether the firmware left the platform's authorization open past the
//! boot is not checked: what anyone could write then gains nothing. A
//! certificate counts only where it chains to its maker, which the
//! verifier holds it to, and the key made must equal both the template it
//! was made from and the certificate's key: a changed template, nonce or
//! certificate ends in a refusal ([`Error::NotOfTemplate`],
//! [`Error::Uncertified`]) or in a certificate no verifier takes.

use atomos_attestation::endorsement::{Template, certificate, differences};
use atomos_attestation::public::{Public, hash_identifier};
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::digest::{self, Sha2, TpmDigest};
use atomos_cryptography::tpm::{
    self as binding, Endorsement as Place, EndorsementRole, NvFound, Tpm,
};
use atomos_cryptography::tpm_policy::nv::attribute::{
    AUTHREAD, AUTHWRITE, CLEAR_STCLEAR, GLOBALLOCK, NO_DA, ORDERLY, OWNERREAD, OWNERWRITE,
    PLATFORMCREATE, READ_STCLEAR, TYPE, WRITTEN,
};

use crate::Error;
use crate::parent::StorageParent;

/// The persistent handle systemd keeps the endorsement key at (systemd
/// v262's `TPM2_EK_HANDLE`, the TCG's provisioning guidance's first
/// endorsement key handle).
pub const KEPT: u32 = 0x8101_0001;

/// `userWithAuth` (TPM 2.0 Part 2, §8.3).
const USER_WITH_AUTH: u32 = 1 << 6;

/// The rule of who wrote an index of the endorsement key's (the module's
/// **Who wrote an index**): each field of `TPMA_NV` it holds to, by its
/// mask, the value a maker's index has there, and what an index is where
/// not -- a fault for which the index is refused.
pub const REFUSED: [(u32, u32, &str); 5] = [
    (
        OWNERWRITE,
        0,
        "TPMA_NV_OWNERWRITE set, so the owner writes it",
    ),
    (
        AUTHWRITE,
        0,
        "TPMA_NV_AUTHWRITE set, so its own authorization value writes it",
    ),
    (
        PLATFORMCREATE,
        PLATFORMCREATE,
        "TPMA_NV_PLATFORMCREATE clear, so the owner defined it",
    ),
    (
        TYPE,
        0,
        "a type other than TPM_NT_ORDINARY, which a maker's index is",
    ),
    (
        WRITTEN,
        WRITTEN,
        "TPMA_NV_WRITTEN clear, so it was never written",
    ),
];

/// The rest of what the PC Client Platform TPM Profile 1.07, §4.6.3.1,
/// items 3 and 5, asks of a maker's index, in [`REFUSED`]'s form: bits
/// that bear not on who writes it, so that an index that differs there is
/// read, the difference said ([`Departure`]).
pub const DEPARTURES: [(u32, u32, &str); 7] = [
    (GLOBALLOCK, 0, "TPMA_NV_GLOBALLOCK set"),
    (CLEAR_STCLEAR, 0, "TPMA_NV_CLEAR_STCLEAR set"),
    (ORDERLY, 0, "TPMA_NV_ORDERLY set"),
    (READ_STCLEAR, 0, "TPMA_NV_READ_STCLEAR set"),
    (AUTHREAD, AUTHREAD, "TPMA_NV_AUTHREAD clear"),
    (OWNERREAD, OWNERREAD, "TPMA_NV_OWNERREAD clear"),
    (NO_DA, NO_DA, "TPMA_NV_NO_DA clear"),
];

/// An index of the endorsement key's whose attributes depart from the PC
/// Client Platform TPM Profile 1.07, §4.6.3.1, where that bears not on who
/// writes it ([`DEPARTURES`]): read all the same, and said once by the
/// caller at debug level, its text one line naming the index and each bit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Departure {
    /// The index.
    pub index: u32,
    /// What it keeps: `certificate`, `template` or `nonce`.
    pub what: &'static str,
    /// Each bit that departs, as [`DEPARTURES`] says it.
    pub bits: Vec<&'static str>,
}

impl std::fmt::Display for Departure {
    /// The debug line: the index, and each bit that departs.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the endorsement key's {} index {:#010x} departs from the PC Client Platform TPM \
             Profile 1.07, 4.6.3.1, in what bears not on who writes it, and is read: {}",
            self.what,
            self.index,
            self.bits.join("; ")
        )
    }
}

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

atomos_error::error! {
    /// Why an index's bytes are no endorsement key's certificate.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NoCertificate {
        /// They do not begin with a DER SEQUENCE they hold whole, which the
        /// index's padding is cut from.
        #[error(transparent)]
        Cut(#[from] atomos_attestation::Malformed),
        /// The DER is no X.509 certificate of a key OpenSSL reads.
        #[error("no X.509 certificate of a key OpenSSL reads: {0}")]
        Unread(String),
    }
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
    /// Every index read whose attributes depart from the PC Client Platform
    /// TPM Profile where that bears not on who writes it, each once: for
    /// the caller to say, each at debug level.
    pub departures: Vec<Departure>,
    /// What the TPM's stack warned of while the endorsement was read -- an
    /// NV index read 512 bytes at a time where the TPM did not say how much
    /// it reads at once (`atomos_cryptography::tpm::Tpm::nv_contents`) --,
    /// each once: for the caller to say, each as a warning.
    pub warnings: Vec<String>,
}

/// Every certificate the TPM keeps at the profile's indices, and every
/// index whose bytes are none, each in [`Template::ALL`]'s order.
///
/// Each index read whose attributes depart where that bears not on who
/// writes it is noted in `departures`, once.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer; [`Error::WritableIndex`]
/// where an index is not as its maker writes one.
pub fn certificates(
    tpm: &mut Tpm,
    parent: &StorageParent,
    departures: &mut Vec<Departure>,
) -> Result<(Vec<EndorsementCertificate>, Vec<Unreadable>), Error> {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for template in Template::ALL {
        let index = template.certificate_index();
        let Some(stored) = makers(tpm, parent, (index, "certificate"), departures)? else {
            continue;
        };
        match read_certificate(&stored) {
            Ok((der, key)) => found.push(EndorsementCertificate { template, der, key }),
            Err(why) => unreadable.push(Unreadable { index, why }),
        }
    }
    Ok((found, unreadable))
}

/// What the endorsement key's index `index` -- `what` it keeps -- holds,
/// read only where its maker wrote it ([`judged`]), and held to the Name
/// its public area was judged by; none where the TPM holds no index there.
/// Where its attributes depart in what bears not on who writes it, the
/// departure is noted in `departures`, once.
///
/// # Errors
///
/// [`Error::WritableIndex`] where the index is not as its maker writes
/// one; [`Error::Tpm`] where the TPM does not answer, answers an area
/// that its Name is not of, or holds another index by the time it is
/// read.
fn makers(
    tpm: &mut Tpm,
    parent: &StorageParent,
    (index, what): (u32, &'static str),
    departures: &mut Vec<Departure>,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(found) = tpm.nv_makers(index)? else {
        return Ok(None);
    };
    if let Some(departure) = judged(&found, index, what)?
        && !departures.contains(&departure)
    {
        departures.push(departure);
    }
    let contents = tpm.nv_contents(parent.handle(), index, &found)?;
    Ok(Some(contents))
}

/// Whether `found` -- what `TPM2_NV_ReadPublic` answered for the
/// endorsement key's index `index`, `what` it keeps -- is its maker's: its
/// Name the Name of its public area, so that the session the index is
/// then read in, whose HMAC covers the Name, holds the TPM to the area
/// judged here, and none of its attributes a fault [`REFUSED`] names. Its
/// departure where its attributes differ from [`DEPARTURES`]; none where
/// they do not.
///
/// # Errors
///
/// [`Error::Tpm`] where the Name is not the area's, or the area ends
/// before its attributes -- answers no TPM gives; [`Error::WritableIndex`]
/// where its attributes are not its maker's.
fn judged(found: &NvFound, index: u32, what: &'static str) -> Result<Option<Departure>, Error> {
    if name_of(&found.public).as_deref() != Some(found.name.as_slice()) {
        return Err(binding::Error::Refused {
            command: "TPM2_NV_ReadPublic",
            answer: format!(
                "a public area of {index:#010x} whose Name is not {}",
                atomos_hexadecimal::encode(&found.name)
            ),
        }
        .into());
    }
    let attributes = crate::nv::attributes(&found.public)
        .ok_or(binding::Error::Unmarshalled("TPMS_NV_PUBLIC"))?;
    let faults = unmet(attributes, &REFUSED);
    if !faults.is_empty() {
        return Err(Error::WritableIndex {
            index,
            what,
            why: faults.join("; "),
        });
    }
    let bits = unmet(attributes, &DEPARTURES);
    Ok((!bits.is_empty()).then_some(Departure { index, what, bits }))
}

/// What of `attributes`, an endorsement index's `TPMA_NV`, is not as
/// `rule` -- [`REFUSED`] or [`DEPARTURES`] -- says, each as it says it:
/// empty where all is.
fn unmet(attributes: u32, rule: &[(u32, u32, &'static str)]) -> Vec<&'static str> {
    rule.iter()
        .filter(|(mask, want, _)| attributes & mask != *want)
        .map(|(_, _, why)| *why)
        .collect()
}

/// The Name of `public`, `TPMS_NV_PUBLIC` as the TPM marshals it: its name
/// algorithm's identifier, then that algorithm's digest of it (TPM 2.0
/// Part 1, §16); none for bytes that end before the algorithm, or one
/// atomos works no Name out by.
fn name_of(public: &[u8]) -> Option<Vec<u8>> {
    let identifier = public
        .get(4..6)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))?;
    let hash = [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512]
        .into_iter()
        .find(|hash| hash_identifier(*hash) == identifier)?;
    let mut name = identifier.to_be_bytes().to_vec();
    name.extend_from_slice(&digest::tpm(hash, TpmDigest::Name, public));
    Some(name)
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
/// placed in it. Each index read whose attributes depart where that bears
/// not on who writes it is noted in `departures`, once.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM does not answer; [`Error::Structure`]
/// where a kept template is no `TPMT_PUBLIC`; [`Error::WritableIndex`]
/// where the template's or the nonce's index is not as its maker writes
/// one; [`Error::NonceWithoutTemplate`] where a nonce is kept and no
/// template.
pub fn made_from(
    tpm: &mut Tpm,
    parent: &StorageParent,
    template: Template,
    departures: &mut Vec<Departure>,
) -> Result<Public, Error> {
    let Some((nonce, kept)) = template.nonce_and_template_indices() else {
        return Ok(template.public());
    };
    let base = makers(tpm, parent, (kept, "template"), departures)?;
    let placed = makers(tpm, parent, (nonce, "nonce"), departures)?;
    if base.is_none() && placed.is_some() {
        return Err(Error::NonceWithoutTemplate {
            nonce,
            template: kept,
        });
    }
    let base = match base {
        Some(bytes) => Public::read(&bytes)?,
        None => template.public(),
    };
    Ok(match placed {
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
/// where the TPM answers no public area; [`Error::WritableIndex`] where an
/// index read is not as its maker writes one; [`Error::NotOfTemplate`]
/// where a key the TPM made is not of the template it was made from;
/// [`Error::NonceWithoutTemplate`] where a nonce is kept and no template.
pub fn read(tpm: &mut Tpm, parent: &StorageParent) -> Result<Endorsement, Error> {
    let mut departures = Vec::new();
    let (certificates, unreadable) = certificates(tpm, parent, &mut departures)?;
    let kept = match tpm.public_area(KEPT) {
        Ok(bytes) => Some(Public::read_sized(&bytes)?),
        Err(atomos_cryptography::tpm::Error::Empty(_)) => None,
        Err(other) => return Err(other.into()),
    };
    let Some(first) = certificates.first() else {
        let key = uncertified(tpm, parent, kept, &mut departures)?;
        return Ok(Endorsement {
            certificates,
            unreadable,
            key,
            certified: false,
            departures,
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
                departures,
                warnings: warned(tpm),
            });
        }
        let key = made(tpm, parent, found.template, &mut departures)?;
        if key.public.subject_public_key_info()? == found.key {
            return Ok(Endorsement {
                certificates,
                unreadable,
                key,
                certified: true,
                departures,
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
    departures: &mut Vec<Departure>,
) -> Result<EndorsementKey, Error> {
    if let Some((public, template)) =
        kept.and_then(|public| Template::of(&public).map(|template| (public, template)))
    {
        let made = made(tpm, parent, template, departures)?;
        if made.public == public {
            return Ok(EndorsementKey {
                kept: true,
                made_from: Vec::new(),
                ..made
            });
        }
    }
    made(tpm, parent, Template::EccP256, departures)
}

/// The key of `template` as the TPM makes it from what it keeps.
fn made(
    tpm: &mut Tpm,
    parent: &StorageParent,
    template: Template,
    departures: &mut Vec<Departure>,
) -> Result<EndorsementKey, Error> {
    let asked = made_from(tpm, parent, template, departures)?;
    let from = asked.marshalled()?;
    let public = Public::read_sized(&tpm.endorsement_public(parent.handle(), &from)?)?;
    taken(template, &asked, public, from)
}

/// The key the TPM answered, `public`, for `template` made from `asked`
/// -- marshalled, `from` --: taken where it is of `asked` but for its
/// unique field.
///
/// # Errors
///
/// [`Error::NotOfTemplate`] where it is not, naming each field that
/// differs.
fn taken(
    template: Template,
    asked: &Public,
    public: Public,
    from: Vec<u8>,
) -> Result<EndorsementKey, Error> {
    let differs = differences(&public, asked);
    if !differs.is_empty() {
        return Err(Error::NotOfTemplate {
            template: template.label(),
            differs: differs.join(", "),
        });
    }
    Ok(EndorsementKey {
        template,
        public,
        kept: false,
        made_from: from,
    })
}

#[cfg(test)]
mod tests {
    use atomos_attestation::endorsement::Template;
    use atomos_cryptography::tpm::{self as binding, NvFound};
    use atomos_cryptography::tpm_policy::SHA256;
    use atomos_cryptography::tpm_policy::nv::NvPublic;
    use atomos_cryptography::tpm_policy::nv::attribute::{
        AUTHREAD, AUTHWRITE, COUNTER, NO_DA, OWNERREAD, OWNERWRITE, PLATFORMCREATE, POLICYWRITE,
        WRITTEN,
    };

    use super::{
        DEPARTURES, Departure, NoCertificate, REFUSED, USER_WITH_AUTH, Unreadable, judged, name_of,
        taken, unmet,
    };
    use crate::Error;

    /// L-2's template index.
    const L2_TEMPLATE: u32 = 0x01c0_000c;

    /// `TPMA_NV_PPWRITE` (TPM 2.0 Part 2, section 13.4): written by the
    /// platform's authorization, a bit the judgment reads in no table.
    const TPMA_NV_PPWRITE: u32 = 1 << 0;

    /// `TPMA_NV_PPREAD` (TPM 2.0 Part 2, section 13.4): read by the
    /// platform's authorization, a bit the judgment reads in no table.
    const TPMA_NV_PPREAD: u32 = 1 << 16;

    /// A certificate's index as a maker defines it -- `swtpm_setup`, and
    /// the PC Client Platform TPM Profile 1.07, §4.6.3.1, items 2 to 6 --,
    /// written.
    const MAKER_S: u32 =
        TPMA_NV_PPWRITE | TPMA_NV_PPREAD | OWNERREAD | AUTHREAD | NO_DA | PLATFORMCREATE | WRITTEN;

    /// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle:
    /// specification (TPM 2.0 Part 1, §16: an index's Name is its name
    /// algorithm and that algorithm's digest of its public area, as
    /// `atomos_cryptography::tpm_policy::nv::NvPublic::name` works it out
    /// apart). Breakers: the owner's area answered under the maker's Name
    /// -- which would have attributes not the index's judged --, the
    /// owner's area under its own Name, and an area that ends before its
    /// attributes.
    #[test]
    fn an_index_is_judged_by_the_area_its_name_is_the_digest_of() {
        let area = |attributes| NvPublic {
            handle: L2_TEMPLATE,
            name_algorithm: SHA256,
            attributes,
            policy: Vec::new(),
            size: 64,
        };
        let found = |public: &NvPublic| NvFound {
            public: public.marshalled(),
            name: public.name().to_vec(),
        };
        let maker = area(MAKER_S);
        let owner = area(OWNERWRITE | OWNERREAD | AUTHREAD | NO_DA | WRITTEN);
        assert_eq!(judged(&found(&maker), L2_TEMPLATE, "template"), Ok(None));
        assert_eq!(
            judged(&found(&owner), L2_TEMPLATE, "template"),
            Err(Error::WritableIndex {
                index: L2_TEMPLATE,
                what: "template",
                why: "TPMA_NV_OWNERWRITE set, so the owner writes it; \
                      TPMA_NV_PLATFORMCREATE clear, so the owner defined it"
                    .to_owned(),
            })
        );
        let forged = NvFound {
            public: owner.marshalled(),
            name: maker.name().to_vec(),
        };
        assert_eq!(
            judged(&forged, L2_TEMPLATE, "template"),
            Err(Error::Tpm(binding::Error::Refused {
                command: "TPM2_NV_ReadPublic",
                answer: format!(
                    "a public area of 0x01c0000c whose Name is not {}",
                    atomos_hexadecimal::encode(maker.name())
                ),
            }))
        );
        // A maker's index without TPMA_NV_NO_DA is read, its departure said.
        assert_eq!(
            judged(&found(&area(MAKER_S & !NO_DA)), L2_TEMPLATE, "template"),
            Ok(Some(Departure {
                index: L2_TEMPLATE,
                what: "template",
                bits: vec!["TPMA_NV_NO_DA clear"],
            }))
        );
        // Bytes that end before the attributes, named by their own digest.
        let short = vec![0x01, 0xc0, 0x00, 0x0c, 0x00, 0x0b];
        let name = name_of(&short).expect("named by SHA-256");
        let cut = NvFound {
            public: short,
            name,
        };
        assert_eq!(
            judged(&cut, L2_TEMPLATE, "template"),
            Err(Error::Tpm(binding::Error::Unmarshalled("TPMS_NV_PUBLIC")))
        );
        // SHA-1, which atomos works no Name out by, and bytes that end
        // before the algorithm, are named by nothing.
        assert_eq!(name_of(&[0x01, 0xc0, 0x00, 0x0c, 0x00, 0x04]), None);
        assert_eq!(name_of(&[0x01, 0xc0]), None);
    }

    /// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification
    /// (the PC Client Platform TPM Profile 1.07, §4.6.3.1, items 2 to 7;
    /// TPM 2.0 Part 2, §13.4). Breakers: each field of the rule turned, one
    /// at a time, from the maker's index -- each said alone --, a counter,
    /// and an index of the owner's, each of its faults said. Held apart:
    /// `TPMA_NV_PPWRITE` clear and `TPMA_NV_POLICYWRITE` set, which the
    /// profile only recommends against, are no fault.
    #[test]
    fn an_index_is_its_maker_s_only_where_no_owner_defined_or_writes_it() {
        assert_eq!(unmet(MAKER_S, &REFUSED), Vec::<&str>::new());
        for (mask, want, why) in REFUSED {
            let turned = (MAKER_S & !mask) | (want ^ mask);
            assert_eq!(unmet(turned, &REFUSED), [why], "{mask:#010x}");
        }
        assert_eq!(
            unmet(MAKER_S | COUNTER, &REFUSED),
            ["a type other than TPM_NT_ORDINARY, which a maker's index is"]
        );
        // The vendor's index the profile's informative text names.
        let policed = (MAKER_S & !TPMA_NV_PPWRITE) | POLICYWRITE;
        assert_eq!(unmet(policed, &REFUSED), Vec::<&str>::new());
        assert_eq!(unmet(policed, &DEPARTURES), Vec::<&str>::new());
        // As the owner defines an index it writes by its own authorization
        // value too, written.
        let owners = OWNERWRITE | AUTHWRITE | OWNERREAD | AUTHREAD | NO_DA | WRITTEN;
        assert_eq!(
            unmet(owners, &REFUSED),
            [
                "TPMA_NV_OWNERWRITE set, so the owner writes it",
                "TPMA_NV_AUTHWRITE set, so its own authorization value writes it",
                "TPMA_NV_PLATFORMCREATE clear, so the owner defined it",
            ]
        );
    }

    /// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification
    /// (the PC Client Platform TPM Profile 1.07, §4.6.3.1, items 3 and 5:
    /// the bits that bear not on who writes an index). Each bit turned
    /// alone is a departure of its own, said in one line naming the index;
    /// none is a fault.
    #[test]
    fn an_index_that_departs_where_it_bears_not_on_writing_is_said_and_read() {
        assert_eq!(unmet(MAKER_S, &DEPARTURES), Vec::<&str>::new());
        for (mask, want, why) in DEPARTURES {
            let turned = (MAKER_S & !mask) | (want ^ mask);
            assert_eq!(unmet(turned, &DEPARTURES), [why], "{mask:#010x}");
            assert_eq!(unmet(turned, &REFUSED), Vec::<&str>::new(), "{mask:#010x}");
        }
        let departure = Departure {
            index: 0x01c0_0016,
            what: "certificate",
            bits: vec!["TPMA_NV_ORDERLY set", "TPMA_NV_NO_DA clear"],
        };
        assert_eq!(
            departure.to_string(),
            "the endorsement key's certificate index 0x01c00016 departs from the PC Client \
             Platform TPM Profile 1.07, 4.6.3.1, in what bears not on who writes it, and is read: \
             TPMA_NV_ORDERLY set; TPMA_NV_NO_DA clear"
        );
    }

    /// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle:
    /// specification (TPM 2.0 Part 3, §24.1: a primary's area is its
    /// template's, its unique field filled). Breaker: a key whose
    /// attributes and policy are not the template's -- which no TPM, and
    /// so no software TPM, answers for a template, hence held here.
    #[test]
    fn a_key_made_that_is_not_of_its_template_is_refused_naming_each_field() {
        let asked = Template::EccP256.public();
        let made = Template::with_nonce(&asked, &[3; 32]);
        let key = taken(Template::EccP256, &asked, made.clone(), vec![1]).expect("of it");
        assert_eq!((key.public(), key.kept()), (&made, false));
        let mut other = made;
        other.attributes |= USER_WITH_AUTH;
        other.policy.clear();
        let refused = taken(Template::EccP256, &asked, other, vec![1]).expect_err("refused");
        assert_eq!(
            refused,
            Error::NotOfTemplate {
                template: "L-2",
                differs: "objectAttributes, authPolicy".to_owned(),
            }
        );
        assert_eq!(
            refused.to_string(),
            "the key the TPM made from the endorsement key's template L-2 is not of it: its \
             objectAttributes, authPolicy are not the template's, and it is not taken as the \
             endorsement key"
        );
    }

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
