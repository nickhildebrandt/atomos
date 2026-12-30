// SPDX-License-Identifier: Apache-2.0

//! What a TPM says of itself: its endorsement key -- a primary of the
//! endorsement hierarchy made from a template, or one kept at a persistent
//! handle -- and the certificate its maker kept in NV; a credential made
//! for it opened (`TPM2_ActivateCredential`); an object certified
//! (`TPM2_Certify`) and PCRs quoted (`TPM2_Quote`) by an attestation key.
//!
//! What goes in and comes out is the TPM's marshalled structures: a public
//! area as a `TPM2B_PUBLIC`, an attestation as a `TPM2B_ATTEST` and its
//! `TPMT_SIGNATURE`. Their one reader is `atomos-attestation`'s; nothing
//! here reads a field of them beyond what the TPM stack itself takes.
//!
//! An attestation is handed on as the stack received it from the TPM,
//! marshalled again by `libtss2-mu` from what it unmarshalled: the same
//! library both ways, so that the bytes are the TPM's -- and where they were
//! not, the signature over them would fail, closed.

use atomos_tss2::{Auth, Context, Entity, Hierarchy, Object, SessionKind};

use super::context::{kept, salted};
use super::nv::{NvFound, nv_named, property};
use super::object::load;
use super::{Error, KeyPair, Tpm, refused};

/// An attestation as the TPM signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// The `TPM2B_ATTEST`: the `TPMS_ATTEST` the TPM made, with its size.
    pub attested: Vec<u8>,
    /// The `TPMT_SIGNATURE` over the `TPMS_ATTEST`.
    pub signature: Vec<u8>,
}

/// Where the endorsement key is: kept at a persistent handle -- where
/// systemd's `systemd-tpm2-setup` or the TPM's maker put it --, or made
/// from a template each time it is used, as the TCG's profile means it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endorsement<'a> {
    /// Kept at this persistent handle.
    Kept(u32),
    /// Made from this `TPMT_PUBLIC`, and let go of after.
    Made(&'a [u8]),
}

/// How the endorsement key's USER role is authorised: the empty password,
/// where its `userWithAuth` is set (the TCG's high range), or the session
/// of its policy, `TPM2_PolicySecret` of the endorsement hierarchy (the low
/// range's `PolicyA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndorsementRole {
    /// The empty password.
    Password,
    /// `PolicyA`.
    PolicySecret,
}

/// The most bytes one `TPM2_NV_Read` is asked for where the TPM does not
/// say its own (`TPM_PT_NV_BUFFER_MAX`): the PC Client profile's least
/// `MAX_NV_BUFFER_SIZE`, 512 (TCG PC Client Platform TPM Profile 1.07,
/// table 2), which every PC Client TPM reads at once.
const NV_BUFFER: usize = 512;

/// The most bytes tpm2-tss's `TPM2B_MAX_NV_BUFFER` holds.
const NV_BUFFER_MOST: usize = 2048;

/// `TPM_CAP_TPM_PROPERTIES`.
const PROPERTIES: u32 = 0x0000_0006;
/// `TPM_PT_NV_BUFFER_MAX`.
const NV_BUFFER_MAX: u32 = 0x0000_012c;

impl Tpm {
    /// The public area of the object kept at the persistent `handle`, as a
    /// `TPM2B_PUBLIC`.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where nothing is kept there; [`Error::Refused`]
    /// where the TPM did not answer.
    pub fn public_area(&mut self, handle: u32) -> Result<Vec<u8>, Error> {
        let object = kept(&self.context, handle)?;
        let (public, _) = self
            .context
            .read_public(&object)
            .map_err(|why| refused("TPM2_ReadPublic", &why))?;
        Ok(public)
    }

    /// The endorsement key made from `template`, a `TPMT_PUBLIC`
    /// (`TPM2_CreatePrimary` of the endorsement hierarchy, by its empty
    /// authorization, in a session salted by the persistent `parent`), as
    /// the `TPM2B_PUBLIC` the TPM answers; the key let go of after.
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] for a template that is no `TPMT_PUBLIC`;
    /// [`Error::Refused`] where the TPM did not make it.
    pub fn endorsement_public(&mut self, parent: u32, template: &[u8]) -> Result<Vec<u8>, Error> {
        endorsement_made(&self.context, parent, template).map(|(_, public)| public)
    }

    /// What the NV index at `handle`, `found` as the caller read it of the
    /// TPM ([`Self::nv_found`]), holds, its whole data area -- as large as
    /// `found`'s public area says --, read by its own empty authorization
    /// value in pieces the TPM takes, in a session salted by the persistent
    /// `parent`. For an index whose public area the caller judged -- an
    /// endorsement key's certificate, template or nonce, written by its
    /// maker --: the session's HMAC covers `found`'s Name (TPM 2.0 Part 1,
    /// §19.6), so the TPM refuses the read of an index other than the one
    /// judged. No other `TPM2_NV_ReadPublic` is asked between: the stack
    /// takes an index's Name anew from each, an answer no session
    /// protects.
    ///
    /// The pieces are as large as the TPM says it reads at once
    /// (`TPM_PT_NV_BUFFER_MAX`); where it does not say -- its answer failed
    /// or names none --, 512 bytes, the least a PC Client TPM reads, and a
    /// warning says so ([`Tpm::warnings`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] for a public area that is no
    /// `TPMS_NV_PUBLIC`; [`Error::Unfit`] for a handle outside the NV
    /// indices' range; [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] where the TPM refused.
    pub fn nv_contents(
        &mut self,
        parent: u32,
        handle: u32,
        found: &NvFound,
    ) -> Result<Vec<u8>, Error> {
        let size = usize::from(
            atomos_tss2::NvPublic::unmarshal(&found.public)
                .map_err(|_| Error::Unmarshalled("TPMS_NV_PUBLIC"))?
                .size,
        );
        let context = &self.context;
        let index = nv_named(context, handle, &found.name)?;
        let warnings = &mut self.warnings;
        let piece = piece(
            context.get_capability(&[], PROPERTIES, NV_BUFFER_MAX, 1),
            &mut |line| warnings.push(line),
        );
        nv_contents_of(context, parent, (&index, size), piece)
    }

    /// `secret` -- a `TPM2B_ID_OBJECT`'s and a `TPM2B_ENCRYPTED_SECRET`'s
    /// contents, `blob` and `encrypted` -- opened by the TPM
    /// (`TPM2_ActivateCredential`) for the object `pair`, loaded under the
    /// persistent `parent`, by `endorsement` authorised as `role` says: the
    /// credential the challenger chose, where this TPM holds that
    /// endorsement key and the object is the one named. The object's ADMIN
    /// role takes its empty authorization in a session salted by the
    /// parent, which encrypts the answer.
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] for halves the stack does not take;
    /// [`Error::Refused`] where the TPM refuses -- a credential made for
    /// another endorsement key or another Name among it (`TPM_RC_INTEGRITY`).
    pub fn activate_credential(
        &mut self,
        parent: u32,
        pair: &KeyPair,
        endorsement: Endorsement<'_>,
        role: EndorsementRole,
        blob: &[u8],
        encrypted: &[u8],
    ) -> Result<atomos_secret::Bytes, Error> {
        if blob.len() > 1024 + 64 {
            return Err(Error::Unmarshalled("TPM2B_ID_OBJECT"));
        }
        if encrypted.len() > 512 {
            return Err(Error::Unmarshalled("TPM2B_ENCRYPTED_SECRET"));
        }
        let context = &self.context;
        let key = match endorsement {
            Endorsement::Kept(handle) => kept(context, handle)?,
            Endorsement::Made(template) => endorsement_made(context, parent, template)?.0,
        };
        // The salted session starts before the object is loaded: a
        // persistent parent takes an object slot of the TPM's while a
        // command names it, and a TPM of three slots -- the PC Client
        // profile's least -- holding the endorsement key and the object has
        // none left for it (`TPM_RC_OBJECT_MEMORY`, measured on swtpm).
        let parent_handle = kept(context, parent)?;
        let admin = salted(context, &parent_handle, SessionKind::Hmac)?;
        let object = load(context, &parent_handle, pair)?;
        drop(parent_handle);
        let user = match role {
            EndorsementRole::Password => None,
            EndorsementRole::PolicySecret => Some(endorsement_policy(context)?),
        };
        let user_auth = user.as_ref().map_or(Auth::Password, Auth::Session);
        context
            .activate_credential(
                &object,
                &key,
                &[Auth::Session(&admin), user_auth],
                blob,
                encrypted,
            )
            .map_err(|why| refused("TPM2_ActivateCredential", &why))
    }

    /// The object `object`, loaded under the persistent `parent`, certified
    /// by the attestation key `signer`, loaded under it too
    /// (`TPM2_Certify`), with `qualifying` -- the challenger's -- in the
    /// attestation, signed by the signer's own scheme. The object's ADMIN
    /// role takes its empty authorization in a session salted by the
    /// parent, the signer's USER role its empty password.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for qualifying data longer than a digest;
    /// [`Error::Unmarshalled`] and [`Error::Refused`] as loading or
    /// certifying refuses.
    pub fn certify(
        &mut self,
        parent: u32,
        object: &KeyPair,
        signer: &KeyPair,
        qualifying: &[u8],
    ) -> Result<Attestation, Error> {
        qualifying_data(qualifying)?;
        let context = &self.context;
        let parent = kept(context, parent)?;
        // The salted session first, as `activate_credential` says why.
        let admin = salted(context, &parent, SessionKind::Hmac)?;
        let object = load(context, &parent, object)?;
        let signer = load(context, &parent, signer)?;
        let attested = context
            .certify(
                &object,
                &signer,
                &[Auth::Session(&admin), Auth::Password],
                qualifying,
            )
            .map_err(|why| refused("TPM2_Certify", &why))?;
        Ok(attestation(attested))
    }

    /// `pcrs` of the SHA-256 bank quoted by the attestation key `signer`,
    /// loaded under the persistent `parent` (`TPM2_Quote`), with
    /// `qualifying` -- the challenger's -- in the attestation, signed by
    /// the signer's own scheme, its USER role by its empty authorization in
    /// a session salted by the parent.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23 or qualifying data longer than a
    /// digest; [`Error::Unmarshalled`] and [`Error::Refused`] as loading or
    /// quoting refuses.
    pub fn quote(
        &mut self,
        parent: u32,
        signer: &KeyPair,
        pcrs: &[u8],
        qualifying: &[u8],
    ) -> Result<Attestation, Error> {
        qualifying_data(qualifying)?;
        for &pcr in pcrs {
            super::context::slot(pcr)?;
        }
        let context = &self.context;
        let parent = kept(context, parent)?;
        let signer = load(context, &parent, signer)?;
        let session = salted(context, &parent, SessionKind::Hmac)?;
        let attested = context
            .quote(
                &signer,
                &[Auth::Session(&session)],
                qualifying,
                crate::tpm_policy::SHA256,
                pcrs,
            )
            .map_err(|why| refused("TPM2_Quote", &why))?;
        Ok(attestation(attested))
    }
}

/// The endorsement key of `template`, a `TPMT_PUBLIC`, made, and its public
/// area as a `TPM2B_PUBLIC`.
fn endorsement_made<'c>(
    context: &'c Context,
    parent: u32,
    template: &[u8],
) -> Result<(Object<'c>, Vec<u8>), Error> {
    let size = u16::try_from(template.len()).map_err(|_| Error::Unmarshalled("TPMT_PUBLIC"))?;
    let sized = [&size.to_be_bytes()[..], template].concat();
    atomos_tss2::Public::unmarshal(&sized).map_err(|_| Error::Unmarshalled("TPMT_PUBLIC"))?;
    let parent = kept(context, parent)?;
    let session = salted(context, &parent, SessionKind::Hmac)?;
    context
        .create_primary(
            Entity::Hierarchy(Hierarchy::Endorsement),
            &[Auth::Session(&session)],
            &sized,
        )
        .map_err(|why| refused("TPM2_CreatePrimary", &why))
}

/// The piece one `TPM2_NV_Read` asks for, from the TPM's answer to
/// `TPM_PT_NV_BUFFER_MAX`: what it says, within what the stack's buffer
/// holds; [`NV_BUFFER`] where it does not say, with a warning that says
/// why.
fn piece(
    answered: Result<(atomos_tss2::Capability, bool), atomos_tss2::Error>,
    warned: &mut dyn FnMut(String),
) -> usize {
    match answered {
        Ok((capability, _)) => {
            if let Some(largest) = property(&capability, NV_BUFFER_MAX)
                .and_then(|largest| usize::try_from(largest).ok())
                .filter(|&largest| largest > 0)
            {
                largest.min(NV_BUFFER_MOST)
            } else {
                warned(format!(
                    "the TPM names no TPM_PT_NV_BUFFER_MAX: NV indices are read {NV_BUFFER} \
                     bytes at a time, the PC Client profile's least"
                ));
                NV_BUFFER
            }
        }
        Err(why) => {
            warned(format!(
                "the TPM did not say its TPM_PT_NV_BUFFER_MAX ({}): NV indices are read \
                 {NV_BUFFER} bytes at a time, the PC Client profile's least",
                atomos_error::said(&why)
            ));
            NV_BUFFER
        }
    }
}

/// The rest of [`Tpm::nv_contents`]: the stack's `index`, named as judged,
/// and its `size`.
fn nv_contents_of(
    context: &Context,
    parent: u32,
    (index, size): (&Object<'_>, usize),
    piece: usize,
) -> Result<Vec<u8>, Error> {
    let parent = kept(context, parent)?;
    let session = salted(context, &parent, SessionKind::Hmac)?;
    let mut contents = Vec::with_capacity(size);
    while contents.len() < size {
        let length = piece.min(size - contents.len());
        let (Ok(length), Ok(offset)) = (u16::try_from(length), u16::try_from(contents.len()))
        else {
            return Err(Error::Unfit(format!("an NV index of {size} bytes")));
        };
        let bytes = context
            .nv_read(
                Entity::Object(index),
                index,
                &[Auth::Session(&session)],
                length,
                offset,
            )
            .map_err(|why| refused("TPM2_NV_Read", &why))?;
        // A piece shorter than asked would read the index without end, or
        // past it: the TPM answers exactly what it is asked.
        if bytes.len() != usize::from(length) {
            return Err(Error::Refused {
                command: "TPM2_NV_Read",
                answer: format!("{} bytes, where {length} were asked", bytes.len()),
            });
        }
        contents.extend_from_slice(&bytes);
    }
    Ok(contents)
}

/// A policy session walked through `PolicyA`: `TPM2_PolicySecret` of the
/// endorsement hierarchy, by its empty authorization.
fn endorsement_policy(context: &Context) -> Result<Object<'_>, Error> {
    let session = context
        .start_auth_session(
            None,
            None,
            SessionKind::Policy,
            true,
            crate::tpm_policy::SHA256,
        )
        .map_err(|why| refused("TPM2_StartAuthSession", &why))?;
    context
        .policy_secret(
            Entity::Hierarchy(Hierarchy::Endorsement),
            &session,
            &[Auth::Password],
        )
        .map_err(|why| refused("TPM2_PolicySecret", &why))?;
    Ok(session)
}

/// `qualifying` as the `TPM2B_DATA` a command takes: a digest's length at
/// most.
fn qualifying_data(qualifying: &[u8]) -> Result<(), Error> {
    if qualifying.len() > 64 {
        return Err(Error::Unfit(format!(
            "qualifying data of {} bytes, more than a digest",
            qualifying.len()
        )));
    }
    Ok(())
}

/// The binding's attestation as this module's.
fn attestation(attested: atomos_tss2::Attested) -> Attestation {
    Attestation {
        attested: attested.attested,
        signature: attested.signature,
    }
}

#[cfg(test)]
mod tests {
    use atomos_tss2::Capability;

    use super::{NV_BUFFER, NV_BUFFER_MAX, piece};

    /// Verifies: REQ-TPM-28. Technique: partition -- a TPM that says its
    /// buffer, one that says more than the stack holds, one that names
    /// none, and one whose answer failed (busy). Oracle: TCG PC Client
    /// Platform TPM Profile 1.07, table 2 (`MAX_NV_BUFFER_SIZE` at least
    /// 512), and the norms-r4-7 finding: a failed query falls to 512 and is
    /// said, never swallowed.
    #[test]
    fn an_nv_read_asks_for_what_the_tpm_says_and_512_said_as_a_warning_where_it_does_not() {
        let mut said = Vec::new();
        let answered = |value| Ok((Capability::Properties(vec![(NV_BUFFER_MAX, value)]), false));
        for (value, asked) in [(512, 512), (1024, 1024), (4096, 2048)] {
            assert_eq!(piece(answered(value), &mut |line| said.push(line)), asked);
        }
        assert!(said.is_empty(), "{said:?}");
        let none = Ok((Capability::Properties(Vec::new()), false));
        assert_eq!(piece(none, &mut |line| said.push(line)), NV_BUFFER);
        let busy = atomos_tss2::Error::Failed(atomos_foreign::Failure::new(
            "Esys_GetCapability",
            0x922_u32,
            "tpm:warn(2.0): the TPM was not able to start the command",
        ));
        assert_eq!(piece(Err(busy), &mut |line| said.push(line)), 512);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[1].contains("did not say") && said[1].contains("512"),
            "{said:?}"
        );
    }
}
