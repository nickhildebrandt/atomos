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
//! One step short of the TPM's own bytes: `tss-esapi` hands an attestation
//! over only as it parsed it, so [`Attestation`] is that parse marshalled
//! again. Where the two differ, the signature over them fails -- closed,
//! never a forged attestation that verifies --; where they verify, they
//! are the TPM's. atomos's own binding of libtss2-esys hands on the
//! answer's bytes themselves.

use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, NvIndexHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Data, Digest, EncryptedSecret, IdObject, Nonce, PcrSelectionListBuilder, Public, PublicBuffer,
    SignatureScheme,
};
use tss_esapi::traits::{Marshall, UnMarshall};

use super::{Error, KeyPair, NvFound, Tpm, refused};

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
/// say its own (`TPM_PT_NV_BUFFER_MAX`): `MAX_NV_BUFFER_SIZE` of the PC
/// Client profile.
const NV_BUFFER: usize = 1024;

impl Tpm {
    /// The public area of the object kept at the persistent `handle`, as a
    /// `TPM2B_PUBLIC`.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where nothing is kept there; [`Error::Refused`]
    /// where the TPM did not answer.
    pub fn public_area(&mut self, handle: u32) -> Result<Vec<u8>, Error> {
        let object = self.kept(handle)?;
        let (public, _, _) = self
            .context
            .execute_without_session(|context| context.read_public(object))
            .map_err(|why| refused("TPM2_ReadPublic", why))?;
        sized_public(public, "TPM2_ReadPublic")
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
        let (key, public) = self.endorsement_made(parent, template)?;
        self.flushed(key.into());
        sized_public(public, "TPM2_CreatePrimary")
    }

    /// The endorsement key of `template` made, and its public area.
    fn endorsement_made(
        &mut self,
        parent: u32,
        template: &[u8],
    ) -> Result<(KeyHandle, Public), Error> {
        let public =
            Public::unmarshall(template).map_err(|_| Error::Unmarshalled("TPMT_PUBLIC"))?;
        let parent = self.kept(parent)?;
        let session = self.session(parent, SessionType::Hmac)?;
        let made = self.context.execute_with_session(Some(session), |context| {
            context.create_primary(Hierarchy::Endorsement, public, None, None, None, None)
        });
        self.flushed(SessionHandle::from(session).into());
        let made = made.map_err(|why| refused("TPM2_CreatePrimary", why))?;
        Ok((made.key_handle, made.out_public))
    }

    /// What the NV index at `handle` holds, its whole data area, read by its
    /// own empty authorization value in pieces the TPM takes, in a session
    /// salted by the persistent `parent`. For an index whose public area and
    /// Name the caller read of the TPM first ([`Self::nv_found`],
    /// [`Self::nv_makers`]) and judged, `found` -- an endorsement key's
    /// certificate, template or nonce, written by its maker --: the session's
    /// HMAC covers the Name (TPM 2.0 Part 1, §19.6), so the TPM refuses the
    /// read of an index other than the one judged. The size read is the judged
    /// area's, and the index's public area is never asked again: the stack
    /// takes the Name anew from each `TPM2_NV_ReadPublic` it is answered, which
    /// no session protects, so a second answer rewritten on the TPM's bus would
    /// name the index the read is held to (finding foldtrainb7-1).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a handle outside the NV indices' range;
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Unmarshalled`] where `found`'s area is no `TPMS_NV_PUBLIC`;
    /// [`Error::Refused`] where the TPM refused.
    pub fn nv_contents(
        &mut self,
        parent: u32,
        handle: u32,
        found: &NvFound,
    ) -> Result<Vec<u8>, Error> {
        let size = found.data_size()?;
        let mut object = self.nv_named(handle, &found.name)?;
        let read = self.nv_contents_of(parent, object, size);
        self.closed(&mut object);
        read
    }

    /// The rest of [`Self::nv_contents`], the index's handle at hand and
    /// the size of its data area as judged.
    fn nv_contents_of(
        &mut self,
        parent: u32,
        object: ObjectHandle,
        size: usize,
    ) -> Result<Vec<u8>, Error> {
        let index = NvIndexHandle::from(object);
        let piece = self
            .context
            .get_tpm_property(tss_esapi::constants::PropertyTag::NvBufferMax)
            .ok()
            .flatten()
            .and_then(|largest| usize::try_from(largest).ok())
            .unwrap_or(NV_BUFFER)
            .clamp(1, tss_esapi::structures::MaxNvBuffer::MAX_SIZE);
        let parent = self.kept(parent)?;
        let session = self.session(parent, SessionType::Hmac)?;
        self.context.set_sessions((Some(session), None, None));
        let mut contents = Vec::with_capacity(size);
        let mut read = Ok(());
        while contents.len() < size {
            let length = piece.min(size - contents.len());
            let (Ok(length), Ok(offset)) = (u16::try_from(length), u16::try_from(contents.len()))
            else {
                read = Err(Error::Unfit(format!("an NV index of {size} bytes")));
                break;
            };
            match self
                .context
                .nv_read(NvAuth::NvIndex(index), index, length, offset)
            {
                // A piece shorter than asked would read the index without
                // end, or past it: the TPM answers exactly what it is asked.
                Ok(bytes) if usize::from(length) == bytes.value().len() => {
                    contents.extend_from_slice(bytes.value());
                }
                Ok(bytes) => {
                    read = Err(Error::Refused {
                        command: "TPM2_NV_Read",
                        answer: format!("{} bytes, where {length} were asked", bytes.value().len()),
                    });
                    break;
                }
                Err(why) => {
                    read = Err(refused("TPM2_NV_Read", why));
                    break;
                }
            }
        }
        self.context.clear_sessions();
        self.flushed(SessionHandle::from(session).into());
        read.map(|()| contents)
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
        let blob = IdObject::try_from(blob.to_vec())
            .map_err(|_| Error::Unmarshalled("TPM2B_ID_OBJECT"))?;
        let encrypted = EncryptedSecret::try_from(encrypted.to_vec())
            .map_err(|_| Error::Unmarshalled("TPM2B_ENCRYPTED_SECRET"))?;
        let (key, made) = match endorsement {
            Endorsement::Kept(handle) => (self.kept(handle)?, false),
            Endorsement::Made(template) => (self.endorsement_made(parent, template)?.0, true),
        };
        let opened = self.activated(parent, pair, key, role, blob, encrypted);
        if made {
            self.flushed(key.into());
        }
        opened
    }

    /// The rest of [`Self::activate_credential`], the endorsement key at
    /// hand. The salted session starts before the object is loaded: a
    /// persistent parent takes an object slot of the TPM's while a command
    /// names it, and a TPM of three slots -- the PC Client profile's least
    /// -- holding the endorsement key and the object has none left for it
    /// (`TPM_RC_OBJECT_MEMORY`, measured on swtpm).
    fn activated(
        &mut self,
        parent: u32,
        pair: &KeyPair,
        endorsement: KeyHandle,
        role: EndorsementRole,
        blob: IdObject,
        encrypted: EncryptedSecret,
    ) -> Result<atomos_secret::Bytes, Error> {
        let parent_handle = self.kept(parent)?;
        let admin = self.session(parent_handle, SessionType::Hmac)?;
        let opened = self.load(parent, pair).and_then(|object| {
            let opened = self.opened(object, endorsement, role, admin, blob, encrypted);
            self.flushed(object.into());
            opened
        });
        self.flushed(SessionHandle::from(admin).into());
        opened
    }

    /// `TPM2_ActivateCredential` of `object` by `endorsement`, the object's
    /// ADMIN role in `admin`, the endorsement key's USER role as `role` says.
    fn opened(
        &mut self,
        object: KeyHandle,
        endorsement: KeyHandle,
        role: EndorsementRole,
        admin: AuthSession,
        blob: IdObject,
        encrypted: EncryptedSecret,
    ) -> Result<atomos_secret::Bytes, Error> {
        let user = match role {
            EndorsementRole::Password => Ok(AuthSession::Password),
            EndorsementRole::PolicySecret => self.endorsement_policy(),
        };
        let opened = user.and_then(|user| {
            let opened = self
                .context
                .execute_with_sessions((Some(admin), Some(user), None), |context| {
                    context.activate_credential(object, endorsement, blob, encrypted)
                })
                .map_err(|why| refused("TPM2_ActivateCredential", why));
            if user != AuthSession::Password {
                self.flushed(SessionHandle::from(user).into());
            }
            opened
        });
        Ok(atomos_secret::bytes(opened?.value()))
    }

    /// A policy session walked through `PolicyA`: `TPM2_PolicySecret` of the
    /// endorsement hierarchy, by its empty authorization.
    fn endorsement_policy(&mut self) -> Result<AuthSession, Error> {
        let session = self
            .context
            .start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                tss_esapi::structures::SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(|why| refused("TPM2_StartAuthSession", why))?
            .ok_or_else(|| Error::Refused {
                command: "TPM2_StartAuthSession",
                answer: "no session was started".to_owned(),
            })?;
        let walked = PolicySession::try_from(session)
            .map_err(|why| refused("TPM2_StartAuthSession", why))
            .and_then(|policy| {
                self.context
                    .execute_with_session(Some(AuthSession::Password), |context| {
                        context.policy_secret(
                            policy,
                            tss_esapi::handles::AuthHandle::Endorsement,
                            Nonce::default(),
                            Digest::default(),
                            Nonce::default(),
                            None,
                        )
                    })
                    .map_err(|why| refused("TPM2_PolicySecret", why))
            });
        match walked {
            Ok(_) => Ok(session),
            Err(error) => {
                self.flushed(SessionHandle::from(session).into());
                Err(error)
            }
        }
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
        let qualifying = qualifying_data(qualifying)?;
        let parent_handle = self.kept(parent)?;
        // The salted session first, as `activated` says why.
        let admin = self.session(parent_handle, SessionType::Hmac)?;
        let certified = self.load(parent, object).and_then(|object| {
            let certified = self.load(parent, signer).and_then(|signer| {
                let certified = self
                    .context
                    .execute_with_sessions(
                        (Some(admin), Some(AuthSession::Password), None),
                        |context| {
                            context.certify(
                                object.into(),
                                signer,
                                qualifying,
                                SignatureScheme::Null,
                            )
                        },
                    )
                    .map_err(|why| refused("TPM2_Certify", why));
                self.flushed(signer.into());
                certified
            });
            self.flushed(object.into());
            certified
        });
        self.flushed(SessionHandle::from(admin).into());
        let (attest, signature) = certified?;
        attestation(&attest, &signature, "TPM2_Certify")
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
        let qualifying = qualifying_data(qualifying)?;
        let slots = pcrs
            .iter()
            .map(|&pcr| super::context::slot(pcr))
            .collect::<Result<Vec<_>, _>>()?;
        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(|why| refused("TPM2_Quote", why))?;
        let parent_handle = self.kept(parent)?;
        let signer = self.load(parent, signer)?;
        let quoted = self
            .session(parent_handle, SessionType::Hmac)
            .and_then(|session| {
                let quoted = self
                    .context
                    .execute_with_session(Some(session), |context| {
                        context.quote(signer, qualifying, SignatureScheme::Null, selection)
                    })
                    .map_err(|why| refused("TPM2_Quote", why));
                self.flushed(SessionHandle::from(session).into());
                quoted
            });
        self.flushed(signer.into());
        let (attest, signature) = quoted?;
        attestation(&attest, &signature, "TPM2_Quote")
    }
}

/// `qualifying` as the `TPM2B_DATA` a command takes: a digest's length at
/// most.
fn qualifying_data(qualifying: &[u8]) -> Result<Data, Error> {
    Data::try_from(qualifying.to_vec()).map_err(|_| {
        Error::Unfit(format!(
            "qualifying data of {} bytes, more than a digest",
            qualifying.len()
        ))
    })
}

/// `public` marshalled as a `TPM2B_PUBLIC`, `command`'s answer.
fn sized_public(public: Public, command: &'static str) -> Result<Vec<u8>, Error> {
    PublicBuffer::try_from(public)
        .and_then(|buffer| buffer.marshall())
        .map_err(|why| refused(command, why))
}

/// `attest` and `signature`, `command`'s answer as `tss-esapi` parsed it,
/// marshalled again: the attestation as a `TPM2B_ATTEST`, the signature as
/// a `TPMT_SIGNATURE` (the module says why that is the TPM's bytes only
/// where the signature verifies).
fn attestation(
    attest: &tss_esapi::structures::Attest,
    signature: &tss_esapi::structures::Signature,
    command: &'static str,
) -> Result<Attestation, Error> {
    let attested = attest.marshall().map_err(|why| refused(command, why))?;
    let length = u16::try_from(attested.len()).map_err(|_| Error::Unmarshalled("TPM2B_ATTEST"))?;
    Ok(Attestation {
        attested: [&length.to_be_bytes()[..], &attested].concat(),
        signature: signature.marshall().map_err(|why| refused(command, why))?,
    })
}
